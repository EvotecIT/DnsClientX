using System;
using System.Collections.Generic;
using System.Diagnostics;
using System.Diagnostics.CodeAnalysis;
using System.Globalization;
using System.Linq;
using System.Net;
using System.Net.Http;
using System.Net.Sockets;
using System.Security.Authentication;
using System.Text.RegularExpressions;
using System.Threading;
using System.Threading.Tasks;

namespace DnsClientX {
    /// <summary>
    /// Partial <see cref="ClientX"/> class containing main resolve methods.
    /// </summary>
    /// <remarks>
    /// These methods return strongly typed answers for various record types.
    /// </remarks>
    public partial class ClientX {
        /// <summary>
        /// Resolves a domain name using DNS over HTTPS. This method provides full control over the output.
        /// </summary>
        /// <param name="name">The fully qualified domain name (FQDN) to resolve. Example: <c>foo.bar.example.com</c></param>
        /// <param name="type">The DNS resource type to resolve. By default, this is the <c>A</c> record.</param>
        /// <param name="requestDnsSec">Whether to request DNSSEC data in the response. When requested, it will be accessible under the <see cref="DnsAnswer"/> array.</param>
        /// <param name="validateDnsSec">Whether to validate DNSSEC data.</param>
        /// <param name="returnAllTypes">Whether to return all DNS record types in the response as returned by provider. When set to <c>true</c>, the <see cref="DnsResponse.Answers"/> array will contain all types.</param>
        /// <param name="retryOnTransient">Whether to retry on transient errors.</param>
        /// <param name="maxRetries">The maximum number of retries.</param>
        /// <param name="retryDelayMs">The delay between retries in milliseconds.</param>
        /// <param name="typedRecords">Return answers as typed records.</param>
        /// <param name="parseTypedTxtRecords">Whether to parse TXT records into specialized types (DMARC, SPF, etc.). When false, returns simple TXT records.</param>
        /// <param name="cancellationToken">Token used to cancel the operation.</param>
        /// <returns>A task that represents the asynchronous operation. The task result contains the DNS response.</returns>
        /// <exception cref="DnsClientException">Thrown when an invalid RequestFormat is provided.</exception>
        /// <exception cref="ArgumentNullException">Thrown when the provided name is null or empty.</exception>
        public async Task<DnsResponse> Resolve(
            string name,
            DnsRecordType type = DnsRecordType.A,
            bool requestDnsSec = false,
            bool validateDnsSec = false,
            bool returnAllTypes = false,
            bool retryOnTransient = true,
            int maxRetries = 3,
            int retryDelayMs = 100,
            bool typedRecords = false,
            bool parseTypedTxtRecords = false,
            CancellationToken cancellationToken = default) {
            ThrowIfDisposed();
            if (type == DnsRecordType.NXNAME) throw new ArgumentException("NXNAME is a denial bitmap signal and cannot be queried.", nameof(type));
            bool certificatePolicy = IgnoreCertificateErrors;
            using DnsClientTelemetry.DnsQueryTelemetryScope? telemetry = DnsClientTelemetry.StartQuery(name, type, EndpointConfiguration);
            try {
                _lastAuditEntryContext.Value = null;
                DnsResponse response;
                // Expired answers that may be used, one for each server that could not be reached.
                List<string>? staleKeys = new();

                if (retryOnTransient) {
                    try {
                        // The host this call used. Other calls may move the shared selection meanwhile.
                        string? usedHost = null;
                        Action<string>? onRetry = EnableAudit || EndpointConfiguration.SelectionStrategy == DnsSelectionStrategy.Failover
                            ? reason => HandleRetry(reason, usedHost)
                            : null;

                        response = await RetryAsync(
                            async () => {
                                usedHost = null;
                                try {
                                    DnsResponse attempt = await ResolveWithSystemSearchDomains(name, type, requestDnsSec, validateDnsSec, returnAllTypes, maxRetries, retryDelayMs, typedRecords, parseTypedTxtRecords, cancellationToken, certificatePolicy).ConfigureAwait(false);
                                    usedHost = attempt.ServerAddress;
                                    staleKeys = KeepStaleKey(staleKeys, attempt);
                                    return attempt;
                                } catch (DnsClientException ex) {
                                    usedHost = ex.Response?.ServerAddress;
                                    staleKeys = KeepStaleKey(staleKeys, ex.Response);
                                    throw;
                                }
                            },
                            maxRetries,
                            retryDelayMs,
                            null,
                            onRetry,
                            true,
                            cancellationToken).ConfigureAwait(false);
                    } catch (DnsClientException ex) when (ex.Response != null) {
                        response = ex.Response;
                    }
                } else {
                    try {
                        response = await ResolveWithSystemSearchDomains(name, type, requestDnsSec, validateDnsSec, returnAllTypes, maxRetries, retryDelayMs, typedRecords, parseTypedTxtRecords, cancellationToken, certificatePolicy).ConfigureAwait(false);
                    } catch (DnsClientException ex) when (ex.Response?.StaleCacheKey != null
                        && TryUseStale(ex.Response, ex.Response.StaleCacheKey, name, out DnsResponse? stale)) {
                        response = stale;
                    }
                    staleKeys = KeepStaleKey(staleKeys, response);
                }

                // Looked up only now, because the answer can become too old during the attempts.
                foreach (string staleKey in staleKeys ?? new()) {
                    if (TryUseStale(response, staleKey, name, out DnsResponse? expired)) {
                        response = expired;
                        break;
                    }
                }
                telemetry?.Complete(response);
                return response;
            } catch (Exception ex) {
                telemetry?.Fail(ex);
                throw;
            } finally {
                _lastAuditEntryContext.Value = null;
            }
        }

        /// <summary>Whether no server gave an answer. A refusal, a failed validation or any other reply is one.</summary>
        private static bool IsUnreachable(DnsResponse response) {
            if (IsAuthenticationFailure(response.Exception)) {
                // Someone answered with a wrong certificate. An old answer must not hide that.
                return false;
            }
            if (response.ErrorCode is DnsQueryErrorCode.Timeout or DnsQueryErrorCode.Network) {
                return true;
            }
            // 22: the resolver could not reach an authoritative server. 23: network error (RFC 8914).
            // 5 to 12 are its reasons for a failed DNSSEC validation, which an old answer must not hide.
            return response.Status == DnsResponseCode.ServerFailure && !response.DnsSecValidationAttempted
                && response.ExtendedDnsErrorInfo.Any(error => error.Code is 22 or 23)
                && !response.ExtendedDnsErrorInfo.Any(error => error.Code is >= 5 and <= 12);
        }

        private static bool IsAuthenticationFailure(Exception? exception) {
            for (Exception? current = exception; current != null; current = current.InnerException) {
                // .NET Framework reports a wrong certificate of an HTTPS server as a WebException.
                if (current is AuthenticationException or WebException { Status: WebExceptionStatus.TrustFailure or WebExceptionStatus.SecureChannelFailure }) {
                    return true;
                }
            }
            return false;
        }

        private void OfferStale(DnsResponse response, string cacheKey) {
            if (MaxStaleAge > TimeSpan.Zero && IsUnreachable(response)) {
                response.StaleCacheKey = cacheKey;
            }
        }

        /// <summary>Collects the expired answers that may be used, or returns null for good once a server has replied.</summary>
        private static List<string>? KeepStaleKey(List<string>? keys, DnsResponse? attempt) {
            if (keys == null || attempt?.StaleCacheKey is not string key) {
                // A later timeout must not hide this reply, which can be a wrong certificate or a refusal.
                return null;
            }
            keys.Add(key);
            return keys;
        }

        private bool TryUseStale(DnsResponse response, string? cacheKey, string name, [NotNullWhen(true)] out DnsResponse? stale) {
            stale = null;
            if (cacheKey == null || !IsUnreachable(response)
                || !_cache.TryGetStale(cacheKey, MaxStaleAge, lookupFailed: true, out stale)) {
                return false;
            }
            _cache.MarkUnreachable(cacheKey);
            PreserveOriginalQuestionName(stale, name);
            return true;
        }

        /// <summary>Looks a cached name up again without keeping the caller waiting. A failure leaves the cached answer as it is.</summary>
        private void RefreshInBackground(string executionKey, Func<CancellationToken, Task<DnsResponse>> query) {
            // The refresh belongs to no caller, so it does not inherit a trace or audit context.
            using (ExecutionContext.IsFlowSuppressed() ? default(IDisposable) : ExecutionContext.SuppressFlow()) {
                _ = Task.Run(async () => {
                    try {
                        await DnsQueryFlight<DnsResponse>.JoinAsync(_cacheInflight, executionKey, query, CancellationToken.None).ConfigureAwait(false);
                    } catch (Exception exception) {
                        Settings.Logger.WriteDebug($"Refreshing a cached answer failed: {exception.Message}");
                    }
                });
            }
        }

        private async Task<DnsResponse> ResolveInternal(string name, DnsRecordType type, bool requestDnsSec, bool validateDnsSec, bool returnAllTypes, int maxRetries, int retryDelayMs, bool typedRecords, bool parseTypedTxtRecords, CancellationToken cancellationToken, bool dnsSecMaterialQuery = false, Configuration? queryConfigurationOverride = null, bool bypassSingleFlight = false, bool suppressAudit = false, bool? certificatePolicy = null, bool skipCacheRead = false) {
            cancellationToken.ThrowIfCancellationRequested();
            bool ignoreCertificateErrors = certificatePolicy ?? IgnoreCertificateErrors;

            if (string.IsNullOrEmpty(name)) throw new ArgumentNullException(nameof(name), "Name is null or empty.");
            string inputName = name;
            if (EndpointConfiguration.LocalEndPoint != null && IsHttpBasedTransport(EndpointConfiguration.RequestFormat)) {
                throw new NotSupportedException(
                    $"LocalEndPoint is not supported by {EndpointConfiguration.RequestFormat}. Use UDP, TCP, DoT, or DoQ for explicit source binding.");
            }
            requestDnsSec = requestDnsSec || validateDnsSec;
            if (type == DnsRecordType.PTR) name = ConvertToPtrFormat(name);
            name = ConvertToPunycode(name);

            var auditEntry = !suppressAudit && EnableAudit ? new AuditEntry(name, type) { StartedAtUtc = DateTimeOffset.UtcNow } : null;
            var stopwatch = Stopwatch.StartNew();

            // Allow tests to override the resolver to avoid network calls.
            if (ResolverOverride != null) {
                try {
                    CaptureAuditConfiguration(auditEntry);
                    var overrideResponse = await ResolverOverride(name, type, cancellationToken).ConfigureAwait(false);
                    overrideResponse.ResponseSource = DnsResponseSource.Network;
                    FinalizeAuditEntry(auditEntry, overrideResponse, stopwatch);
                    return overrideResponse;
                } catch (Exception ex) {
                    FinalizeAuditException(auditEntry, ex, stopwatch);
                    throw;
                }
            }

            Configuration? queryConfiguration = null;
            HttpClientLease? httpLease = null;
            try {
                // lets we execute valid dns host name strategy
                queryConfiguration = queryConfigurationOverride ?? EndpointConfiguration.CreateQuerySnapshot(name);
                if (queryConfiguration.WireTransport != null && queryConfiguration.BuiltInEndpoint == DnsEndpoint.RootServer) {
                    throw new NotSupportedException("Root iteration cannot use an optional privacy transport. Configure a recursive resolver for this provider.");
                }
                if (queryConfiguration.LocalEndPoint != null && IsHttpBasedTransport(queryConfiguration.RequestFormat)) {
                    throw new NotSupportedException(
                        $"LocalEndPoint is not supported by {queryConfiguration.RequestFormat}. Use UDP, TCP, DoT, or DoQ for explicit source binding.");
                }
                if (queryConfiguration.EnableTcpConnectionReuse && queryConfiguration.MaxTcpQueriesPerConnection <= 0) {
                    throw new ArgumentOutOfRangeException(nameof(queryConfiguration.MaxTcpQueriesPerConnection),
                        "MaxTcpQueriesPerConnection must be greater than zero when connection reuse is enabled.");
                }
                CaptureAuditConfiguration(auditEntry, queryConfiguration);
                if (queryConfiguration.EdnsOptions?.GetEffectiveOptions().Any(option => option is NsidOption) == true
                    && !validateDnsSec && !dnsSecMaterialQuery
                    && queryConfiguration.RequestFormat is DnsRequestFormat.DnsOverHttpsJSON or DnsRequestFormat.DnsOverHttpsJSONPOST) {
                    throw new NotSupportedException("NSID requires a DNS wire transport. Select RFC 8484 wire GET or POST instead of JSON.");
                }
                if (queryConfiguration.BootstrapResolver != null) {
                    DnsBootstrapResolver.Validate(queryConfiguration.BootstrapResolver);
                    if (queryConfiguration.BuiltInEndpoint == DnsEndpoint.RootServer || queryConfiguration.RequestFormat is DnsRequestFormat.DnsOverHttp3 or DnsRequestFormat.DnsOverGrpc or DnsRequestFormat.Multicast) {
                        throw new NotSupportedException($"Explicit bootstrap is not supported by {queryConfiguration.RequestFormat}.");
                    }
                }

                string? cacheKey = null;
                if (!dnsSecMaterialQuery && _cacheEnabled) {
                    cacheKey = DnsCacheKeyBuilder.Build(queryConfiguration, name, type, requestDnsSec,
                        validateDnsSec, returnAllTypes, typedRecords, parseTypedTxtRecords, MaxCacheTtl,
                        ignoreCertificateErrors);
                    if (!skipCacheRead && _cache.TryGet(cacheKey, RefreshCacheEarly, MaxStaleAge, out var cached, out bool refreshDue)) {
                        if (refreshDue) {
                            Configuration refreshConfiguration = queryConfiguration;
                            refreshConfiguration.WaitForCanceledStreamQueryDrain = true;
                            RefreshInBackground(FlightKey(cacheKey, refreshConfiguration), token => ResolveInternal(inputName, type,
                                requestDnsSec, validateDnsSec, returnAllTypes, maxRetries, retryDelayMs, typedRecords,
                                parseTypedTxtRecords, token, dnsSecMaterialQuery, refreshConfiguration, bypassSingleFlight: true,
                                suppressAudit: true, certificatePolicy: ignoreCertificateErrors, skipCacheRead: true));
                        }
                        cached.ResponseSource = DnsResponseSource.Cache;
                        cached.TransportElapsed = null;
                        FinalizeAuditEntry(auditEntry, cached, stopwatch, servedFromCache: true);
                        return cached;
                    }
                    if (!skipCacheRead && MaxStaleAge > TimeSpan.Zero
                        && _cache.TryGetStale(cacheKey, MaxStaleAge, lookupFailed: false, out DnsResponse? recentlyFailed)) {
                        FinalizeAuditEntry(auditEntry, recentlyFailed, stopwatch, servedFromCache: true);
                        return recentlyFailed;
                    }
                }

                if (cacheKey != null && !bypassSingleFlight) {
                    // Cached answers can be reused across deadlines; live execution cannot.
                    string executionKey = FlightKey(cacheKey, queryConfiguration);
                    queryConfiguration.WaitForCanceledStreamQueryDrain = true;
                    DnsResponse shared;
                    bool ownsFlight;
                    try {
                        (shared, ownsFlight) = await DnsQueryFlight<DnsResponse>.JoinAsync(_cacheInflight, executionKey,
                            token => ResolveInternal(inputName, type, requestDnsSec,
                                validateDnsSec, returnAllTypes, maxRetries, retryDelayMs, typedRecords, parseTypedTxtRecords,
                                token, dnsSecMaterialQuery, queryConfiguration, bypassSingleFlight: true,
                                suppressAudit: true, certificatePolicy: ignoreCertificateErrors), cancellationToken).ConfigureAwait(false);
                    } catch (DnsClientException exception) when (exception.Response != null) {
                        OfferStale(exception.Response, cacheKey);
                        throw;
                    }
                    DnsResponse result = shared.Clone();
                    OfferStale(result, cacheKey);
                    if (!ownsFlight && result.ResponseSource == DnsResponseSource.Network) {
                        result.ResponseSource = DnsResponseSource.CoalescedNetwork;
                    }
                    FinalizeAuditEntry(auditEntry, result, stopwatch,
                        result.Status != DnsResponseCode.NoError || !string.IsNullOrEmpty(result.Error)
                            ? new DnsClientException(result.Error ?? "DNS query failed", result)
                            : null,
                        servedFromCache: result.ServedFromCache);
                    return result;
                }

                DnsResponse response;
                bool wireValidationQuery = validateDnsSec || dnsSecMaterialQuery;
                if (queryConfiguration.BuiltInEndpoint == DnsEndpoint.RootServer) {
                    if (queryConfiguration.IterativeMaxHops <= 0) {
                        throw new ArgumentOutOfRangeException(nameof(queryConfiguration.IterativeMaxHops));
                    }
                    response = await ResolveFromRootCore(
                        name,
                        type,
                        servers: null,
                        queryConfiguration.IterativeMaxHops,
                        queryConfiguration.Port,
                        requestDnsSec,
                        validateDnsSec,
                        queryConfiguration.EnableQNameMinimization,
                        queryConfiguration.EdnsOptions?.CompactAnswersOk ?? true,
                        queryConfiguration.Rfc5011TrustAnchorStorePath,
                        queryConfiguration.DnsSecSignatureVerifier,
                        queryConfiguration.DnsSecTrustAnchors,
                        cancellationToken).ConfigureAwait(false);
                } else {
                    DnsResponse? bootstrapFailure = queryConfiguration.WireTransport == null && IsHttpBasedTransport(queryConfiguration.RequestFormat)
                        ? await PrepareHttpBootstrapAsync(queryConfiguration, name, type, cancellationToken).ConfigureAwait(false) : null;
                    if (bootstrapFailure != null) {
                        response = bootstrapFailure;
                    } else {
                        var transportClock = Stopwatch.StartNew();
                        // Get the HTTP client only for transports that can use it. Root iteration stays
                        // entirely on the shared wire engine and does not allocate an unused handler.
                        using HttpClientLease? queryLease = queryConfiguration.WireTransport == null && IsHttpBasedTransport(queryConfiguration.RequestFormat)
                            && queryConfiguration.RequestFormat != DnsRequestFormat.DnsOverGrpc
                            ? AcquireHttpClient(queryConfiguration, ignoreCertificateErrors) : null;
                        httpLease = queryLease;
                        HttpClient? queryClient = queryLease?.Client;
                        if (queryConfiguration.WireTransport != null) {
                            response = await ResolveOptionalWireTransportAsync(queryConfiguration, name, type,
                                requestDnsSec, wireValidationQuery, cancellationToken).ConfigureAwait(false);
                        } else if (queryConfiguration.RequestFormat == DnsRequestFormat.DnsOverHttpsJSON) {
                            response = wireValidationQuery
                                ? await queryClient!.ResolveWireFormatGet(name, type, requestDnsSec, true, Debug, queryConfiguration, cancellationToken, useStandardDnsQueryPath: true).ConfigureAwait(false)
                                : await queryClient!.ResolveJsonFormat(name, type, requestDnsSec, false, Debug, queryConfiguration, cancellationToken).ConfigureAwait(false);
                        } else if (queryConfiguration.RequestFormat == DnsRequestFormat.DnsOverHttps) {
                            response = await queryClient!.ResolveWireFormatGet(name, type, requestDnsSec, wireValidationQuery, Debug, queryConfiguration, cancellationToken).ConfigureAwait(false);
                        } else if (queryConfiguration.RequestFormat == DnsRequestFormat.DnsOverHttpsPOST ||
                                   queryConfiguration.RequestFormat == DnsRequestFormat.DnsOverHttpsWirePost) {
                            response = await queryClient!.ResolveWireFormatPost(name, type, requestDnsSec, wireValidationQuery, Debug, queryConfiguration, cancellationToken).ConfigureAwait(false);
                        } else if (queryConfiguration.RequestFormat == DnsRequestFormat.DnsOverHttpsJSONPOST) {
                            response = wireValidationQuery
                                ? await queryClient!.ResolveWireFormatGet(name, type, requestDnsSec, true, Debug, queryConfiguration, cancellationToken, useStandardDnsQueryPath: true).ConfigureAwait(false)
                                : await queryClient!.ResolveJsonFormatPost(name, type, requestDnsSec, false, Debug, queryConfiguration, cancellationToken).ConfigureAwait(false);
                        } else if (queryConfiguration.RequestFormat == DnsRequestFormat.ObliviousDnsOverHttps) {
                            throw new NotSupportedException("Oblivious DNS-over-HTTPS requires HPKE encapsulation and is not implemented by the dependency-free core package.");
                        } else if (queryConfiguration.RequestFormat == DnsRequestFormat.DnsOverHttp2) {
                            response = await queryClient!.ResolveWireFormatHttp2(name, type, requestDnsSec, wireValidationQuery, Debug, queryConfiguration, cancellationToken).ConfigureAwait(false);
                        } else if (queryConfiguration.RequestFormat == DnsRequestFormat.DnsOverHttp3) {
#if NET8_0_OR_GREATER
                    response = await queryClient!.ResolveWireFormatHttp3(name, type, requestDnsSec, wireValidationQuery, Debug, queryConfiguration, cancellationToken).ConfigureAwait(false);
#else
                            throw new DnsClientException("DNS over HTTP/3 is not supported on this platform.");
#endif
                        } else if (queryConfiguration.RequestFormat == DnsRequestFormat.DnsOverGrpc) {
#if NET8_0_OR_GREATER
                    response = await DnsWireResolveGrpc.ResolveWireFormatGrpc(queryConfiguration.Hostname!, queryConfiguration.Port, name, type, requestDnsSec, wireValidationQuery, Debug, queryConfiguration, cancellationToken).ConfigureAwait(false);
#else
                            throw new DnsClientException("DNS over gRPC is not supported on this platform.");
#endif
                        } else if (queryConfiguration.RequestFormat == DnsRequestFormat.DnsOverTLS) {
                            response = await DnsWireResolveDot.ResolveWireFormatDoT(queryConfiguration.Hostname!, queryConfiguration.Port, name, type, requestDnsSec, wireValidationQuery, Debug, queryConfiguration, ignoreCertificateErrors, cancellationToken,
                                queryConfiguration.EnableTcpConnectionReuse ? _streamConnectionPool : null).ConfigureAwait(false);
                        } else if (queryConfiguration.RequestFormat == DnsRequestFormat.DnsOverQuic) {
#if NET8_0_OR_GREATER
                if (OperatingSystem.IsWindows() || OperatingSystem.IsLinux() || OperatingSystem.IsMacOS()) {
                        response = await DnsWireResolveQuic.ResolveWireFormatQuic(queryConfiguration.Hostname!, queryConfiguration.Port, name, type, requestDnsSec, wireValidationQuery, Debug, queryConfiguration, cancellationToken, _quicConnectionPool).ConfigureAwait(false);
                } else {
                    response = new DnsResponse {
                        Questions = [ new DnsQuestion { Name = name, RequestFormat = DnsRequestFormat.DnsOverQuic, Type = type, OriginalName = name } ],
                        Status = DnsResponseCode.NotImplemented
                    };
                    response.AddServerDetails(queryConfiguration);
                    response.Error = "DNS over QUIC is not supported on this platform.";
                }
#else
                            throw new DnsClientException("DNS over QUIC is not supported on this platform.");
#endif
                        } else if (queryConfiguration.RequestFormat == DnsRequestFormat.DnsOverTCP) {
                            response = await DnsWireResolveTcp.ResolveWireFormatTcp(queryConfiguration.Hostname!, queryConfiguration.Port, name, type, requestDnsSec, wireValidationQuery, Debug, queryConfiguration, cancellationToken,
                                queryConfiguration.EnableTcpConnectionReuse ? _streamConnectionPool : null).ConfigureAwait(false);
                        } else if (queryConfiguration.RequestFormat == DnsRequestFormat.DnsOverUDP) {
                            response = await DnsWireResolveUdp.ResolveWireFormatUdp(queryConfiguration.Hostname!, queryConfiguration.Port, name, type, requestDnsSec, wireValidationQuery, Debug, queryConfiguration, 1, cancellationToken,
                                queryConfiguration.EnableTcpConnectionReuse ? _streamConnectionPool : null).ConfigureAwait(false);
                        } else if (queryConfiguration.RequestFormat == DnsRequestFormat.Multicast) {
                            response = await DnsWireResolveMulticast.ResolveWireFormatMulticast(queryConfiguration.Hostname!, queryConfiguration.Port, name, type, requestDnsSec, wireValidationQuery, Debug, queryConfiguration, cancellationToken).ConfigureAwait(false);
                        } else if (queryConfiguration.RequestFormat == DnsRequestFormat.DnsCrypt ||
                                   queryConfiguration.RequestFormat == DnsRequestFormat.DnsCryptRelay) {
                            throw new NotSupportedException("DNSCrypt v2 is reserved for an optional protocol package and is not implemented by the core package.");
                        } else {
                            throw new DnsClientException($"Invalid RequestFormat: {queryConfiguration.RequestFormat}");
                        }
                        transportClock.Stop();
                        response.TransportElapsed = transportClock.Elapsed;
                        queryLease?.RecordOutcome(response);
                        if (response.ErrorCode is DnsQueryErrorCode.Timeout or DnsQueryErrorCode.Network) {
                            EndpointConfiguration.MarkHostnameUnavailable(queryConfiguration.Hostname);
                        }
                    }
                }
                if (validateDnsSec && !dnsSecMaterialQuery
                    && queryConfiguration.BuiltInEndpoint != DnsEndpoint.RootServer) {
                    await ValidateDnsSecResponseAsync(response, name, type, queryConfiguration,
                        retryDelayMs, ignoreCertificateErrors, cancellationToken).ConfigureAwait(false);
                }

                // Cache lifetime is determined by the complete answer. In particular, an address
                // reached through a CNAME must not outlive the alias RRset merely because callers
                // requested an answer projection that hides the CNAME.
                TimeSpan cacheTtl = GetCacheTtl(response, name, type);

                // Validate the complete wire answer first, then apply the caller's projection.
                ApplyAnswerProjection(response, name, type, returnAllTypes);

                if (typedRecords) {
                    response.PopulateTypedRecords(parseTypedTxtRecords);
                }
                response.RefreshDerivedData();

                if (!dnsSecMaterialQuery && _cacheEnabled) {
                    TimeSpan ttl = cacheTtl;
                    if (ttl > MaxCacheTtl) ttl = MaxCacheTtl;

                    if (ttl > TimeSpan.Zero) {
                        _cache.Set(cacheKey!, response, ttl, name, type,
                            // An old negative answer could end a search through several domains too early.
                            response.Status == DnsResponseCode.NoError && response.RequestedAnswerPresent ? MaxStaleAge : TimeSpan.Zero);
                    }
                }

                response.ResponseSource = DnsResponseSource.Network;

                FinalizeAuditEntry(
                    auditEntry,
                    response,
                    stopwatch,
                    response.Status != DnsResponseCode.NoError || !string.IsNullOrEmpty(response.Error)
                        ? new DnsClientException(response.Error ?? "DNS query failed", response)
                        : null);

                if (response.RoundTripTime <= TimeSpan.Zero) {
                    response.RoundTripTime = stopwatch.Elapsed;
                }

                return response;
            } catch (Exception ex) {
                if (!cancellationToken.IsCancellationRequested
                    && DnsQueryDiagnostics.ClassifyFailure(ex) is DnsQueryErrorCode.Timeout or DnsQueryErrorCode.Network) {
                    EndpointConfiguration.MarkHostnameUnavailable(queryConfiguration?.Hostname);
                }
                if (ex is DnsClientException) {
                    // Raised for an HTTP response that was refused, so the connection works.
                    httpLease?.RecordAnswer(this);
                }
                FinalizeAuditException(auditEntry, ex, stopwatch);
                throw;
            }
        }

        private static string FlightKey(string cacheKey, Configuration configuration) =>
            cacheKey + "timeout:" + configuration.TimeOut.ToString(CultureInfo.InvariantCulture);

        internal static void ApplyAnswerProjection(
            DnsResponse response,
            string queryName,
            DnsRecordType type,
            bool returnAllTypes) {
            string? requestedOwner = FindRequestedAnswerOwner(response, queryName, type);
            response.RequestedAnswerPresent = requestedOwner != null;
            DnsAnswer[] allAnswers = response.Answers ?? Array.Empty<DnsAnswer>();
            if (returnAllTypes || type == DnsRecordType.ANY) {
                response.Answers = allAnswers;
                return;
            }

            int matchingCount = 0;
            for (int index = 0; index < allAnswers.Length; index++) {
                if (allAnswers[index].Type == type && requestedOwner != null
                    && CanonicalAnswerName(allAnswers[index].Name) == requestedOwner) matchingCount++;
            }
            if (matchingCount == allAnswers.Length) {
                response.Answers = allAnswers;
                return;
            }

            var matchingAnswers = new DnsAnswer[matchingCount];
            int targetIndex = 0;
            for (int index = 0; index < allAnswers.Length; index++) {
                if (allAnswers[index].Type == type && requestedOwner != null
                    && CanonicalAnswerName(allAnswers[index].Name) == requestedOwner) {
                    matchingAnswers[targetIndex++] = allAnswers[index];
                }
            }
            response.Answers = matchingAnswers;
        }

        /// <summary>Bounds complete positive or SOA-backed negative answers before projection.</summary>
        internal static TimeSpan GetCacheTtl(DnsResponse response, string name, DnsRecordType type) {
            // A cut-off answer is incomplete, so the next caller asks again.
            if (response.IsTruncated || response.Status != DnsResponseCode.NoError && response.Status != DnsResponseCode.NXDomain) {
                return TimeSpan.Zero;
            }

            if (response.Status == DnsResponseCode.NoError && HasRequestedAnswer(response, name, type)) {
                int minimum = response.Answers.Min(answer => Math.Max(0, answer.TTL));
                return minimum == 0 ? TimeSpan.Zero : TimeSpan.FromSeconds(minimum);
            }

            // NXDOMAIN and CNAME-to-NODATA responses can contain aliases in Answer.
            // Their negative result still needs an SOA, bounded by both SOA TTL and
            // MINIMUM (RFC 2308), and cannot outlive an alias or retained denial proof.
            DnsAnswer soa = (response.Authorities ?? Array.Empty<DnsAnswer>())
                .FirstOrDefault(answer => answer.Type == DnsRecordType.SOA);
            if (soa.Type != DnsRecordType.SOA) return TimeSpan.Zero;
            string[] parts = soa.DataRaw.Split(new[] { ' ' }, StringSplitOptions.RemoveEmptyEntries);
            if (parts.Length < 7 || !uint.TryParse(parts[parts.Length - 1], out uint minimumTtl)) return TimeSpan.Zero;
            uint soaTtl = (uint)Math.Max(0, soa.TTL);
            uint seconds = Math.Min(soaTtl, minimumTtl);
            foreach (DnsAnswer record in (response.Answers ?? Array.Empty<DnsAnswer>())
                .Concat(response.Authorities ?? Array.Empty<DnsAnswer>())) {
                if (record.Type is DnsRecordType.CNAME or DnsRecordType.DNAME
                    or DnsRecordType.NSEC or DnsRecordType.NSEC3 or DnsRecordType.RRSIG) {
                    seconds = Math.Min(seconds, (uint)Math.Max(0, record.TTL));
                }
            }
            return seconds == 0 ? TimeSpan.Zero : TimeSpan.FromSeconds(seconds);
        }

        private void CaptureAuditConfiguration(AuditEntry? auditEntry, Configuration? configuration = null) {
            if (auditEntry == null) {
                return;
            }

            Configuration selectedConfiguration = configuration ?? EndpointConfiguration;
            auditEntry.SelectionStrategy = selectedConfiguration.SelectionStrategy;
            auditEntry.RequestFormat = selectedConfiguration.RequestFormat;
            auditEntry.ResolverHost = selectedConfiguration.BaseUri?.Host ?? selectedConfiguration.Hostname;
            auditEntry.ResolverPort = selectedConfiguration.BaseUri?.Port ?? selectedConfiguration.Port;
        }

        private void FinalizeAuditEntry(AuditEntry? auditEntry, DnsResponse response, Stopwatch stopwatch, Exception? exception = null, bool servedFromCache = false) {
            if (auditEntry == null) {
                return;
            }

            if (exception == null && (response.Status != DnsResponseCode.NoError || !string.IsNullOrEmpty(response.Error))) {
                exception = new DnsClientException(response.Error ?? "DNS query failed", response);
            }

            auditEntry.Response = response;
            auditEntry.Exception = exception;
            auditEntry.Duration = stopwatch.Elapsed;
            auditEntry.ServedFromCache = servedFromCache;
            auditEntry.AttemptNumber = Interlocked.Increment(ref _auditAttemptCounter);
            auditEntry.UsedTransport = response.UsedTransport;
            _lastAuditEntryContext.Value = auditEntry;
            _auditTrail.Enqueue(auditEntry);
        }

        private void FinalizeAuditException(AuditEntry? auditEntry, Exception ex, Stopwatch stopwatch) {
            if (auditEntry == null) {
                return;
            }

            auditEntry.Duration = stopwatch.Elapsed;
            auditEntry.Exception = ex;
            auditEntry.AttemptNumber = Interlocked.Increment(ref _auditAttemptCounter);
            if (ex is DnsClientException dnsEx && dnsEx.Response != null) {
                auditEntry.Response = dnsEx.Response;
                auditEntry.UsedTransport = dnsEx.Response.UsedTransport;
            }
            _lastAuditEntryContext.Value = auditEntry;
            _auditTrail.Enqueue(auditEntry);
        }

        private void HandleRetry(string reason, string? failedHost) {
            AuditEntry? auditEntry = GetCurrentAuditEntry();
            if (auditEntry != null) {
                AppendRetryReason(auditEntry, reason);
            }

            if (EndpointConfiguration.SelectionStrategy == DnsSelectionStrategy.Failover) {
                string? previousHost = failedHost ?? EndpointConfiguration.Hostname;
                EndpointConfiguration.AdvancePastHostname(failedHost);
                EndpointConfiguration.SelectHostNameStrategy();
                if (auditEntry != null) {
                    AppendRetryReason(auditEntry, $"failover {previousHost ?? "(unknown)"} -> {EndpointConfiguration.Hostname ?? "(unknown)"}");
                }
            }
        }

        private AuditEntry? GetCurrentAuditEntry() {
            if (_lastAuditEntryContext.Value != null) {
                return _lastAuditEntryContext.Value;
            }

            AuditEntry? last = null;
            foreach (AuditEntry entry in _auditTrail) {
                last = entry;
            }

            return last;
        }

        private static void AppendRetryReason(AuditEntry auditEntry, string detail) {
            if (string.IsNullOrWhiteSpace(detail)) {
                return;
            }

            auditEntry.RetryReason = string.IsNullOrWhiteSpace(auditEntry.RetryReason)
                ? detail
                : $"{auditEntry.RetryReason}; {detail}";
        }

        /// <summary>
        /// Resolves a domain name using DNS over HTTPS. This method provides full control over the output. Synchronous version.
        /// </summary>
        /// <param name="name">The fully qualified domain name (FQDN) to resolve. Example: <c>foo.bar.example.com</c></param>
        /// <param name="type">The DNS resource type to resolve. By default, this is the <c>A</c> record.</param>
        /// <param name="requestDnsSec">Whether to request DNSSEC data in the response. When requested, it will be accessible under the <see cref="DnsAnswer"/> array.</param>
        /// <param name="validateDnsSec">Whether to validate DNSSEC data.</param>
        /// <param name="returnAllTypes">Whether to return all DNS record types in the response as returned by provider. When set to <c>true</c>, the <see cref="DnsResponse.Answers"/> array will contain all types.</param>
        /// <param name="retryOnTransient">Whether to retry on transient errors.</param>
        /// <param name="maxRetries">The maximum number of retries.</param>
        /// <param name="retryDelayMs">The delay between retries in milliseconds.</param>
        /// <param name="typedRecords">Return answers as typed records.</param>
        /// <param name="parseTypedTxtRecords">Whether to parse TXT records into specialized types (DMARC, SPF, etc.). When false, returns simple TXT records.</param>
        /// <returns>The DNS response.</returns>
        /// <exception cref="DnsClientException">Thrown when an invalid RequestFormat is provided.</exception>
        /// <exception cref="ArgumentNullException">Thrown when the provided name is null or empty.</exception>
        public DnsResponse ResolveSync(string name, DnsRecordType type = DnsRecordType.A, bool requestDnsSec = false, bool validateDnsSec = false, bool returnAllTypes = false, bool retryOnTransient = true, int maxRetries = 3, int retryDelayMs = 100, bool typedRecords = false, bool parseTypedTxtRecords = false) {
            return Resolve(name, type, requestDnsSec, validateDnsSec, returnAllTypes, retryOnTransient, maxRetries, retryDelayMs, typedRecords, parseTypedTxtRecords).RunSync();
        }

        /// <summary>
        /// Resolves multiple DNS resource types for a domain name in parallel using DNS over HTTPS.
        /// </summary>
        /// <param name="name">The fully qualified domain name (FQDN) to resolve. Example: <c>foo.bar.example.com</c></param>
        /// <param name="types">The array of DNS resource record types to resolve. By default, this is the <c>A</c> record.</param>
        /// <param name="requestDnsSec">Whether to request DNSSEC data in the response. When requested, it will be accessible under the <see cref="DnsAnswer"/> array.</param>
        /// <param name="validateDnsSec">Whether to validate DNSSEC data.</param>
        /// <param name="returnAllTypes">Whether to return all DNS record types in the response as returned by provider. When set to <c>true</c>, the <see cref="DnsResponse.Answers"/> array will contain all types.</param>
        /// <param name="retryOnTransient">Whether to retry on transient errors.</param>
        /// <param name="maxRetries">The maximum number of retries.</param>
        /// <param name="retryDelayMs">The delay between retries in milliseconds.</param>
        /// <param name="typedRecords">Return answers as typed records.</param>
        /// <param name="parseTypedTxtRecords">Whether to parse TXT records into specialized types (DMARC, SPF, etc.). When false, returns simple TXT records.</param>
        /// <param name="cancellationToken">Token used to cancel the operation.</param>
        /// <returns>A task that represents the asynchronous operation. The task result contains an array of DNS responses.</returns>
        /// <exception cref="DnsClientException">Thrown when an invalid RequestFormat is provided.</exception>
        /// <exception cref="ArgumentNullException">Thrown when the provided name is null or empty.</exception>
        public async Task<DnsResponse[]> Resolve(string name, DnsRecordType[] types, bool requestDnsSec = false, bool validateDnsSec = false, bool returnAllTypes = false, bool retryOnTransient = true, int maxRetries = 3, int retryDelayMs = 200, bool typedRecords = false, bool parseTypedTxtRecords = false, CancellationToken cancellationToken = default) {
            Task<DnsResponse>[] tasks = new Task<DnsResponse>[types.Length];
            for (int i = 0; i < tasks.Length; i++) {
                tasks[i] = Resolve(name, types[i], requestDnsSec, validateDnsSec, returnAllTypes, retryOnTransient, maxRetries, retryDelayMs, typedRecords, parseTypedTxtRecords, cancellationToken);
            }

            await Task.WhenAll(tasks).ConfigureAwait(false);

            DnsResponse[] responses = new DnsResponse[tasks.Length];

            for (int i = 0; i < tasks.Length; i++) {
                responses[i] = await tasks[i].ConfigureAwait(false);
            }

            return responses;
        }

        /// <summary>
        /// Resolves multiple DNS resource types for a domain name in parallel using DNS over HTTPS. Synchronous version.
        /// </summary>
        /// <param name="name">The fully qualified domain name (FQDN) to resolve. Example: <c>foo.bar.example.com</c></param>
        /// <param name="types">The array of DNS resource record types to resolve. By default, this is the <c>A</c> record.</param>
        /// <param name="requestDnsSec">Whether to request DNSSEC data in the response. When requested, it will be accessible under the <see cref="DnsAnswer"/> array.</param>
        /// <param name="validateDnsSec">Whether to validate DNSSEC data.</param>
        /// <param name="returnAllTypes">Whether to return all DNS record types in the response as returned by provider. When set to <c>true</c>, the <see cref="DnsResponse.Answers"/> array will contain all types.</param>
        /// <param name="retryOnTransient">Whether to retry on transient errors.</param>
        /// <param name="maxRetries">The maximum number of retries.</param>
        /// <param name="retryDelayMs">The delay between retries in milliseconds.</param>
        /// <param name="typedRecords">Return answers as typed records.</param>
        /// <param name="parseTypedTxtRecords">Whether to parse TXT records into specialized types (DMARC, SPF, etc.). When false, returns simple TXT records.</param>
        /// <returns>An array of DNS responses.</returns>
        /// <exception cref="DnsClientException">Thrown when an invalid RequestFormat is provided.</exception>
        /// <exception cref="ArgumentNullException">Thrown when the provided name is null or empty.</exception>
        public DnsResponse[] ResolveSync(string name, DnsRecordType[] types, bool requestDnsSec = false, bool validateDnsSec = false, bool returnAllTypes = false, bool retryOnTransient = true, int maxRetries = 3, int retryDelayMs = 200, bool typedRecords = false, bool parseTypedTxtRecords = false) {
            return Resolve(name, types, requestDnsSec, validateDnsSec, returnAllTypes, retryOnTransient, maxRetries, retryDelayMs, typedRecords, parseTypedTxtRecords).RunSync();
        }

        /// <summary>
        /// Resolves multiple domain names for multiple DNS record types in parallel using DNS over HTTPS.
        /// </summary>
        /// <param name="names">The array of domain names to resolve.</param>
        /// <param name="types">The array of DNS resource record types to resolve.</param>
        /// <param name="requestDnsSec">Whether to request DNSSEC data in the response. When requested, it will be accessible under the <see cref="DnsAnswer"/> array.</param>
        /// <param name="validateDnsSec">Whether to validate DNSSEC data.</param>
        /// <param name="returnAllTypes">Whether to return all DNS record types in the response as returned by provider. When set to <c>true</c>, the <see cref="DnsResponse.Answers"/> array will contain all types.</param>
        /// <param name="retryOnTransient">Whether to retry on transient errors.</param>
        /// <param name="maxRetries">The maximum number of retries.</param>
        /// <param name="retryDelayMs">The delay between retries in milliseconds.</param>
        /// <param name="typedRecords">Return answers as typed records.</param>
        /// <param name="parseTypedTxtRecords">Whether to parse TXT records into specialized types (DMARC, SPF, etc.). When false, returns simple TXT records.</param>
        /// <param name="cancellationToken">Token used to cancel the operation.</param>
        /// <returns>A task that represents the asynchronous operation. The task result contains an array of DNS responses.</returns>
        public async Task<DnsResponse[]> Resolve(string[] names, DnsRecordType[] types, bool requestDnsSec = false, bool validateDnsSec = false, bool returnAllTypes = false, bool retryOnTransient = true, int maxRetries = 3, int retryDelayMs = 200, bool typedRecords = false, bool parseTypedTxtRecords = false, CancellationToken cancellationToken = default) {
            int total = names.Length * types.Length;
            if (EndpointConfiguration.MaxConcurrency is null || EndpointConfiguration.MaxConcurrency <= 0 || EndpointConfiguration.MaxConcurrency >= total) {
                var tasksUnbounded = new List<Task<DnsResponse>>();
                foreach (var name in names) {
                    foreach (var type in types) {
                        tasksUnbounded.Add(Resolve(name, type, requestDnsSec, validateDnsSec, returnAllTypes, retryOnTransient, maxRetries, retryDelayMs, typedRecords, parseTypedTxtRecords, cancellationToken));
                    }
                }
                return await Task.WhenAll(tasksUnbounded).ConfigureAwait(false);
            }

            var responses = new DnsResponse[total];
            using var semaphore = new System.Threading.SemaphoreSlim(EndpointConfiguration.MaxConcurrency.Value);
            var tasks = new List<Task>(total);

            async Task RunOneAsync(int idx, string queryName, DnsRecordType queryType) {
                await semaphore.WaitAsync(cancellationToken).ConfigureAwait(false);
                try {
                    responses[idx] = await Resolve(queryName, queryType, requestDnsSec, validateDnsSec, returnAllTypes, retryOnTransient, maxRetries, retryDelayMs, typedRecords, parseTypedTxtRecords, cancellationToken).ConfigureAwait(false);
                } finally {
                    semaphore.Release();
                }
            }

            int index = 0;
            for (int i = 0; i < names.Length; i++) {
                for (int j = 0; j < types.Length; j++) {
                    var idx = index++;
                    var name = names[i];
                    var type = types[j];
                    tasks.Add(RunOneAsync(idx, name, type));
                }
            }
            await Task.WhenAll(tasks).ConfigureAwait(false);
            return responses;
        }

        /// <summary>
        /// Resolves multiple domain names for multiple DNS record types in parallel using DNS over HTTPS. Synchronous version.
        /// </summary>
        /// <param name="names">The array of domain names to resolve.</param>
        /// <param name="types">The array of DNS resource record types to resolve.</param>
        /// <param name="requestDnsSec">Whether to request DNSSEC data in the response. When requested, it will be accessible under the <see cref="DnsAnswer"/> array.</param>
        /// <param name="validateDnsSec">Whether to validate DNSSEC data.</param>
        /// <param name="returnAllTypes">Whether to return all DNS record types in the response as returned by provider. When set to <c>true</c>, the <see cref="DnsResponse.Answers"/> array will contain all types.</param>
        /// <param name="retryOnTransient">Whether to retry on transient errors.</param>
        /// <param name="maxRetries">The maximum number of retries.</param>
        /// <param name="retryDelayMs">The delay between retries in milliseconds.</param>
        /// <param name="typedRecords">Return answers as typed records.</param>
        /// <param name="parseTypedTxtRecords">Whether to parse TXT records into specialized types (DMARC, SPF, etc.). When false, returns simple TXT records.</param>
        /// <returns>An array of DNS responses.</returns>
        public DnsResponse[] ResolveSync(string[] names, DnsRecordType[] types, bool requestDnsSec = false, bool validateDnsSec = false, bool returnAllTypes = false, bool retryOnTransient = true, int maxRetries = 3, int retryDelayMs = 200, bool typedRecords = false, bool parseTypedTxtRecords = false) {
            return Resolve(names, types, requestDnsSec, validateDnsSec, returnAllTypes, retryOnTransient, maxRetries, retryDelayMs, typedRecords, parseTypedTxtRecords).RunSync();
        }

        /// <summary>
        /// Resolves multiple domain names for single DNS record type in parallel using DNS over HTTPS.
        /// </summary>
        /// <param name="names">The names.</param>
        /// <param name="type">The type.</param>
        /// <param name="requestDnsSec">if set to <c>true</c> [request DNS sec].</param>
        /// <param name="validateDnsSec">if set to <c>true</c> [validate DNS sec].</param>
        /// <param name="returnAllTypes">Whether to return all DNS record types in the response as returned by provider. When set to <c>true</c>, the <see cref="DnsResponse.Answers"/> array will contain all types.</param>
        /// <param name="retryOnTransient">Whether to retry on transient errors.</param>
        /// <param name="maxRetries">The maximum number of retries.</param>
        /// <param name="retryDelayMs">The delay between retries in milliseconds.</param>
        /// <param name="typedRecords">Return answers as typed records.</param>
        /// <param name="parseTypedTxtRecords">Whether to parse TXT records into specialized types (DMARC, SPF, etc.). When false, returns simple TXT records.</param>
        /// <param name="cancellationToken">Token used to cancel the operation.</param>
        /// <returns>The array of DNS responses from all queries.</returns>
        public async Task<DnsResponse[]> Resolve(string[] names, DnsRecordType type, bool requestDnsSec = false, bool validateDnsSec = false, bool returnAllTypes = false, bool retryOnTransient = true, int maxRetries = 3, int retryDelayMs = 200, bool typedRecords = false, bool parseTypedTxtRecords = false, CancellationToken cancellationToken = default) {
            int total = names.Length;
            if (EndpointConfiguration.MaxConcurrency is null || EndpointConfiguration.MaxConcurrency <= 0 || EndpointConfiguration.MaxConcurrency >= total) {
                var tasksUnbounded = new List<Task<DnsResponse>>();
                foreach (var name in names) {
                    tasksUnbounded.Add(Resolve(name, type, requestDnsSec, validateDnsSec, returnAllTypes, retryOnTransient, maxRetries, retryDelayMs, typedRecords, parseTypedTxtRecords, cancellationToken));
                }
                return await Task.WhenAll(tasksUnbounded).ConfigureAwait(false);
            }

            var responses = new DnsResponse[total];
            using var semaphore = new System.Threading.SemaphoreSlim(EndpointConfiguration.MaxConcurrency.Value);
            var tasks = new List<Task>(total);

            async Task RunOneAsync(int idx, string queryName) {
                await semaphore.WaitAsync(cancellationToken).ConfigureAwait(false);
                try {
                    responses[idx] = await Resolve(queryName, type, requestDnsSec, validateDnsSec, returnAllTypes, retryOnTransient, maxRetries, retryDelayMs, typedRecords, parseTypedTxtRecords, cancellationToken).ConfigureAwait(false);
                } finally {
                    semaphore.Release();
                }
            }

            for (int i = 0; i < names.Length; i++) {
                var idx = i;
                var name = names[idx];
                tasks.Add(RunOneAsync(idx, name));
            }
            await Task.WhenAll(tasks).ConfigureAwait(false);
            return responses;
        }

        /// <summary>
        /// Resolves multiple domain names for single DNS record type in parallel using DNS over HTTPS. Synchronous version.
        /// </summary>
        /// <param name="names">The names.</param>
        /// <param name="type">The type.</param>
        /// <param name="requestDnsSec">if set to <c>true</c> [request DNS sec].</param>
        /// <param name="validateDnsSec">if set to <c>true</c> [validate DNS sec].</param>
        /// <param name="returnAllTypes">Whether to return all DNS record types in the response as returned by provider. When set to <c>true</c>, the <see cref="DnsResponse.Answers"/> array will contain all types.</param>
        /// <param name="retryOnTransient">Whether to retry on transient errors.</param>
        /// <param name="maxRetries">The maximum number of retries.</param>
        /// <param name="retryDelayMs">The delay between retries in milliseconds.</param>
        /// <param name="typedRecords">Return answers as typed records.</param>
        /// <param name="parseTypedTxtRecords">Whether to parse TXT records into specialized types (DMARC, SPF, etc.). When false, returns simple TXT records.</param>
        /// <returns>An array of DNS responses.</returns>
        public DnsResponse[] ResolveSync(string[] names, DnsRecordType type, bool requestDnsSec = false, bool validateDnsSec = false, bool returnAllTypes = false, bool retryOnTransient = true, int maxRetries = 3, int retryDelayMs = 200, bool typedRecords = false, bool parseTypedTxtRecords = false) {
            return Resolve(names, type, requestDnsSec, validateDnsSec, returnAllTypes, retryOnTransient, maxRetries, retryDelayMs, typedRecords, parseTypedTxtRecords).RunSync();
        }

        /// <summary>
        /// Resolves a domain name pattern by expanding wildcards into multiple queries.
        /// Supported patterns include numeric ranges like <c>server[1-3].example.com</c>
        /// and brace expansions such as <c>host{a,b}.example.com</c>.
        /// </summary>
        /// <param name="pattern">The pattern containing wildcards.</param>
        /// <param name="type">The DNS resource type to resolve.</param>
        /// <param name="requestDnsSec">Whether to request DNSSEC data.</param>
        /// <param name="validateDnsSec">Whether to validate DNSSEC data.</param>
        /// <param name="returnAllTypes">Whether to return all record types.</param>
        /// <param name="retryOnTransient">Whether to retry on transient errors.</param>
        /// <param name="maxRetries">Maximum number of retries.</param>
        /// <param name="retryDelayMs">Delay between retries in milliseconds.</param>
        /// <param name="typedRecords">Return answers as typed records.</param>
        /// <param name="parseTypedTxtRecords">Whether to parse TXT records into specialized types (DMARC, SPF, etc.). When false, returns simple TXT records.</param>
        /// <param name="cancellationToken">Token used to cancel the operation.</param>
        /// <returns>Array of DNS responses for each expanded query.</returns>
        public async Task<DnsResponse[]> ResolvePattern(
            string pattern,
            DnsRecordType type = DnsRecordType.A,
            bool requestDnsSec = false,
            bool validateDnsSec = false,
            bool returnAllTypes = false,
            bool retryOnTransient = true,
            int maxRetries = 3,
            int retryDelayMs = 200,
            bool typedRecords = false,
            bool parseTypedTxtRecords = false,
            CancellationToken cancellationToken = default) {
            string[] names = ExpandPattern(pattern).ToArray();
            return await Resolve(names, type, requestDnsSec, validateDnsSec, returnAllTypes, retryOnTransient, maxRetries, retryDelayMs, typedRecords, parseTypedTxtRecords, cancellationToken).ConfigureAwait(false);
        }

        /// <summary>
        /// Expands a pattern containing brace or range expressions into a set of DNS names.
        /// </summary>
        /// <param name="pattern">The pattern which may contain brace expressions or numeric ranges.</param>
        /// <returns>An enumeration of expanded names.</returns>
        public static IEnumerable<string> ExpandPattern(string pattern) {
            if (string.IsNullOrEmpty(pattern)) yield break;

            var braceIndex = pattern.IndexOf('{');
            if (braceIndex >= 0) {
                int closing = FindClosingBrace(pattern, braceIndex);
                if (closing > braceIndex) {
                    string before = pattern.Substring(0, braceIndex);
                    string after = pattern.Substring(closing + 1);
                    string inner = pattern.Substring(braceIndex + 1, closing - braceIndex - 1);

                    IEnumerable<string> replacements;
                    var range = Regex.Match(inner, "^(\\d+)\\.\\.(\\d+)$");
                    if (range.Success) {
                        int start = int.Parse(range.Groups[1].Value, CultureInfo.InvariantCulture);
                        int end = int.Parse(range.Groups[2].Value, CultureInfo.InvariantCulture);
                        int width = range.Groups[1].Value.Length;
                        replacements = Enumerable.Range(start, end - start + 1)
                            .Select(i => i.ToString($"D{width}"));
                    } else {
                        replacements = inner.Split(',');
                    }

                    foreach (var rep in replacements) {
                        foreach (var s in ExpandPattern(before + rep + after))
                            yield return s;
                    }
                    yield break;
                }
            }

            var square = Regex.Match(pattern, "\\[(\\d+)-(\\d+)\\]");
            if (square.Success) {
                string before = pattern.Substring(0, square.Index);
                string after = pattern.Substring(square.Index + square.Length);
                int start = int.Parse(square.Groups[1].Value, CultureInfo.InvariantCulture);
                int end = int.Parse(square.Groups[2].Value, CultureInfo.InvariantCulture);
                int width = square.Groups[1].Value.Length;
                for (int i = start; i <= end; i++) {
                    foreach (var s in ExpandPattern(before + i.ToString($"D{width}") + after))
                        yield return s;
                }
                yield break;
            }

            int starIndex = pattern.IndexOf('*');
            if (starIndex >= 0) {
                string before = pattern.Substring(0, starIndex);
                string after = pattern.Substring(starIndex + 1);
                for (int i = 0; i <= 9; i++) {
                    foreach (var s in ExpandPattern(before + i + after))
                        yield return s;
                }
                yield break;
            }

            yield return pattern;
        }

        private static int FindClosingBrace(string pattern, int openIndex) {
            int depth = pattern[openIndex] == '{' ? 1 : 0;
            for (int i = openIndex + 1; i < pattern.Length; i++) {
                char c = pattern[i];
                if (c == '{') {
                    depth++;
                } else if (c == '}') {
                    depth--;
                    if (depth == 0) {
                        return i;
                    }
                }
            }

            return -1;
        }
    }
}
