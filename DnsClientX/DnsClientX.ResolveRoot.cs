using System;
using System.Collections.Generic;
using System.Diagnostics;
using System.Linq;
using System.Net;
using System.Threading;
using System.Threading.Tasks;

namespace DnsClientX {
    /// <summary>
    /// Partial <see cref="ClientX"/> class implementing non-recursive resolution from a root-server seed set.
    /// </summary>
    public partial class ClientX {
        // A referral can name many servers without addresses, and each of those names can lead to another such
        // referral (NXNSAttack, CVE-2020-12662). These limits keep one attempt from flooding other servers.
        private const int MaxRootQueries = 200;
        private const int MaxRootDnsSecQueries = 800;
        private const int MaxNameServersPerReferral = 5;
        private const int EnoughNameServersPerReferral = 3;
        private const int MaxNameServerLookupDepth = 5;
        private const int MaxRootTimeouts = 15;

        /// <summary>
        /// Resolves a DNS name by following validated referrals from a root-server seed set.
        /// </summary>
        /// <param name="name">Domain name to resolve.</param>
        /// <param name="type">Record type to resolve.</param>
        /// <param name="servers">Optional root-server seed addresses.</param>
        /// <param name="maxHops">Maximum referral and alias hops.</param>
        /// <param name="port">Port used for every authoritative query.</param>
        /// <param name="cancellationToken">Token used to cancel the operation.</param>
        /// <returns>The terminal authoritative response.</returns>
        public Task<DnsResponse> ResolveFromRoot(
            string name,
            DnsRecordType type = DnsRecordType.A,
            IEnumerable<string>? servers = null,
            int maxHops = 10,
            int port = 53,
            CancellationToken cancellationToken = default) {
            return ResolveFromRootWithTelemetry(
                name,
                type,
                servers,
                maxHops,
                port,
                requestDnsSec: false,
                validateDnsSec: false,
                cancellationToken);
        }

        /// <summary>
        /// Resolves a DNS name from a root-server seed set and optionally validates DNSSEC locally.
        /// </summary>
        /// <param name="name">Domain name to resolve.</param>
        /// <param name="type">Record type to resolve.</param>
        /// <param name="servers">Root-server seed addresses.</param>
        /// <param name="maxHops">Maximum referral and alias hops.</param>
        /// <param name="port">Port used for every authoritative query.</param>
        /// <param name="requestDnsSec">Whether queries request DNSSEC records.</param>
        /// <param name="validateDnsSec">Whether the final answer is validated locally.</param>
        /// <param name="cancellationToken">Token used to cancel the operation.</param>
        /// <returns>The terminal authoritative response.</returns>
        public Task<DnsResponse> ResolveFromRoot(
            string name,
            DnsRecordType type,
            IEnumerable<string>? servers,
            int maxHops,
            int port,
            bool requestDnsSec,
            bool validateDnsSec,
            CancellationToken cancellationToken = default) {
            return ResolveFromRootWithTelemetry(
                name,
                type,
                servers,
                maxHops,
                port,
                requestDnsSec,
                validateDnsSec,
                cancellationToken);
        }

        /// <summary>
        /// Resolves a DNS name from the root servers like <see cref="ResolveFromRoot(string, DnsRecordType, IEnumerable{string}, int, int, bool, bool, CancellationToken)"/>
        /// and returns every query on the way, including the ones for name-server addresses and DNSSEC records.
        /// </summary>
        /// <param name="name">Domain name to trace.</param>
        /// <param name="type">Record type to trace.</param>
        /// <param name="servers">Optional root-server addresses.</param>
        /// <param name="maxHops">Maximum referral and alias hops.</param>
        /// <param name="port">Port used for every server.</param>
        /// <param name="validateDnsSec">Whether to validate the answer with DNSSEC, which takes more queries.</param>
        /// <param name="cancellationToken">Token used to cancel the operation.</param>
        /// <returns>The result and the queries. A lookup that fails is returned as well, so that its queries show why.</returns>
        public async Task<DnsRootTrace> TraceFromRootAsync(
            string name,
            DnsRecordType type = DnsRecordType.A,
            IEnumerable<string>? servers = null,
            int maxHops = Configuration.DefaultIterativeMaxHops,
            int port = 53,
            bool validateDnsSec = false,
            CancellationToken cancellationToken = default) {
            var steps = new List<DnsRootTraceStep>();
            var clock = Stopwatch.StartNew();
            DnsResponse response = await ResolveFromRootWithTelemetry(
                name,
                type,
                servers,
                maxHops,
                port,
                requestDnsSec: validateDnsSec,
                validateDnsSec,
                cancellationToken,
                trace: steps).ConfigureAwait(false);
            return new DnsRootTrace(name, type, response, steps, clock.Elapsed);
        }

        private async Task<DnsResponse> ResolveFromRootWithTelemetry(
            string name,
            DnsRecordType type,
            IEnumerable<string>? servers,
            int maxHops,
            int port,
            bool requestDnsSec,
            bool validateDnsSec,
            CancellationToken cancellationToken,
            Configuration? queryConfiguration = null,
            List<DnsRootTraceStep>? trace = null) {
            ThrowIfDisposed();
            if (type == DnsRecordType.NXNAME) throw new ArgumentException("NXNAME is a denial bitmap signal and cannot be queried.", nameof(type));
            queryConfiguration ??= EndpointConfiguration.CreateQuerySnapshot(name);
            if (queryConfiguration.WireTransport != null) {
                throw new NotSupportedException("Root iteration cannot use an optional privacy transport. Configure a recursive resolver for this provider.");
            }
            using DnsClientTelemetry.DnsQueryTelemetryScope? telemetry = DnsClientTelemetry.StartQuery(name, type, EndpointConfiguration);
            try {
                DnsResponse response = await ResolveFromRootCore(
                    name,
                    type,
                    servers,
                    maxHops,
                    port,
                    requestDnsSec,
                    validateDnsSec,
                    queryConfiguration.EnableQNameMinimization,
                    queryConfiguration.EdnsOptions?.CompactAnswersOk ?? true,
                    queryConfiguration.Rfc5011TrustAnchorStorePath,
                    queryConfiguration.DnsSecSignatureVerifier,
                    queryConfiguration.DnsSecTrustAnchors,
                    cancellationToken,
                    trace).ConfigureAwait(false);
                telemetry?.Complete(response);
                return response;
            } catch (Exception ex) {
                telemetry?.Fail(ex);
                throw;
            }
        }

        private async Task<DnsResponse> ResolveFromRootCore(
            string name,
            DnsRecordType type,
            IEnumerable<string>? servers,
            int maxHops,
            int port,
            bool requestDnsSec,
            bool validateDnsSec,
            bool enableQNameMinimization,
            bool compactAnswersOk,
            string? trustAnchorStorePath,
            IDnsSecSignatureVerifier? signatureVerifier,
            IReadOnlyList<DnsSecZoneTrustAnchor>? zoneTrustAnchors,
            CancellationToken cancellationToken,
            List<DnsRootTraceStep>? trace = null) {
            if (string.IsNullOrWhiteSpace(name)) throw new ArgumentNullException(nameof(name));
            if (maxHops <= 0) throw new ArgumentOutOfRangeException(nameof(maxHops));
            if (port <= 0 || port > ushort.MaxValue) throw new ArgumentOutOfRangeException(nameof(port));

            if (type == DnsRecordType.PTR) name = ConvertToPtrFormat(name);
            name = ConvertToPunycode(name);

            string[] rootServers = (servers ?? RootServers.Servers)
                .Select(server => (server ?? string.Empty).Trim().TrimEnd('.'))
                .Where(server => server.Length > 0)
                .Distinct(StringComparer.OrdinalIgnoreCase)
                .ToArray();
            if (rootServers.Length == 0) throw new ArgumentException("At least one root-server seed is required.", nameof(servers));

            // Also ends the query that is running when the time is up. The caller's own cancellation still throws.
            TimeSpan timeLimit = TimeSpan.FromMilliseconds(
                Math.Min((long)Math.Max(1, EndpointConfiguration.TimeOut) * MaxRootTimeouts, int.MaxValue));
            string timeLimitError = FormattableString.Invariant(
                $"Iterative resolution stopped after {timeLimit.TotalSeconds:0.###} seconds.");
            using var limited = CancellationTokenSource.CreateLinkedTokenSource(cancellationToken);
            limited.CancelAfter(timeLimit);
            var state = new RootResolutionState(
                rootServers,
                maxHops,
                port,
                requestDnsSec || validateDnsSec,
                enableQNameMinimization,
                compactAnswersOk,
                new RootWorkLimit(MaxRootQueries)) { Trace = trace };
            string normalizedName = NormalizeIterativeName(name);
            DnsResponse response;
            try {
                response = await ResolveIteratively(
                    normalizedName,
                    type,
                    state,
                    limited.Token).ConfigureAwait(false);
            } catch (RootWorkLimitException exception) {
                response = CreateRootLimitFailure(name, type, exception.Message);
                validateDnsSec = false;
            } catch (OperationCanceledException) when (!cancellationToken.IsCancellationRequested) {
                response = CreateRootLimitFailure(name, type, timeLimitError);
                validateDnsSec = false;
            }
            response.QNameMinimizedQueryCount = state.MinimizedQueryCount;
            response.QNameMinimizationFallbackCount = state.MinimizationFallbackCount;
            if (validateDnsSec) {
                var dnsSecLimit = new RootWorkLimit(MaxRootDnsSecQueries);
                bool dnsSecLimitReached = false;
                var validator = new DnsSecValidationEngine(async (materialName, materialType, _) => {
                    var materialState = new RootResolutionState(
                        rootServers,
                        maxHops,
                        port,
                        requestDnsSec: true,
                        enableQNameMinimization,
                        compactAnswersOk,
                        dnsSecLimit) { Trace = trace, Purpose = DnsRootTracePurpose.DnsSec, Delegations = state.Delegations };
                    try {
                        DnsResponse material = await ResolveIteratively(
                            NormalizeIterativeName(materialName),
                            materialType,
                            materialState,
                            limited.Token).ConfigureAwait(false);
                        dnsSecLimitReached |= material.ResolutionLimitReached;
                        return material;
                    } catch (RootWorkLimitException exception) {
                        dnsSecLimitReached = true;
                        return CreateRootLimitFailure(materialName, materialType, exception.Message);
                    } catch (OperationCanceledException) when (!cancellationToken.IsCancellationRequested) {
                        dnsSecLimitReached = true;
                        return CreateRootLimitFailure(materialName, materialType, timeLimitError);
                    }
                }, trustAnchorStorePath: trustAnchorStorePath,
                    signatureVerifier: signatureVerifier,
                    zoneTrustAnchors: zoneTrustAnchors);
                DnsSecValidationResult validation = DnsSecValidationResult.Indeterminate(
                    "The iterative resolver did not retain a terminal DNSSEC validation segment.");
                IReadOnlyList<RootDnsSecSegment> segments = state.ValidationSegments.Count == 0
                    ? new[] { new RootDnsSecSegment(response, normalizedName, type, aliasOnly: false) }
                    : state.ValidationSegments;
                DnsSecValidationResult? insecureSegment = null;
                if (segments.Any(segment => !segment.AliasOnly)) {
                    foreach (RootDnsSecSegment segment in segments) {
                        validation = segment.AliasOnly
                            ? await validator.ValidateAliasAsync(segment.Response, segment.Name, segment.Type,
                                cancellationToken).ConfigureAwait(false)
                            : await validator.ValidateAsync(segment.Response, segment.Name, segment.Type,
                                cancellationToken).ConfigureAwait(false);
                        if (validation.Status == DnsSecValidationStatus.Bogus
                            || validation.Status == DnsSecValidationStatus.Indeterminate) break;
                        if (validation.Status == DnsSecValidationStatus.Insecure) insecureSegment ??= validation;
                    }
                }
                if (validation.Status != DnsSecValidationStatus.Bogus
                    && validation.Status != DnsSecValidationStatus.Indeterminate
                    && response.Status != DnsResponseCode.NXDomain
                    && !response.DnsSecCompactDenial
                    && segments.Any(segment => segment.AliasOnly
                        && (segment.Response.Status == DnsResponseCode.NXDomain || segment.Response.DnsSecCompactDenial))) {
                    validation = DnsSecValidationResult.Bogus(
                        "An iterative alias response claimed NXDOMAIN but its final target did not.");
                }
                if (insecureSegment != null
                    && validation.Status != DnsSecValidationStatus.Bogus
                    && validation.Status != DnsSecValidationStatus.Indeterminate) {
                    validation = insecureSegment.Value;
                }
                response.ResolutionLimitReached |= dnsSecLimitReached;
                response.DnsSecValidationStatus = validation.Status;
                response.DnsSecCompactDenial &= validation.Status == DnsSecValidationStatus.Secure;
                response.DnsSecValidationMessage = validation.Message;
                response.DnsSecValidationExpiresUtc = validator.CacheExpiresAtUtc;
                validator.ApplyAuthenticatedLifetimes(response);
                if (validation.Status == DnsSecValidationStatus.Bogus
                    || validation.Status == DnsSecValidationStatus.Indeterminate) {
                    string error = $"DNSSEC {validation.Status.ToString().ToLowerInvariant()}: {validation.Message}";
                    response.Error = string.IsNullOrEmpty(response.Error) ? error : $"{response.Error} {error}";
                }
            }

            return response;
        }

        internal static string NormalizeIterativeName(string name) {
            string trimmed = name.Trim();
            return trimmed == "." ? "." : DnsWireNameCodec.TrimTrailingRootDot(trimmed);
        }

        private async Task<DnsResponse> ResolveIteratively(
            string name,
            DnsRecordType type,
            RootResolutionState state,
            CancellationToken cancellationToken) {
            cancellationToken.ThrowIfCancellationRequested();
            if (state.Hops >= state.MaxHops || !state.ActiveQueries.Add($"{name}|{type}")) {
                return CreateRootFailure(name, type, "The iterative resolution hop limit or alias-cycle guard was reached.");
            }

            try {
                (string currentZone, IReadOnlyList<string> currentServers) = state.FindClosestDelegation(name, type);
                string currentBailiwick = currentZone;
                // Set until a referral is followed, because the root leads to the servers of any later zone again.
                string? rememberedZone = currentZone == "." ? null : currentZone;
                string? failedZone = null;
                IReadOnlyList<string> failedServers = Array.Empty<string>();
                DnsResponse? failedResponse = null;
                // A server can also refer to a zone that it is not responsible for. Nothing learned after that is remembered.
                bool insideDelegation = true;
                DnsResponse? lastResponse = null;
                bool rejectedNonAuthoritativeTerminal = false;
                bool lookupsLimited = false;
                Referral? referralWithMoreServers = null;
                while (state.Hops < state.MaxHops) {
                    Referral? referral = null;
                    DnsRootTraceStep? step = null;
                    bool advancedMinimization = false;
                    foreach (string server in currentServers) {
                        cancellationToken.ThrowIfCancellationRequested();
                        IterativeQuestion question = SelectIterativeQuestion(
                            name, type, currentBailiwick, state.EnableQNameMinimization);
                        state.WorkLimit.Take();
                        step = state.AddStep(currentZone, server, name, question.Name, question.Type);
                        DnsResponse response = await QueryAuthoritativeServer(
                            server,
                            question.Name,
                            question.Type,
                            state,
                            step,
                            cancellationToken).ConfigureAwait(false);
                        if (!question.IsFinal) state.MinimizedQueryCount++;
                        lastResponse = response;

                        if (!question.IsFinal) {
                            Referral? minimizedReferral = FindReferral(response, name, currentBailiwick);
                            if (minimizedReferral != null) {
                                referral = minimizedReferral;
                                break;
                            }

                            if (response.Status == DnsResponseCode.NoError
                                && response.IsAuthoritativeAnswer) {
                                // An authenticated/authoritative NODATA result means there is no zone cut at
                                // this candidate. Keep the same servers and reveal just one more label.
                                currentBailiwick = question.Name;
                                state.Hops++;
                                if (step != null) step.Outcome = DnsRootTraceOutcome.SameZone;
                                advancedMinimization = true;
                                break;
                            }

                            // RFC 9156 permits a full-question fallback for incompatible authorities.
                            // Record the privacy downgrade rather than silently claiming full minimization.
                            state.MinimizationFallbackCount++;
                            state.WorkLimit.Take();
                            step = state.AddStep(currentZone, server, name, name, type);
                            response = await QueryAuthoritativeServer(
                                server,
                                name,
                                type,
                                state,
                                step,
                                cancellationToken).ConfigureAwait(false);
                            lastResponse = response;
                        }

                        bool hasRequestedAnswer = HasRequestedAnswer(response, name, type);
                        string? aliasTarget = FindAliasTarget(response, name);
                        // An error of a remembered server is not final, because the next one or the root can still lead to an answer.
                        bool isFinalReply = response.IsAuthoritativeAnswer
                            && (rememberedZone == null || response.Status is (DnsResponseCode.NoError or DnsResponseCode.NXDomain));
                        if (isFinalReply && hasRequestedAnswer) {
                            if (step != null) step.Outcome = DnsRootTraceOutcome.Answer;
                            state.ValidationSegments.Add(new RootDnsSecSegment(response, name, type, aliasOnly: false));
                            return response;
                        }

                        if (isFinalReply && aliasTarget != null) {
                            if (step != null) {
                                step.Outcome = DnsRootTraceOutcome.Alias;
                                step.AliasTarget = aliasTarget;
                            }
                            state.ValidationSegments.Add(new RootDnsSecSegment(response, name, type, aliasOnly: true));
                            state.Hops++;
                            DnsResponse aliasResponse = await ResolveIteratively(
                                aliasTarget,
                                type,
                                state,
                                cancellationToken).ConfigureAwait(false);
                            if (!aliasResponse.IsAuthoritativeAnswer
                                && aliasResponse.Status == DnsResponseCode.NoError
                                && string.IsNullOrEmpty(aliasResponse.Error)) {
                                aliasResponse.Status = DnsResponseCode.ServerFailure;
                                aliasResponse.Error = $"The iterative alias target {aliasTarget} did not produce a terminal answer or authenticated negative response.";
                            }
                            return MergeAliasResponse(response, aliasResponse);
                        }

                        if (isFinalReply) {
                            if (step != null && response.Status is (DnsResponseCode.NoError or DnsResponseCode.NXDomain)) {
                                step.Outcome = response.Status == DnsResponseCode.NoError
                                    ? DnsRootTraceOutcome.NoRecords : DnsRootTraceOutcome.NameDoesNotExist;
                            }
                            state.ValidationSegments.Add(new RootDnsSecSegment(response, name, type, aliasOnly: false));
                            return response;
                        }

                        if (!response.IsAuthoritativeAnswer
                            && (hasRequestedAnswer
                                || aliasTarget != null
                                || response.Status == DnsResponseCode.NXDomain
                                || HasNegativeSoa(response))) {
                            rejectedNonAuthoritativeTerminal = true;
                        }

                        Referral? candidate = FindReferral(response, name, currentBailiwick);
                        if (candidate != null) {
                            referral = candidate;
                            break;
                        }
                    }

                    if (advancedMinimization) continue;

                    if (referral == null && referralWithMoreServers != null) {
                        // The servers with known addresses all failed, so look up the ones that were passed over.
                        (string[] allServers, bool limited, _) = await ResolveReferralServers(
                            referralWithMoreServers, state, includeAll: true, cancellationToken).ConfigureAwait(false);
                        referralWithMoreServers = null;
                        lookupsLimited |= limited;
                        string[] moreServers = allServers.Except(currentServers, StringComparer.OrdinalIgnoreCase).ToArray();
                        if (failedZone != null && failedZone.Equals(currentZone, StringComparison.OrdinalIgnoreCase)) {
                            moreServers = moreServers.Except(failedServers, StringComparer.OrdinalIgnoreCase).ToArray();
                        }
                        if (moreServers.Length > 0) {
                            if (insideDelegation && !lookupsLimited) {
                                // The servers that just failed come last, because they may only have failed for this name.
                                state.Delegations[currentZone] = moreServers.Union(allServers, StringComparer.OrdinalIgnoreCase).ToArray();
                            }
                            currentServers = moreServers;
                            continue;
                        }
                    }

                    if (referral == null && rememberedZone != null) {
                        // All remembered servers failed. The root can lead to servers that were passed over before.
                        failedZone = rememberedZone;
                        failedServers = currentServers;
                        // A rejected reply is not kept, so it can't become the result when the root leads to the same servers.
                        failedResponse = rejectedNonAuthoritativeTerminal
                            ? CreateRootFailure(name, type, "Iterative resolution rejected a non-authoritative terminal response.")
                            : lastResponse;
                        rejectedNonAuthoritativeTerminal = false;
                        rememberedZone = null;
                        currentServers = state.RootServers;
                        currentBailiwick = ".";
                        currentZone = ".";
                        continue;
                    }

                    if (referral == null) {
                        DnsResponse failure = rejectedNonAuthoritativeTerminal
                            ? CreateRootFailure(name, type, "Iterative resolution rejected a non-authoritative terminal response.")
                            : lastResponse ?? CreateRootFailure(name, type, "No authoritative server returned a usable response.");
                        failure.ResolutionLimitReached |= lookupsLimited;
                        return failure;
                    }

                    state.Hops++;
                    rememberedZone = null;
                    if (step != null) {
                        step.Outcome = DnsRootTraceOutcome.Referral;
                        step.ReferralZone = referral.Zone;
                        step.NameServers = referral.NameServers;
                    }
                    string referralKey = $"{name}|{type}|{referral.Zone}|{string.Join(",", referral.NameServers)}";
                    if (!state.VisitedReferrals.Add(referralKey)) {
                        referral.Response.ResolutionLimitReached |= lookupsLimited;
                        return referral.Response;
                    }

                    (string[] nextServers, bool nextLimited, bool moreAvailable) = await ResolveReferralServers(
                        referral, state, includeAll: false, cancellationToken).ConfigureAwait(false);
                    if (step != null) step.NextServers = nextServers;
                    // A limit reached at any step can be why a later one fails.
                    lookupsLimited |= nextLimited;
                    referralWithMoreServers = moreAvailable ? referral : null;
                    if (nextServers.Length == 0 && nextLimited) {
                        return CreateRootLimitFailure(name, type,
                            $"Iterative resolution found no address within its limit of name-server lookups for {referral.Zone}.");
                    }
                    if (nextServers.Length == 0) {
                        referral.Response.ResolutionLimitReached |= lookupsLimited;
                        return referral.Response;
                    }
                    insideDelegation &= IsStrictSubdomain(referral.Zone, referral.RespondingZone);
                    if (insideDelegation && !nextLimited) {
                        state.Delegations[referral.Zone] = nextServers;
                    }
                    currentServers = nextServers;
                    if (failedZone != null && failedZone.Equals(referral.Zone, StringComparison.OrdinalIgnoreCase)) {
                        // These servers already failed for this name, so only others are asked.
                        currentServers = nextServers.Except(failedServers, StringComparer.OrdinalIgnoreCase).ToArray();
                        if (currentServers.Count == 0) {
                            lastResponse = failedResponse;
                        }
                    }
                    currentBailiwick = referral.Zone;
                    currentZone = referral.Zone;
                }

                DnsResponse unfinished = lastResponse ?? CreateRootFailure(name, type, "The iterative resolution hop limit was reached.");
                unfinished.ResolutionLimitReached |= lookupsLimited;
                return unfinished;
            } finally {
                state.ActiveQueries.Remove($"{name}|{type}");
            }
        }

        /// <summary>
        /// Finds the addresses of a referral's servers. Servers without a known address are passed over, and reported as
        /// MoreAvailable, once enough others are usable, unless <paramref name="includeAll"/> is set.
        /// </summary>
        private async Task<(string[] Addresses, bool Limited, bool MoreAvailable)> ResolveReferralServers(
            Referral referral,
            RootResolutionState state,
            bool includeAll,
            CancellationToken cancellationToken) {
            var addresses = new List<string>();
            var nameServersWithGlue = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
            foreach (string nameServer in referral.NameServers) {
                string[] glueAddresses = GetInBailiwickGlueAddresses(
                    referral.RespondingZone,
                    nameServer,
                    referral.Response.Additional);
                if (glueAddresses.Length > 0) {
                    addresses.AddRange(glueAddresses);
                    nameServersWithGlue.Add(nameServer);
                }
            }

            bool limited = false;
            bool moreAvailable = false;
            int usableNameServers = nameServersWithGlue.Count;
            foreach (string nameServer in referral.NameServers) {
                if (nameServersWithGlue.Contains(nameServer)) {
                    continue;
                }
                if (state.NameServerAddressCache.TryGetValue(nameServer, out string[]? cachedAddresses)) {
                    addresses.AddRange(cachedAddresses);
                    if (cachedAddresses.Length > 0) {
                        usableNameServers++;
                    }
                    continue;
                }
                if (referral.LookedUpNameServers.Contains(nameServer)) {
                    // Its addresses were already tried. Looking it up again would use up the limit.
                    continue;
                }

                if (state.NameServerLookupDepth >= MaxNameServerLookupDepth
                    || referral.LookedUpNameServers.Count >= MaxNameServersPerReferral) {
                    limited = true;
                    continue;
                }
                if (!includeAll && usableNameServers >= EnoughNameServersPerReferral) {
                    moreAvailable = true;
                    continue;
                }
                if (!state.ActiveNameServerLookups.Add(nameServer)) {
                    continue;
                }
                referral.LookedUpNameServers.Add(nameServer);

                try {
                    var resolvedAddresses = new List<string>();
                    bool lookupLimited = false;
                    foreach (DnsRecordType addressType in new[] { DnsRecordType.A, DnsRecordType.AAAA }) {
                        RootResolutionState addressState = state.CreateAddressLookupState();
                        DnsResponse addressResponse = await ResolveIteratively(
                            nameServer,
                            addressType,
                            addressState,
                            cancellationToken).ConfigureAwait(false);
                        lookupLimited |= addressResponse.ResolutionLimitReached;
                        foreach (DnsAnswer answer in addressResponse.Answers ?? Array.Empty<DnsAnswer>()) {
                            if (answer.Type == addressType
                                && answer.Name.TrimEnd('.').Equals(nameServer, StringComparison.OrdinalIgnoreCase)
                                && IPAddress.TryParse(answer.Data, out IPAddress? address)) {
                                resolvedAddresses.Add(address.ToString());
                            }
                        }
                    }

                    string[] result = resolvedAddresses
                        .Distinct(StringComparer.OrdinalIgnoreCase)
                        .ToArray();
                    if (!lookupLimited) {
                        // Otherwise a lookup nested less deeply may still find the addresses this one had to leave out.
                        state.NameServerAddressCache[nameServer] = result;
                    }
                    limited |= lookupLimited;
                    addresses.AddRange(result);
                    if (result.Length > 0) {
                        usableNameServers++;
                    }
                } finally {
                    state.ActiveNameServerLookups.Remove(nameServer);
                }
            }

            return (addresses.Distinct(StringComparer.OrdinalIgnoreCase).ToArray(), limited, moreAvailable);
        }

        internal static string[] GetInBailiwickGlueAddresses(
            string respondingZone,
            string nameServer,
            IEnumerable<DnsAnswer>? additional) {
            // RFC 9471 sibling glue can be required to break cyclic dependencies. The
            // trust boundary is therefore the responding parent's zone, not only the
            // delegated child. Names outside that parent zone are resolved independently.
            if (!IsSubdomainOrEqual(nameServer, respondingZone)) {
                return Array.Empty<string>();
            }

            string canonicalNameServer = DnsWireNameCodec.Canonical(nameServer);
            return (additional ?? Array.Empty<DnsAnswer>())
                .Where(answer => string.Equals(
                    DnsWireNameCodec.Canonical(answer.Name),
                    canonicalNameServer,
                    StringComparison.Ordinal))
                .Where(answer => answer.Type == DnsRecordType.A || answer.Type == DnsRecordType.AAAA)
                .Select(answer => IPAddress.TryParse(answer.Data, out IPAddress? address) ? address.ToString() : null)
                .Where(address => address != null)
                .Cast<string>()
                .Distinct(StringComparer.OrdinalIgnoreCase)
                .ToArray();
        }

        private async Task<DnsResponse> QueryAuthoritativeServer(
            string server,
            string name,
            DnsRecordType type,
            RootResolutionState state,
            DnsRootTraceStep? step,
            CancellationToken cancellationToken) {
            var configuration = new Configuration(server, DnsRequestFormat.DnsOverUDP) {
                Port = state.Port,
                UseTcpFallback = true,
                RecursionDesired = false,
                UseDnsCookies = EndpointConfiguration.UseDnsCookies && (EndpointConfiguration.EdnsOptions?.EnableEdns ?? true),
                RandomizeQueryNameCase = EndpointConfiguration.RandomizeQueryNameCase,
                EdnsOptions = state.RequestDnsSec ? new EdnsOptions { CompactAnswersOk = state.CompactAnswersOk } : null,
                TimeOut = EndpointConfiguration.TimeOut,
                LocalEndPoint = EndpointConfiguration.LocalEndPoint == null
                    ? null
                    : new IPEndPoint(EndpointConfiguration.LocalEndPoint.Address, EndpointConfiguration.LocalEndPoint.Port)
            };
            configuration.SelectHostNameStrategy();
            long started = step == null ? 0 : Stopwatch.GetTimestamp();
            DnsResponse response;
            try {
                response = await DnsWireResolveUdp.ResolveWireFormatUdp(
                    server,
                    state.Port,
                    name,
                    type,
                    state.RequestDnsSec,
                    validateDnsSec: false,
                    Debug,
                    configuration,
                    maxRetries: 1,
                    cancellationToken,
                    configuration.EnableTcpConnectionReuse ? _streamConnectionPool : null).ConfigureAwait(false);
            } catch (OperationCanceledException) when (step != null) {
                // The caller gets the trace only when the time limit of the whole lookup ended this query.
                step.Error = "The time limit of the lookup was reached.";
                throw;
            } finally {
                if (step != null) {
                    // TimeSpan.FromSeconds rounds to whole milliseconds on .NET Framework.
                    step.Duration = TimeSpan.FromTicks((long)((Stopwatch.GetTimestamp() - started) * ((double)TimeSpan.TicksPerSecond / Stopwatch.Frequency)));
                }
            }
            if (step != null) {
                step.Error = string.IsNullOrEmpty(response.Error) ? null : response.Error;
                // Without a message, nothing was sent or no reply could be read.
                if (response.WireMessage is { Length: > 0 }) {
                    // Copied, because the final response later gets the records of its aliases and authenticated lifetimes.
                    step.Outcome = DnsRootTraceOutcome.Rejected;
                    step.Status = response.Status;
                    step.IsAuthoritative = response.IsAuthoritativeAnswer;
                    step.Answers = (response.Answers ?? Array.Empty<DnsAnswer>()).ToArray();
                    step.Authorities = (response.Authorities ?? Array.Empty<DnsAnswer>()).ToArray();
                    step.Additional = (response.Additional ?? Array.Empty<DnsAnswer>()).ToArray();
                }
            }
            return response;
        }

        internal static Referral? FindReferral(
            DnsResponse response,
            string queryName,
            string respondingZone = ".") {
            IGrouping<string, DnsAnswer>? group = (response.Authorities ?? Array.Empty<DnsAnswer>())
                .Where(answer => answer.Type == DnsRecordType.NS)
                .Where(answer => IsSubdomainOrEqual(queryName, answer.Name.TrimEnd('.')))
                .GroupBy(answer => answer.Name.TrimEnd('.'), StringComparer.OrdinalIgnoreCase)
                .OrderByDescending(item => LabelCount(item.Key))
                .FirstOrDefault();
            if (group == null) {
                return null;
            }

            string[] nameServers = group
                .Select(answer => answer.Data.TrimEnd('.'))
                .Where(value => value.Length > 0)
                .Distinct(StringComparer.OrdinalIgnoreCase)
                .ToArray();
            return nameServers.Length == 0
                ? null
                : new Referral(group.Key, nameServers, response, respondingZone);
        }

        internal static string? FindAliasTarget(DnsResponse response, string queryName) {
            string canonicalName = DnsWireNameCodec.Canonical(queryName);
            DnsAnswer? cname = (response.Answers ?? Array.Empty<DnsAnswer>())
                .Where(answer => answer.Type == DnsRecordType.CNAME)
                .Cast<DnsAnswer?>()
                .FirstOrDefault(answer => CanonicalAnswerName(answer!.Value.Name) == canonicalName
                    && CanonicalAnswerName(answer.Value.Data) != null);
            if (cname.HasValue) {
                return DnsWireNameCodec.TrimTrailingRootDot(CanonicalAnswerName(cname.Value.Data)!);
            }

            DnsAnswer? dname = (response.Answers ?? Array.Empty<DnsAnswer>())
                .Where(answer => answer.Type == DnsRecordType.DNAME)
                .Where(answer => CanonicalAnswerName(answer.Name) is string owner
                    && CanonicalAnswerName(answer.Data) != null
                    && IsStrictSubdomain(canonicalName, owner))
                .OrderByDescending(answer => LabelCount(answer.Name))
                .Cast<DnsAnswer?>()
                .FirstOrDefault();
            if (!dname.HasValue) {
                return null;
            }

            return DnsWireNameCodec.TrimTrailingRootDot(DnsWireNameCodec.RewriteDnameTarget(
                canonicalName, dname.Value.Name, dname.Value.Data));
        }

        private static DnsResponse MergeAliasResponse(DnsResponse alias, DnsResponse terminal) {
            terminal.Answers = (alias.Answers ?? Array.Empty<DnsAnswer>())
                .Concat(terminal.Answers ?? Array.Empty<DnsAnswer>())
                .Distinct()
                .ToArray();
            terminal.RefreshDerivedData();
            return terminal;
        }

        internal static bool HasRequestedAnswer(DnsResponse response, string queryName, DnsRecordType type) =>
            FindRequestedAnswerOwner(response, queryName, type) != null;

        internal static string? FindRequestedAnswerOwner(DnsResponse response, string queryName, DnsRecordType type) {
            DnsAnswer[] answers = response.Answers ?? Array.Empty<DnsAnswer>();
            string candidate = DnsWireNameCodec.Canonical(queryName);
            var visited = new HashSet<string>(StringComparer.Ordinal);

            while (visited.Add(candidate)) {
                if (answers.Any(answer =>
                    CanonicalAnswerName(answer.Name) == candidate
                    && (type == DnsRecordType.ANY || answer.Type == type))) {
                    return candidate;
                }

                string? aliasTarget = FindAliasTarget(response, candidate);
                if (aliasTarget == null) {
                    return null;
                }
                candidate = DnsWireNameCodec.Canonical(aliasTarget);
            }

            return null;
        }

        private static string? CanonicalAnswerName(string? name) {
            if (name == null || string.IsNullOrWhiteSpace(name)) return null;
            try {
                return DnsWireNameCodec.Canonical(name);
            } catch (ArgumentException) {
                return null;
            }
        }

        private static bool HasNegativeSoa(DnsResponse response) {
            return (response.Authorities ?? Array.Empty<DnsAnswer>()).Any(answer => answer.Type == DnsRecordType.SOA);
        }

        private static bool IsSubdomainOrEqual(string name, string parent) {
            return DnsWireNameCodec.IsSubdomainOrEqual(name, string.IsNullOrWhiteSpace(parent) ? "." : parent);
        }

        private static bool IsStrictSubdomain(string name, string parent) =>
            DnsWireNameCodec.IsStrictSubdomain(name, parent);

        private static int LabelCount(string name) => DnsWireNameCodec.CanonicalLabels(name).Length;

        internal static IterativeQuestion SelectIterativeQuestion(string name, DnsRecordType type,
            string currentBailiwick, bool enabled) {
            string normalizedName = NormalizeIterativeName(name);
            if (!enabled || normalizedName == ".") return new IterativeQuestion(normalizedName, type, true);
            string normalizedBailiwick = NormalizeIterativeName(
                string.IsNullOrWhiteSpace(currentBailiwick) ? "." : currentBailiwick);
            if (normalizedBailiwick != "." && !IsSubdomainOrEqual(normalizedName, normalizedBailiwick)) {
                return new IterativeQuestion(normalizedName, type, true);
            }

            string[] labels = DnsWireNameCodec.CanonicalLabels(normalizedName);
            int bailiwickLabels = normalizedBailiwick == "." ? 0 : LabelCount(normalizedBailiwick);
            if (bailiwickLabels >= labels.Length) return new IterativeQuestion(normalizedName, type, true);
            // RFC 9156 step 3: DS data belongs to the parent side of a zone cut. Once the
            // closest known authority is exactly one label above QNAME, ask that parent the
            // original DS question instead of following an NS referral to the child.
            if (type == DnsRecordType.DS && bailiwickLabels + 1 == labels.Length) {
                return new IterativeQuestion(normalizedName, type, true);
            }
            string minimizedName = string.Join(".", labels.Skip(labels.Length - bailiwickLabels - 1));
            return new IterativeQuestion(minimizedName, DnsRecordType.NS, false);
        }

        private static DnsResponse CreateRootFailure(string name, DnsRecordType type, string error) {
            return new DnsResponse {
                Questions = [new DnsQuestion {
                    Name = name,
                    OriginalName = name,
                    Type = type,
                    RequestFormat = DnsRequestFormat.DnsOverUDP
                }],
                Status = DnsResponseCode.ServerFailure,
                Error = error
            };
        }

        private static DnsResponse CreateRootLimitFailure(string name, DnsRecordType type, string error) {
            DnsResponse response = CreateRootFailure(name, type, error);
            response.ResolutionLimitReached = true;
            return response;
        }

        /// <summary>Counts the queries of one attempt, including those for name-server addresses.</summary>
        private sealed class RootWorkLimit {
            private readonly int _maximum;
            private int _sent;

            internal RootWorkLimit(int maximum) => _maximum = maximum;

            internal void Take() {
                if (Interlocked.Increment(ref _sent) > _maximum) {
                    throw new RootWorkLimitException($"Iterative resolution stopped after {_maximum} queries.");
                }
            }
        }

        private sealed class RootWorkLimitException : Exception {
            internal RootWorkLimitException(string message) : base(message) { }
        }

        private sealed class RootResolutionState {
            internal RootResolutionState(
                string[] rootServers,
                int maxHops,
                int port,
                bool requestDnsSec,
                bool enableQNameMinimization,
                bool compactAnswersOk,
                RootWorkLimit workLimit,
                Dictionary<string, string[]>? nameServerAddressCache = null,
                HashSet<string>? activeNameServerLookups = null) {
                RootServers = rootServers;
                MaxHops = maxHops;
                Port = port;
                RequestDnsSec = requestDnsSec;
                EnableQNameMinimization = enableQNameMinimization;
                CompactAnswersOk = compactAnswersOk;
                WorkLimit = workLimit;
                NameServerAddressCache = nameServerAddressCache
                    ?? new Dictionary<string, string[]>(StringComparer.OrdinalIgnoreCase);
                ActiveNameServerLookups = activeNameServerLookups
                    ?? new HashSet<string>(StringComparer.OrdinalIgnoreCase);
            }

            internal string[] RootServers { get; }
            internal int MaxHops { get; }
            internal int Port { get; }
            internal bool RequestDnsSec { get; }
            internal bool EnableQNameMinimization { get; }
            internal bool CompactAnswersOk { get; }
            internal RootWorkLimit WorkLimit { get; }
            internal int NameServerLookupDepth { get; private set; }
            /// <summary>Collects the queries for a trace. Null for an ordinary lookup.</summary>
            internal List<DnsRootTraceStep>? Trace { get; set; }
            internal DnsRootTracePurpose Purpose { get; set; }
            internal int Hops { get; set; }
            internal int MinimizedQueryCount { get; set; }
            internal int MinimizationFallbackCount { get; set; }
            internal HashSet<string> ActiveQueries { get; } = new(StringComparer.OrdinalIgnoreCase);
            internal HashSet<string> VisitedReferrals { get; } = new(StringComparer.OrdinalIgnoreCase);
            internal Dictionary<string, string[]> NameServerAddressCache { get; }
            internal HashSet<string> ActiveNameServerLookups { get; }
            /// <summary>
            /// The server addresses of each zone found so far, shared by every query of one lookup and never with another lookup.
            /// </summary>
            internal Dictionary<string, string[]> Delegations { get; set; } = new(StringComparer.OrdinalIgnoreCase);
            internal List<RootDnsSecSegment> ValidationSegments { get; } = new();

            internal RootResolutionState CreateAddressLookupState() {
                return new RootResolutionState(
                    RootServers,
                    MaxHops,
                    Port,
                    RequestDnsSec,
                    EnableQNameMinimization,
                    CompactAnswersOk,
                    WorkLimit,
                    NameServerAddressCache,
                    ActiveNameServerLookups) {
                    NameServerLookupDepth = NameServerLookupDepth + 1,
                    Trace = Trace,
                    Purpose = DnsRootTracePurpose.NameServerAddress,
                    Delegations = Delegations
                };
            }

            /// <summary>Finds the closest known zone that can answer for the name, or the root.</summary>
            internal (string Zone, string[] Servers) FindClosestDelegation(string name, DnsRecordType type) {
                string zone = ".";
                string[] servers = RootServers;
                foreach (KeyValuePair<string, string[]> delegation in Delegations) {
                    // The parent has the DS records of a zone, so its own servers cannot answer for them.
                    bool encloses = type == DnsRecordType.DS
                        ? IsStrictSubdomain(name, delegation.Key)
                        : IsSubdomainOrEqual(name, delegation.Key);
                    if (encloses && (zone == "." || IsStrictSubdomain(delegation.Key, zone))) {
                        zone = delegation.Key;
                        servers = delegation.Value;
                    }
                }
                return (zone, servers);
            }

            // Added before the query is sent, so a trace that runs out of time also shows its last server.
            internal DnsRootTraceStep? AddStep(string zone, string server, string target, string name, DnsRecordType type) {
                if (Trace == null) return null;
                var step = new DnsRootTraceStep(Purpose, NameServerLookupDepth, zone, server, target, name, type);
                Trace.Add(step);
                return step;
            }
        }

        internal readonly struct IterativeQuestion {
            internal IterativeQuestion(string name, DnsRecordType type, bool isFinal) {
                Name = name;
                Type = type;
                IsFinal = isFinal;
            }
            internal string Name { get; }
            internal DnsRecordType Type { get; }
            internal bool IsFinal { get; }
        }

        private sealed class RootDnsSecSegment {
            internal RootDnsSecSegment(DnsResponse response, string name, DnsRecordType type, bool aliasOnly) {
                Response = response;
                Name = name;
                Type = type;
                AliasOnly = aliasOnly;
            }

            internal DnsResponse Response { get; }
            internal string Name { get; }
            internal DnsRecordType Type { get; }
            internal bool AliasOnly { get; }
        }

        internal sealed class Referral {
            internal Referral(
                string zone,
                string[] nameServers,
                DnsResponse response,
                string respondingZone) {
                Zone = zone;
                NameServers = nameServers;
                Response = response;
                RespondingZone = string.IsNullOrWhiteSpace(respondingZone) ? "." : respondingZone;
            }

            internal string Zone { get; }
            internal string[] NameServers { get; }
            internal DnsResponse Response { get; }
            internal string RespondingZone { get; }
            internal HashSet<string> LookedUpNameServers { get; } = new(StringComparer.OrdinalIgnoreCase);
        }
    }
}
