using System;
using System.Collections.Generic;
using System.Linq;
using System.Net;
using System.Net.Sockets;

namespace DnsClientX {
    /// <summary>
    /// Represents a reusable request model for DNS queries across single-resolver and multi-resolver flows.
    /// </summary>
    public sealed class ResolveDnsRequest {
        /// <summary>
        /// Gets or sets the explicit DNS names to query.
        /// </summary>
        public string[] Names { get; set; } = Array.Empty<string>();

        /// <summary>
        /// Gets or sets an optional name pattern that expands into multiple DNS names.
        /// </summary>
        public string? Pattern { get; set; }

        /// <summary>
        /// Gets or sets the record types to query.
        /// </summary>
        public DnsRecordType[] RecordTypes { get; set; } = [DnsRecordType.A];

        /// <summary>Gets or sets a complete resolver configuration as an exclusive resolver source.
        /// The request snapshots its endpoint, transport, certificate policy and optional provider; the caller retains provider ownership.</summary>
        public Configuration? Configuration { get; set; }

        /// <summary>Gets or sets a timeout override for <see cref="Configuration"/> execution.
        /// Null preserves the supplied configuration's timeout; other resolver sources use <see cref="TimeOutMilliseconds"/>.</summary>
        public int? ConfigurationTimeoutMilliseconds { get; set; }

        /// <summary>
        /// Gets or sets the predefined provider inputs for single-provider or multi-provider execution.
        /// </summary>
        public DnsEndpoint[] DnsProviders { get; set; } = Array.Empty<DnsEndpoint>();

        /// <summary>Gets or sets a published transport override for DnsProviders or ResolverDnsProviders.</summary>
        public DnsRequestFormat? ProviderRequestFormat { get; set; }

        /// <summary>
        /// Gets or sets how a built-in provider chooses among its backing resolvers.
        /// </summary>
        public DnsSelectionStrategy DnsSelectionStrategy { get; set; } = DnsSelectionStrategy.First;

        /// <summary>
        /// Gets or sets the explicit server names or IP addresses to query.
        /// </summary>
        public string[] Servers { get; set; } = Array.Empty<string>();

        /// <summary>
        /// Gets or sets the raw resolver endpoints used by the multi-resolver flow.
        /// </summary>
        public string[] ResolverEndpoints { get; set; } = Array.Empty<string>();

        /// <summary>
        /// Gets or sets file paths that contain resolver endpoints for the multi-resolver flow.
        /// </summary>
        public string[] ResolverEndpointFiles { get; set; } = Array.Empty<string>();

        /// <summary>
        /// Gets or sets URLs that expose resolver endpoints for the multi-resolver flow.
        /// </summary>
        public string[] ResolverEndpointUrls { get; set; } = Array.Empty<string>();

        /// <summary>
        /// Gets or sets the provider inputs that should be expanded into multi-resolver endpoints.
        /// </summary>
        public DnsEndpoint[] ResolverDnsProviders { get; set; } = Array.Empty<DnsEndpoint>();

        /// <summary>
        /// Gets or sets an optional persisted resolver selection snapshot path.
        /// </summary>
        public string? ResolverSelectionPath { get; set; }

        /// <summary>
        /// Gets or sets the multi-resolver strategy.
        /// </summary>
        public MultiResolverStrategy ResolverStrategy { get; set; } = MultiResolverStrategy.FirstSuccess;

        /// <summary>
        /// Gets or sets the maximum number of concurrent endpoint queries for multi-resolver execution.
        /// </summary>
        public int MaxParallelism { get; set; } = 4;

        /// <summary>
        /// Gets or sets whether endpoint-specific timeouts should be respected in the multi-resolver.
        /// </summary>
        public bool RespectEndpointTimeout { get; set; }

        /// <summary>
        /// Gets or sets the duration in minutes used by the FastestWins endpoint cache.
        /// </summary>
        public int FastestCacheMinutes { get; set; } = 5;

        /// <summary>
        /// Gets or sets the optional cap on concurrent in-flight queries per multi-resolver endpoint.
        /// </summary>
        public int PerEndpointMaxInFlight { get; set; }

        /// <summary>
        /// Gets or sets whether response caching is enabled for the selected resolver source.
        /// </summary>
        public bool ResponseCache { get; set; }

        /// <summary>
        /// Gets or sets the maximum cache TTL in seconds.
        /// </summary>
        public int MaxCacheTtlSeconds { get; set; }

        /// <summary>
        /// Gets or sets whether all configured servers should be queried sequentially.
        /// </summary>
        public bool AllServers { get; set; }

        /// <summary>
        /// Gets or sets whether names that one configured server could not resolve are asked from the next one.
        /// </summary>
        public bool Fallback { get; set; }

        /// <summary>
        /// Gets or sets whether configured servers should be randomized before use.
        /// </summary>
        public bool RandomServer { get; set; }

        /// <summary>
        /// Gets or sets the timeout in milliseconds.
        /// </summary>
        public int TimeOutMilliseconds { get; set; } = DnsClientX.Configuration.DefaultTimeout;

        /// <summary>
        /// Gets or sets the number of retry attempts on transient failures.
        /// </summary>
        public int RetryCount { get; set; } = 3;

        /// <summary>
        /// Gets or sets the delay between retry attempts in milliseconds.
        /// </summary>
        public int RetryDelayMs { get; set; } = 200;

        /// <summary>
        /// Gets or sets whether DNSSEC data should be requested.
        /// </summary>
        public bool RequestDnsSec { get; set; }

        /// <summary>
        /// Gets or sets whether DNSSEC validation should be performed.
        /// </summary>
        public bool ValidateDnsSec { get; set; }

        /// <summary>Gets or sets the optional thread-safe verifier for single and multiple resolvers.</summary>
        public IDnsSecSignatureVerifier? DnsSecSignatureVerifier { get; set; }

        /// <summary>Gets or sets explicitly trusted DNSSEC zones for every resolver in this request.</summary>
        public IReadOnlyList<DnsSecZoneTrustAnchor>? DnsSecTrustAnchors { get; set; }

        internal ResolveDnsRequest CreateTrustPolicySnapshot() {
            var snapshot = (ResolveDnsRequest)MemberwiseClone();
            snapshot.DnsSecTrustAnchors = DnsSecZoneTrustAnchor.Snapshot(DnsSecTrustAnchors);
            return snapshot;
        }

        /// <summary>
        /// Gets or sets whether typed records should be projected for successful answers.
        /// </summary>
        public bool TypedRecords { get; set; }

        /// <summary>
        /// Gets or sets whether TXT answers should be parsed into specialized typed records.
        /// </summary>
        public bool ParseTypedTxtRecords { get; set; }

        /// <summary>
        /// Gets or sets whether EDNS should be enabled.
        /// </summary>
        public bool EnableEdns { get; set; }

        /// <summary>
        /// Gets or sets the EDNS UDP buffer size.
        /// </summary>
        public int EdnsBufferSize { get; set; }

        /// <summary>
        /// Gets or sets the EDNS client subnet in CIDR notation.
        /// </summary>
        public string? ClientSubnet { get; set; }

        /// <summary>
        /// Gets or sets whether the CD bit should be set on outgoing queries.
        /// </summary>
        public bool CheckingDisabled { get; set; }

        /// <summary>
        /// Gets or sets whether the NSID EDNS option should be requested.
        /// </summary>
        public bool RequestNsid { get; set; }

        /// <summary>Gets or sets the IP-literal UDP/TCP resolver used to bootstrap endpoint hostnames.</summary>
        public DnsResolverEndpoint? BootstrapResolver { get; set; }

        /// <summary>
        /// Gets or sets the EDNS padding length in bytes.
        /// </summary>
        public int EdnsPaddingLength { get; set; }

        /// <summary>
        /// Gets or sets the EDNS cookie payload.
        /// </summary>
        public byte[]? EdnsCookie { get; set; }

        /// <summary>
        /// Gets or sets the request format used by explicit server execution.
        /// </summary>
        public DnsRequestFormat RequestFormat { get; set; } = DnsRequestFormat.DnsOverUDP;

        /// <summary>
        /// Gets or sets an optional port override used by explicit server execution.
        /// </summary>
        public int Port { get; set; }

        /// <summary>
        /// Gets or sets an optional User-Agent for HTTP-based transports.
        /// </summary>
        public string? UserAgent { get; set; }

        /// <summary>
        /// Gets or sets an optional preferred HTTP version.
        /// </summary>
        public Version? HttpVersion { get; set; }

        /// <summary>
        /// Gets or sets whether TLS certificate validation errors should be ignored.
        /// </summary>
        public bool IgnoreCertificateErrors { get; set; }

        /// <summary>
        /// Gets or sets whether UDP transport may fall back to TCP when truncated.
        /// </summary>
        public bool UseTcpFallback { get; set; } = true;

        /// <summary>
        /// Gets or sets an optional proxy URI for HTTP-based transports.
        /// </summary>
        public Uri? ProxyUri { get; set; }

        /// <summary>
        /// Gets or sets the maximum number of HTTP connections per server.
        /// </summary>
        public int MaxConnectionsPerServer { get; set; }

        /// <summary>
        /// Gets or sets an optional client-side concurrency cap for individual resolver instances.
        /// </summary>
        /// <remarks>A positive value overrides the supplied configuration's limit. Zero retains that limit when Configuration is supplied.</remarks>
        public int MaxConcurrency { get; set; }

        /// <summary>
        /// Gets a value indicating whether inline, file, or URL resolver endpoint inputs were provided.
        /// </summary>
        public bool HasResolverEndpointInputs =>
            ResolverEndpoints.Length > 0 ||
            ResolverEndpointFiles.Length > 0 ||
            ResolverEndpointUrls.Length > 0;

        /// <summary>
        /// Gets a value indicating whether this request should execute through the multi-resolver.
        /// </summary>
        public bool IsMultiResolverRequest =>
            HasResolverEndpointInputs ||
            ResolverDnsProviders.Length > 0 ||
            DnsProviders.Length > 1;

        /// <summary>
        /// Gets a value indicating whether DNSSEC data must be requested.
        /// </summary>
        public bool ShouldRequestDnsSec => RequestDnsSec || ValidateDnsSec;

        /// <summary>
        /// Gets a value indicating whether DNSSEC validation should be performed.
        /// </summary>
        public bool ShouldValidateDnsSec => ValidateDnsSec;

        internal int EffectiveMaxConnectionsPerServer =>
            MaxConnectionsPerServer > 0 ? MaxConnectionsPerServer : DnsClientX.Configuration.DefaultMaxConnectionsPerServer;

        internal int? EffectiveMaxConcurrency =>
            MaxConcurrency > 0 ? MaxConcurrency : Configuration?.MaxConcurrency;

        /// <summary>
        /// Validates the request before execution.
        /// </summary>
        public void Validate() {
            if (ProviderRequestFormat.HasValue && (Configuration != null || Servers.Length > 0 || HasResolverEndpointInputs ||
                !string.IsNullOrWhiteSpace(ResolverSelectionPath) || DnsProviders.Length == 0 && ResolverDnsProviders.Length == 0)) {
                throw new InvalidOperationException("ProviderRequestFormat requires DnsProviders or ResolverDnsProviders as the exclusive resolver source.");
            }
            if (ProviderRequestFormat.HasValue && IsMultiResolverRequest && DnsProviders.Concat(ResolverDnsProviders)
                .Any(provider => provider == DnsEndpoint.System || provider == DnsEndpoint.SystemTcp || provider == DnsEndpoint.RootServer)) {
                throw new NotSupportedException("System and RootServer transport overrides require a single-provider query so resolver policy and iteration are preserved. Use explicit endpoints for direct multi-resolver comparisons.");
            }
            if (BootstrapResolver != null) DnsBootstrapResolver.Validate(BootstrapResolver);
            bool hasPattern = !string.IsNullOrWhiteSpace(Pattern);
            bool hasNames = Names is { Length: > 0 };

            if (hasPattern == hasNames) {
                throw new InvalidOperationException("Specify either Names or Pattern.");
            }

            if (hasNames && Names.Any(string.IsNullOrWhiteSpace)) {
                throw new ArgumentException("Names cannot contain null, empty, or whitespace entries.", nameof(Names));
            }

            if (RecordTypes == null || RecordTypes.Length == 0) {
                throw new ArgumentException("At least one record type must be specified.", nameof(RecordTypes));
            }

            int configuredSources = Configuration == null ? 0 : 1;
            if (Servers.Length > 0) {
                configuredSources++;
            }
            if (HasResolverEndpointInputs) {
                configuredSources++;
            }
            if (ResolverDnsProviders.Length > 0) {
                configuredSources++;
            }
            if (!string.IsNullOrWhiteSpace(ResolverSelectionPath)) {
                configuredSources++;
            }
            if (DnsProviders.Length > 0) {
                configuredSources++;
            }

            if (configuredSources > 1) {
                throw new InvalidOperationException("Specify only one resolver source: Configuration, DnsProviders, Servers, ResolverEndpoints/ResolverEndpointFiles/ResolverEndpointUrls, ResolverDnsProviders, or ResolverSelectionPath.");
            }

            if (ConfigurationTimeoutMilliseconds.HasValue && ConfigurationTimeoutMilliseconds.Value <= 0) {
                throw new ArgumentOutOfRangeException(nameof(ConfigurationTimeoutMilliseconds), "ConfigurationTimeoutMilliseconds must be greater than zero.");
            }
            if (Configuration == null && ConfigurationTimeoutMilliseconds.HasValue) {
                throw new InvalidOperationException("ConfigurationTimeoutMilliseconds requires Configuration.");
            }
            if (TimeOutMilliseconds <= 0) {
                throw new ArgumentOutOfRangeException(nameof(TimeOutMilliseconds), "TimeOutMilliseconds must be greater than zero.");
            }

            if (RetryCount <= 0) {
                throw new ArgumentOutOfRangeException(nameof(RetryCount), "RetryCount must be greater than zero.");
            }

            if (RetryDelayMs < 0) {
                throw new ArgumentOutOfRangeException(nameof(RetryDelayMs), "RetryDelayMs cannot be negative.");
            }

            if (Port < 0 || Port > 65535) {
                throw new ArgumentOutOfRangeException(nameof(Port), "Port must be between 0 and 65535.");
            }

            if (MaxConnectionsPerServer < 0) {
                throw new ArgumentOutOfRangeException(nameof(MaxConnectionsPerServer), "MaxConnectionsPerServer cannot be negative.");
            }

            if (MaxConcurrency < 0) {
                throw new ArgumentOutOfRangeException(nameof(MaxConcurrency), "MaxConcurrency cannot be negative.");
            }

            if (EdnsBufferSize < 0 || EdnsBufferSize > ushort.MaxValue) {
                throw new ArgumentOutOfRangeException(nameof(EdnsBufferSize), $"EdnsBufferSize must be between 0 and {ushort.MaxValue}.");
            }

            if (EdnsPaddingLength < 0 || EdnsPaddingLength > ushort.MaxValue) {
                throw new ArgumentOutOfRangeException(nameof(EdnsPaddingLength), $"EdnsPaddingLength must be between 0 and {ushort.MaxValue}.");
            }

            if (EdnsCookie != null && !CookieOption.IsValidLength(EdnsCookie.Length)) {
                throw new ArgumentException($"EdnsCookie length must be between {CookieOption.MinCookieLength} and {CookieOption.MaxCookieLength} bytes.", nameof(EdnsCookie));
            }

            if (Servers.Length == 0) {
                if (AllServers) {
                    throw new InvalidOperationException("AllServers requires at least one server.");
                }

                if (Fallback) {
                    throw new InvalidOperationException("Fallback requires at least one server.");
                }

                if (RandomServer) {
                    throw new InvalidOperationException("RandomServer requires at least one server.");
                }

                if (Port > 0) {
                    throw new InvalidOperationException("Port requires at least one server.");
                }

                if (RequestFormat != DnsRequestFormat.DnsOverUDP) {
                    throw new InvalidOperationException("RequestFormat requires at least one server.");
                }
            }

            if (!string.IsNullOrWhiteSpace(ClientSubnet)) {
                ValidateClientSubnet(ClientSubnet!);
            }
        }

        /// <summary>
        /// Expands the request into concrete DNS names.
        /// </summary>
        public string[] GetExpandedNames() {
            return !string.IsNullOrWhiteSpace(Pattern)
                ? ClientX.ExpandPattern(Pattern!).ToArray()
                : Names;
        }

        internal IWebProxy? CreateWebProxy() {
            return ProxyUri is null ? null : new WebProxy(ProxyUri);
        }

        internal ResolveDnsRequest Snapshot() {
            var copy = (ResolveDnsRequest)MemberwiseClone();
            copy.Names = (string[])Names.Clone();
            copy.RecordTypes = (DnsRecordType[])RecordTypes.Clone();
            copy.DnsProviders = (DnsEndpoint[])DnsProviders.Clone();
            copy.Servers = (string[])Servers.Clone();
            copy.ResolverEndpoints = (string[])ResolverEndpoints.Clone();
            copy.ResolverEndpointFiles = (string[])ResolverEndpointFiles.Clone();
            copy.ResolverEndpointUrls = (string[])ResolverEndpointUrls.Clone();
            copy.ResolverDnsProviders = (DnsEndpoint[])ResolverDnsProviders.Clone();
            copy.EdnsCookie = EdnsCookie == null ? null : (byte[])EdnsCookie.Clone();
            copy.DnsSecTrustAnchors = DnsSecZoneTrustAnchor.Snapshot(DnsSecTrustAnchors);
            copy.Configuration = Configuration?.CreateQuerySnapshot();
            return copy;
        }

        internal EdnsOptions? CreateEdnsOptions() {
            bool hasSubnet = !string.IsNullOrWhiteSpace(ClientSubnet);
            bool hasCookie = EdnsCookie is { Length: > 0 };
            bool enableEdns = EnableEdns || hasSubnet || EdnsBufferSize > 0 || RequestNsid || EdnsPaddingLength > 0 || hasCookie;
            if (!enableEdns) {
                return null;
            }

            var options = new EdnsOptions {
                EnableEdns = true,
                PaddingLength = EdnsPaddingLength,
                Cookie = EdnsCookie
            };

            if (EdnsBufferSize > 0) {
                options.UdpBufferSize = EdnsBufferSize;
            }

            if (hasSubnet) {
                options.Subnet = new EdnsClientSubnetOption(ClientSubnet!);
            }

            if (RequestNsid) {
                options.RequestNsid = true;
            }

            return options;
        }

        private static void ValidateClientSubnet(string subnet) {
            string[] parts = subnet.Split('/');
            if (parts.Length is < 1 or > 2 || !IPAddress.TryParse(parts[0], out var ipAddress)) {
                throw new ArgumentException("ClientSubnet must be a valid IP address or CIDR subnet.", nameof(ClientSubnet));
            }

            int maxPrefixLength = ipAddress.AddressFamily == AddressFamily.InterNetwork ? 32 : 128;
            if (parts.Length == 1) {
                return;
            }

            if (!int.TryParse(parts[1], out int prefixLength) || prefixLength < 0 || prefixLength > maxPrefixLength) {
                throw new ArgumentException($"ClientSubnet prefix length must be between 0 and {maxPrefixLength} for {ipAddress.AddressFamily}.", nameof(ClientSubnet));
            }
        }
    }
}
