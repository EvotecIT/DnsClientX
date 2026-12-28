using System;
using System.Collections.Generic;
using System.Net;

namespace DnsClientX {
    /// <summary>
    /// Options controlling behavior of <see cref="DnsMultiResolver"/>.
    /// </summary>
    public sealed class MultiResolverOptions {
        /// <summary>Gets or sets the IP-literal UDP/TCP bootstrap resolver for endpoint hostnames.</summary>
        public DnsResolverEndpoint? BootstrapResolver { get; set; }
        private int _maxParallelism = 4;
        private int? _perEndpointMaxInFlight;
        /// <summary>
        /// Strategy used when multiple endpoints are configured.
        /// </summary>
        public MultiResolverStrategy Strategy { get; set; } = MultiResolverStrategy.FirstSuccess;

        /// <summary>
        /// Upper bound on the number of endpoints queried concurrently.
        /// Applies to FirstSuccess, Hedged and FastestWins warm-up.
        /// </summary>
        public int MaxParallelism {
            get => _maxParallelism;
            set => _maxParallelism = value <= 0 ? 1 : value;
        }

        /// <summary>
        /// Prefer IPv6 when resolving hostnames (when applicable).
        /// </summary>
        public bool PreferIpv6 { get; set; }

        /// <summary>
        /// Respect per-endpoint timeout value if specified; otherwise use <see cref="DefaultTimeout"/>.
        /// </summary>
        public bool RespectEndpointTimeout { get; set; } = true;

        private TimeSpan? _defaultTimeout;
        /// <summary>
        /// Fallback per-query timeout used when an endpoint doesn't provide one.
        /// When null, uses <see cref="Configuration.DefaultTimeout"/>.
        /// </summary>
        public TimeSpan? DefaultTimeout {
            get => _defaultTimeout;
            set => _defaultTimeout = (value.HasValue && value.Value < TimeSpan.Zero) ? TimeSpan.Zero : value;
        }

        // The longest wait that Task.Delay accepts on every runtime.
        private static readonly TimeSpan LongestHedgeDelay = TimeSpan.FromMilliseconds(int.MaxValue);
        private TimeSpan _hedgeDelay = TimeSpan.FromMilliseconds(200);
        /// <summary>
        /// How long the Hedged strategy waits for an answer before it also asks the next endpoint. The default is
        /// 200 milliseconds. Zero or less asks the next endpoint at once. The longest delay is about 24 days.
        /// </summary>
        public TimeSpan HedgeDelay {
            get => _hedgeDelay;
            set => _hedgeDelay = value < TimeSpan.Zero ? TimeSpan.Zero : value > LongestHedgeDelay ? LongestHedgeDelay : value;
        }

        private TimeSpan _fastestCacheDuration = TimeSpan.FromMinutes(5);
        /// <summary>
        /// Cache duration for FastestWins fastest-endpoint selection.
        /// </summary>
        public TimeSpan FastestCacheDuration {
            get => _fastestCacheDuration <= TimeSpan.Zero ? TimeSpan.FromMinutes(5) : _fastestCacheDuration;
            set => _fastestCacheDuration = value <= TimeSpan.Zero ? TimeSpan.FromMinutes(1) : value;
        }

        /// <summary>
        /// Enables or disables the FastestWins cache.
        /// </summary>
        public bool EnableFastestCache { get; set; } = true;

        /// <summary>
        /// Optional cap on concurrent queries per endpoint. When set to a positive value,
        /// the resolver limits the number of in-flight queries against any single endpoint
        /// to this value. When null or less than or equal to zero, no per-endpoint cap is applied.
        /// </summary>
        public int? PerEndpointMaxInFlight {
            get => _perEndpointMaxInFlight;
            set {
                if (value.HasValue && value.Value <= 0) {
                    _perEndpointMaxInFlight = null;
                } else {
                    _perEndpointMaxInFlight = value;
                }
            }
        }

        /// <summary>
        /// Enables response caching based on record TTLs. When enabled, the resolver leverages the
        /// library's built-in cache to avoid repeated lookups for the same (name,type) across instances.
        /// </summary>
        public bool EnableResponseCache { get; set; }

        /// <summary>
        /// Requests DNSSEC data from the resolver.
        /// </summary>
        public bool RequestDnsSec { get; set; }

        /// <summary>
        /// Validates DNSSEC data for each query.
        /// </summary>
        public bool ValidateDnsSec { get; set; }

        /// <summary>Gets or sets the optional thread-safe verifier shared by all resolver endpoints.</summary>
        public IDnsSecSignatureVerifier? DnsSecSignatureVerifier { get; set; }

        /// <summary>Gets or sets explicitly trusted DNSSEC zones shared by all resolver endpoints.</summary>
        public IReadOnlyList<DnsSecZoneTrustAnchor>? DnsSecTrustAnchors { get; set; }

        /// <summary>
        /// Requests typed record output for successful responses.
        /// </summary>
        public bool TypedRecords { get; set; }

        /// <summary>
        /// Parses TXT answers into specialized record types when <see cref="TypedRecords"/> is enabled.
        /// </summary>
        public bool ParseTypedTxtRecords { get; set; }

        /// <summary>
        /// Sets the CD bit on outgoing queries.
        /// </summary>
        public bool CheckingDisabled { get; set; }

        /// <summary>
        /// Optional EDNS configuration applied to each endpoint query.
        /// </summary>
        public EdnsOptions? EdnsOptions { get; set; }

        /// <summary>
        /// Optional User-Agent header for HTTP-based transports.
        /// </summary>
        public string? UserAgent { get; set; }

        /// <summary>
        /// Optional HTTP version preference for HTTP-based transports.
        /// </summary>
        public Version? HttpVersion { get; set; }

        /// <summary>
        /// Allows ignoring TLS certificate validation errors.
        /// </summary>
        public bool IgnoreCertificateErrors { get; set; }

        /// <summary>
        /// Controls whether UDP transports may fall back to TCP when truncated.
        /// </summary>
        public bool UseTcpFallback { get; set; } = true;

        /// <summary>
        /// Optional web proxy for HTTP-based transports.
        /// </summary>
        public IWebProxy? WebProxy { get; set; }

        /// <summary>
        /// Maximum HTTP connections allowed per server.
        /// </summary>
        public int MaxConnectionsPerServer { get; set; } = Configuration.DefaultMaxConnectionsPerServer;

        /// <summary>
        /// Optional cap on client-side query concurrency for individual resolver instances.
        /// </summary>
        public int? MaxConcurrency { get; set; }

        private TimeSpan? _maxCacheTtl;
        /// <summary>
        /// Maximal TTL allowed for cached entries. Entries with larger TTLs are clipped to this value.
        /// </summary>
        public TimeSpan? MaxCacheTtl {
            get => _maxCacheTtl;
            set => _maxCacheTtl = (value.HasValue && value.Value < TimeSpan.Zero) ? TimeSpan.Zero : value;
        }

        internal MultiResolverOptions Clone() {
            return new MultiResolverOptions {
                BootstrapResolver = BootstrapResolver,
                Strategy = Strategy,
                MaxParallelism = MaxParallelism,
                PreferIpv6 = PreferIpv6,
                RespectEndpointTimeout = RespectEndpointTimeout,
                DefaultTimeout = DefaultTimeout,
                HedgeDelay = HedgeDelay,
                FastestCacheDuration = FastestCacheDuration,
                EnableFastestCache = EnableFastestCache,
                PerEndpointMaxInFlight = PerEndpointMaxInFlight,
                EnableResponseCache = EnableResponseCache,
                RequestDnsSec = RequestDnsSec,
                ValidateDnsSec = ValidateDnsSec,
                DnsSecSignatureVerifier = DnsSecSignatureVerifier,
                DnsSecTrustAnchors = DnsSecZoneTrustAnchor.Snapshot(DnsSecTrustAnchors),
                TypedRecords = TypedRecords,
                ParseTypedTxtRecords = ParseTypedTxtRecords,
                CheckingDisabled = CheckingDisabled,
                EdnsOptions = EdnsOptions?.Clone(),
                UserAgent = UserAgent,
                HttpVersion = HttpVersion,
                IgnoreCertificateErrors = IgnoreCertificateErrors,
                UseTcpFallback = UseTcpFallback,
                WebProxy = WebProxy,
                MaxConnectionsPerServer = MaxConnectionsPerServer,
                MaxConcurrency = MaxConcurrency,
                MaxCacheTtl = MaxCacheTtl
            };
        }
    }
}
