using System.Collections.Generic;

namespace DnsClientX {
    /// <summary>
    /// Configures shared single-target client creation for adapter-driven operations.
    /// </summary>
    public sealed class ResolverExecutionClientOptions {
        /// <summary>Gets or sets the IP-literal UDP/TCP bootstrap resolver.</summary>
        public DnsResolverEndpoint? BootstrapResolver { get; init; }

        /// <summary>Gets or sets the optional thread-safe DNSSEC signature verifier.</summary>
        public IDnsSecSignatureVerifier? DnsSecSignatureVerifier { get; init; }

        private IReadOnlyList<DnsSecZoneTrustAnchor>? _dnsSecTrustAnchors;
        /// <summary>Gets or initializes explicitly trusted DNSSEC zones, preserving configured anchors when null.</summary>
        public IReadOnlyList<DnsSecZoneTrustAnchor>? DnsSecTrustAnchors {
            get => _dnsSecTrustAnchors;
            init => _dnsSecTrustAnchors = DnsSecZoneTrustAnchor.Snapshot(value);
        }

        /// <summary>Gets or sets whether to request EDNS NSID metadata.</summary>
        public bool RequestNsid { get; init; }
        /// <summary>
        /// Gets or sets the request timeout in milliseconds.
        /// </summary>
        public int? TimeoutMs { get; init; }

        /// <summary>
        /// Gets or sets a value indicating whether audit logging should be enabled.
        /// </summary>
        public bool EnableAudit { get; init; }

        /// <summary>
        /// Gets or sets an optional port override applied after client creation.
        /// </summary>
        public int? PortOverride { get; init; }

        /// <summary>
        /// Gets or sets a value indicating whether DoH requests should prefer wire-format POST when supported.
        /// </summary>
        public bool ForceDohWirePost { get; init; }

        /// <summary>
        /// Gets or sets the TSIG key used to authenticate RFC 2136 updates and RFC 8945 zone transfers.
        /// </summary>
        public TsigKey? TsigKey { get; init; }

        /// <summary>
        /// Gets or sets the Kerberos login that signs RFC 2136 updates.
        /// </summary>
        public GssTsigOptions? GssTsig { get; init; }
    }
}
