using System.Collections.Generic;

namespace DnsClientX {
    /// <summary>
    /// Represents EDNS options used when sending DNS queries.
    /// </summary>
    public class EdnsOptions {
        /// <summary>
        /// Gets or sets a value indicating whether EDNS should be enabled.
        /// </summary>
        public bool EnableEdns { get; set; } = true;

        /// <summary>Gets or sets whether DNSSEC wire queries advertise support for RFC 9824 compact answers.</summary>
        public bool CompactAnswersOk { get; set; } = true;

        /// <summary>
        /// Gets or sets the UDP buffer size used for EDNS queries. The default of 1232 bytes avoids IP fragmentation.
        /// </summary>
        public int UdpBufferSize { get; set; } = Configuration.DefaultEdnsUdpBufferSize;

        /// <summary>
        /// Gets or sets the EDNS Client Subnet (ECS) in CIDR notation.
        /// </summary>
        public EdnsClientSubnetOption? Subnet { get; set; }

        /// <summary>
        /// Gets or sets the EDNS padding length in bytes. When set, it replaces the automatic padding of encrypted queries.
        /// </summary>
        public int PaddingLength { get; set; }

        /// <summary>
        /// Gets or sets the EDNS cookie payload. When set, it is sent as given and automatic DNS cookies are not used.
        /// </summary>
        public byte[]? Cookie { get; set; }

        /// <summary>Gets or sets whether to request resolver identity using the NSID option.</summary>
        public bool RequestNsid { get; set; }

        /// <summary>
        /// Gets the additional EDNS options to include in the OPT record.
        /// </summary>
        public System.Collections.Generic.List<EdnsOption> Options { get; } = [];

        /// <summary>
        /// Returns the effective EDNS options after applying convenience properties.
        /// </summary>
        internal IEnumerable<EdnsOption> GetEffectiveOptions() {
            if (RequestNsid && !Options.Exists(option => option is NsidOption)) yield return new NsidOption();
            if (PaddingLength > 0) {
                yield return new PaddingOption(PaddingLength);
            }

            if (Cookie is { Length: > 0 }) {
                yield return new CookieOption(Cookie);
            }

            foreach (EdnsOption option in Options) {
                yield return option;
            }
        }

        internal EdnsOptions Clone() {
            var clone = new EdnsOptions {
                EnableEdns = EnableEdns,
                CompactAnswersOk = CompactAnswersOk,
                UdpBufferSize = UdpBufferSize,
                Subnet = Subnet,
                PaddingLength = PaddingLength,
                RequestNsid = RequestNsid,
                Cookie = Cookie == null ? null : (byte[])Cookie.Clone()
            };
            clone.Options.AddRange(Options);
            return clone;
        }
    }
}
