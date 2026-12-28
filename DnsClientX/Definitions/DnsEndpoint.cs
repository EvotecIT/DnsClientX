using System;
using System.ComponentModel;
using System.Reflection;
using System.Collections.Generic;

namespace DnsClientX {
    /// <summary>
    /// Enumerates known DNS endpoints, system resolvers, and reserved legacy endpoint identifiers.
    /// Unsupported DNSCrypt and ODoH identifiers fail explicitly rather than selecting a different transport.
    /// DNS-over-HTTPS is defined in
    /// <a href="https://www.rfc-editor.org/rfc/rfc8484">RFC 8484</a>.
    /// </summary>
    /// <remarks>
    /// The values correlate with predefined settings that can be selected
    /// via <see cref="ClientXBuilder"/> when instantiating <see cref="ClientX"/>.
    /// </remarks>
    public enum DnsEndpoint {
        /// <summary>
        /// Use the system's default DNS resolver using UDP. When using this option, the system's default DNS resolver will be used.
        /// When UDP reaches the maximum packet size, it will automatically switch to TCP.
        /// </summary>
        [Description("Use the system's default DNS resolver using UDP. When UDP reaches the maximum packet size, it will automatically switch to TCP.")]
        System,
        /// <summary>
        /// Use the system's default DNS resolver using TCP. When using this option, the system's default DNS resolver will be used.
        /// </summary>
        [Description("Use the system's default DNS resolver using TCP.")]
        SystemTcp,
        /// <summary>
        /// Cloudflare DNS-over-HTTPS endpoint.
        /// </summary>
        [Description("Cloudflare DNS-over-HTTPS endpoint.")]
        Cloudflare,
        /// <summary>
        /// Cloudflare's security-focused DNS-over-HTTPS endpoint.
        /// </summary>
        [Description("Cloudflare's security-focused DNS-over-HTTPS endpoint.")]
        CloudflareSecurity,
        /// <summary>
        /// Cloudflare's family-friendly DNS-over-HTTPS endpoint.
        /// </summary>
        [Description("Cloudflare's family-friendly DNS-over-HTTPS endpoint.")]
        CloudflareFamily,
        /// <summary>
        /// Cloudflare's DNS-over-HTTPS endpoint using wire format.
        /// </summary>
        [Description("Cloudflare's DNS-over-HTTPS endpoint using wire format.")]
        CloudflareWireFormat,
        /// <summary>
        /// Cloudflare's DNS-over-HTTPS endpoint using wire format with POST method.
        /// </summary>
        [Description("Cloudflare's DNS-over-HTTPS endpoint using wire format with POST method.")]
        CloudflareWireFormatPost,
        /// <summary>
        /// Reserved legacy value. Cloudflare does not publish a JSON-over-POST DNS endpoint.
        /// </summary>
        [Description("Unsupported legacy value; Cloudflare does not publish JSON over POST. Use CloudflareWireFormatPost.")]
        CloudflareJsonPost,
        /// <summary>
        /// Google's DNS-over-HTTPS endpoint.
        /// </summary>
        [Description("Google's DNS-over-HTTPS endpoint.")]
        Google,
        /// <summary>
        /// Google's DNS-over-HTTPS endpoint using wire format over GET method.
        /// </summary>
        [Description("Google's DNS-over-HTTPS endpoint using wire format over GET method.")]
        GoogleWireFormat,
        /// <summary>
        /// Google's DNS-over-HTTPS endpoint using wire format over POST method.
        /// </summary>
        [Description("Google's DNS-over-HTTPS endpoint using wire format over POST method.")]
        GoogleWireFormatPost,
        /// <summary>
        /// Reserved legacy value. Google Public DNS does not publish a JSON-over-POST endpoint.
        /// </summary>
        [Description("Unsupported legacy value; Google does not publish JSON over POST. Use GoogleWireFormatPost.")]
        GoogleJsonPost,
        /// <summary>
        /// Quad9's DNS-over-HTTPS endpoint.
        /// </summary>
        [Description("Quad9's DNS-over-HTTPS endpoint.")]
        Quad9,
        /// <summary>
        /// Quad9's DNS-over-HTTPS endpoint with ECS support.
        /// </summary>
        [Description("Quad9's DNS-over-HTTPS endpoint with ECS support.")]
        Quad9ECS,
        /// <summary>
        /// Quad9's unsecured DNS-over-HTTPS endpoint.
        /// </summary>
        [Description("Quad9's unsecured DNS-over-HTTPS endpoint.")]
        Quad9Unsecure,
        /// <summary>
        /// OpenDNS's DNS-over-HTTPS endpoint.
        /// </summary>
        [Description("OpenDNS's DNS-over-HTTPS endpoint.")]
        OpenDNS,
        /// <summary>
        /// OpenDNS's family-friendly DNS-over-HTTPS endpoint.
        /// </summary>
        [Description("OpenDNS's family-friendly DNS-over-HTTPS endpoint.")]
        OpenDNSFamily,
        /// <summary>
        /// Reserved legacy value. Cloudflare does not publish a DNS-over-QUIC endpoint.
        /// </summary>
        [Description("Unsupported legacy value; Cloudflare does not publish a DNS-over-QUIC endpoint.")]
        CloudflareQuic,
        /// <summary>
        /// Quad9's DNS-over-HTTP/3 endpoint.
        /// </summary>
        [Description("Quad9's DNS-over-HTTP/3 endpoint (available in the core package on .NET 10 and later).")]
        Quad9Http3,
        /// <summary>
        /// Quad9's DNS-over-QUIC endpoint.
        /// </summary>
        [Description("Quad9's DNS-over-QUIC endpoint (available in the core package on .NET 10 and later when QUIC is supported).")]
        Quad9Quic,
        /// <summary>
        /// Reserved legacy value. Google Public DNS does not publish a DNS-over-QUIC endpoint.
        /// </summary>
        [Description("Unsupported legacy value; Google Public DNS does not publish a DNS-over-QUIC endpoint.")]
        GoogleQuic,
        /// <summary>
        /// AdGuard DNS-over-HTTPS endpoint.
        /// </summary>
        [Description("AdGuard DNS-over-HTTPS endpoint.")]
        AdGuard,
        /// <summary>
        /// AdGuard family protection DNS-over-HTTPS endpoint.
        /// </summary>
        [Description("AdGuard family protection DNS-over-HTTPS endpoint.")]
        AdGuardFamily,
        /// <summary>
        /// AdGuard non-filtering DNS-over-HTTPS endpoint.
        /// </summary>
        [Description("AdGuard non-filtering DNS-over-HTTPS endpoint.")]
        AdGuardNonFiltering,
        /// <summary>
        /// Generic NextDNS DNS-over-HTTPS endpoint. Use an explicit profile URL for personal filtering settings.
        /// </summary>
        [Description("Generic NextDNS DNS-over-HTTPS endpoint; personal filtering requires an explicit profile URL.")]
        NextDNS,
        /// <summary>
        /// Legacy preset identifier. Use DnsClientX.DnsCrypt with a trusted resolver stamp.
        /// </summary>
        [Description("Legacy preset; configure the optional DNSCrypt provider with a trusted resolver stamp.")]
        DnsCryptCloudflare,
        /// <summary>
        /// Legacy preset identifier. Use DnsClientX.DnsCrypt with a trusted resolver stamp.
        /// </summary>
        [Description("Legacy preset; configure the optional DNSCrypt provider with a trusted resolver stamp.")]
        DnsCryptQuad9,
        /// <summary>
        /// DNSCrypt relay server option.
        /// </summary>
        [Description("Legacy preset; configure the optional DNSCrypt provider with a trusted resolver stamp.")]
        DnsCryptRelay,
        /// <summary>
        /// DNS root servers, queried iteratively starting from one of the
        /// well known A-M root server instances.
        /// </summary>
        [Description("DNS root servers, queried iteratively starting from one of the well known A-M root server instances.")]
        RootServer,
        /// <summary>
        /// Legacy preset identifier. Use DnsClientX.Odoh with an explicit target and relay.
        /// </summary>
        [Description("Legacy preset; configure the optional ODoH provider with an explicit target and relay.")]
        CloudflareOdoh,
        /// <summary>
        /// Custom DNS endpoint configured via <see cref="Configuration"/>
        /// overrides.
        /// </summary>
        [Description("Custom DNS endpoint configured via overrides.")]
        Custom,
        /// <summary>CleanBrowsing security DoH profile, blocking malicious domains without adult-content filtering.</summary>
        [Description("CleanBrowsing Security DNS-over-HTTPS endpoint; blocks malicious domains without adult filtering.")]
        CleanBrowsingSecurity,
        /// <summary>CleanBrowsing adult-content DoH profile, including security filtering and SafeSearch.</summary>
        [Description("CleanBrowsing Adult DNS-over-HTTPS endpoint; adult-content and security filtering with SafeSearch.")]
        CleanBrowsingAdult,
        /// <summary>CleanBrowsing family DoH profile, also blocking mixed-content sites and proxy/VPN domains.</summary>
        [Description("CleanBrowsing Family DNS-over-HTTPS endpoint; family filtering with SafeSearch.")]
        CleanBrowsingFamily,
        /// <summary>Control D's unfiltered public DoH profile.</summary>
        [Description("Control D unfiltered DNS-over-HTTPS endpoint.")]
        ControlD,
        /// <summary>Control D's malware-blocking public DoH profile.</summary>
        [Description("Control D malware-blocking DNS-over-HTTPS endpoint.")]
        ControlDMalware,
        /// <summary>Control D's public DoH profile for blocking ads and tracking.</summary>
        [Description("Control D ads-and-tracking DNS-over-HTTPS endpoint.")]
        ControlDAds,
        /// <summary>Control D's family-friendly public DoH profile.</summary>
        [Description("Control D family-friendly DNS-over-HTTPS endpoint.")]
        ControlDFamily,
        /// <summary>Comodo Secure DNS public IPv4 resolvers over plain UDP, with TCP fallback.</summary>
        [Description("Comodo Secure DNS IPv4 resolvers over plain UDP with TCP fallback; not encrypted.")]
        ComodoSecureDns,
        /// <summary>DNS.WATCH public IPv4 and IPv6 resolvers over plain UDP, with TCP fallback.</summary>
        [Description("DNS.WATCH IPv4/IPv6 resolvers over plain UDP with TCP fallback; not encrypted.")]
        DnsWatch
    }

    /// <summary>
    /// Extension helpers for <see cref="DnsEndpoint"/>.
    /// </summary>
    public static class DnsEndpointExtensions {
        /// <summary>
        /// Gets the description associated with the specified <see cref="DnsEndpoint"/>.
        /// </summary>
        /// <param name="endpoint">Endpoint value.</param>
        /// <returns>Description text if available; otherwise the enum name.</returns>
        public static string GetDescription(this DnsEndpoint endpoint) {
            var member = typeof(DnsEndpoint).GetMember(endpoint.ToString());
            var attr = member.Length > 0 ? member[0].GetCustomAttribute<DescriptionAttribute>() : null;
            return attr?.Description ?? endpoint.ToString();
        }

        /// <summary>
        /// Finds the built-in provider that publishes the endpoint's address or host name,
        /// so a configured endpoint such as <c>udp@9.9.9.9:53</c> can be shown as Quad9.
        /// </summary>
        /// <param name="endpoint">A parsed resolver endpoint.</param>
        /// <param name="provider">The first matching built-in provider, in declaration order.</param>
        /// <returns><c>true</c> when a built-in provider publishes the address or host name.</returns>
        public static bool TryGetKnownProvider(this DnsResolverEndpoint endpoint, out DnsEndpoint provider) {
            if (endpoint == null) {
                throw new ArgumentNullException(nameof(endpoint));
            }
            string? host = endpoint.DohUrl?.Host ?? endpoint.Host;
            if (string.IsNullOrWhiteSpace(host)) {
                provider = default;
                return false;
            }
            return DnsProviderPresets.TryFind(host!, out provider);
        }

        /// <summary>
        /// Returns all <see cref="DnsEndpoint"/> values with their descriptions.
        /// </summary>
        /// <returns>Sequence of endpoint and description pairs.</returns>
        public static IEnumerable<(DnsEndpoint Endpoint, string Description)> GetAllWithDescriptions() {
#if NET6_0_OR_GREATER
            foreach (DnsEndpoint value in Enum.GetValues<DnsEndpoint>()) {
#else
            foreach (DnsEndpoint value in Enum.GetValues(typeof(DnsEndpoint))) {
#endif
                yield return (value, value.GetDescription());
            }
        }
    }
}
