using System;
using System.Collections.Generic;
using System.Runtime.CompilerServices;
using System.Text;

namespace DnsClientX {
    internal static class DnsCacheKeyBuilder {
        private sealed class TransportIdentity {
            internal string Value { get; } = Guid.NewGuid().ToString("N");
        }
        private static readonly ConditionalWeakTable<IDnsWireTransport, TransportIdentity> TransportIdentities = new();
        internal static string Build(Configuration configuration, string normalizedName, DnsRecordType type,
            bool requestDnsSec, bool validateDnsSec, bool returnAllTypes, bool typedRecords, bool parseTypedTxtRecords,
            TimeSpan maxCacheTtl, bool ignoreCertificateErrors) {
            var builder = new StringBuilder(256);
            Append(builder, configuration.RequestFormat.ToString());
            Append(builder, configuration.WireTransport == null ? string.Empty
                : TransportIdentities.GetValue(configuration.WireTransport, _ => new TransportIdentity()).Value);
            Append(builder, configuration.BuiltInEndpoint?.ToString() ?? string.Empty);
            Append(builder, configuration.BaseUri?.AbsoluteUri ?? configuration.Hostname ?? string.Empty);
            Append(builder, configuration.Port.ToString(System.Globalization.CultureInfo.InvariantCulture));
            Append(builder, configuration.TlsServerName ?? string.Empty);
            Append(builder, configuration.ConnectionAddress?.ToString() ?? string.Empty);
            Append(builder, configuration.DohUriTemplate ?? string.Empty);
            Append(builder, configuration.TlsTrustPolicyKey);
            Append(builder, DnsBootstrapResolver.CacheKey(configuration.BootstrapResolver));
            Append(builder, configuration.LocalEndPoint?.ToString() ?? string.Empty);
            Append(builder, configuration.MulticastInterfaceIndex?.ToString(System.Globalization.CultureInfo.InvariantCulture) ?? string.Empty);
            Append(builder, configuration.PreferredAddressFamily?.ToString() ?? string.Empty);
            Append(builder, configuration.UseTcpFallback ? "tcp-fallback" : "no-tcp-fallback");
            // A client with these protections must not reuse an answer that was fetched without them.
            Append(builder, configuration.UseDnsCookies ? "cookies" : "no-cookies");
            Append(builder, configuration.RandomizeQueryNameCase ? "random-case" : "fixed-case");
            Append(builder, configuration.PadEncryptedQueries ? "padded" : "not-padded");
            Append(builder, configuration.IterativeMaxHops.ToString(System.Globalization.CultureInfo.InvariantCulture));
            Append(builder, configuration.EnableQNameMinimization ? "qname-minimized" : "full-qname");
            Append(builder, configuration.Rfc5011TrustAnchorStorePath ?? string.Empty);
            Append(builder, validateDnsSec ? DnsSecZoneTrustAnchor.CacheIdentity(configuration.DnsSecTrustAnchors) : string.Empty);
            IDnsSecSignatureVerifier? signatureVerifier = configuration.DnsSecSignatureVerifier;
            Append(builder, !validateDnsSec || signatureVerifier == null
                ? string.Empty
                : $"{signatureVerifier.GetType().AssemblyQualifiedName}:{signatureVerifier.Name}:{RuntimeHelpers.GetHashCode(signatureVerifier)}");
            Append(builder, maxCacheTtl.Ticks.ToString(System.Globalization.CultureInfo.InvariantCulture));
            Append(builder, ignoreCertificateErrors ? "insecure-tls" : "validate-tls");
            Append(builder, DnsWireNameCodec.Canonical(normalizedName));
            Append(builder, ((ushort)type).ToString(System.Globalization.CultureInfo.InvariantCulture));
            Append(builder, requestDnsSec ? "do" : "no-do");
            Append(builder, configuration.CheckingDisabled || validateDnsSec ? "cd" : "no-cd");
            Append(builder, validateDnsSec ? "local-validation" : "no-local-validation");
            Append(builder, configuration.RecursionDesired ? "rd" : "no-rd");
            Append(builder, returnAllTypes ? "all" : "filtered");
            Append(builder, typedRecords ? "typed" : "raw");
            Append(builder, parseTypedTxtRecords ? "typed-txt" : "raw-txt");

            EdnsOptions? edns = configuration.EdnsOptions;
            Append(builder, requestDnsSec && (edns?.CompactAnswersOk ?? true) ? "co" : "no-co");
            Append(builder, (edns?.EnableEdns ?? configuration.EnableEdns) ? "edns" : "no-edns");
            Append(builder, (edns?.UdpBufferSize ?? configuration.UdpBufferSize).ToString(System.Globalization.CultureInfo.InvariantCulture));
            Append(builder, (edns != null ? edns.Subnet?.Subnet : configuration.Subnet) ?? string.Empty);
            IEnumerable<EdnsOption>? options = edns?.GetEffectiveOptions();
            if (options != null) {
                foreach (EdnsOption option in options) Append(builder, Convert.ToBase64String(option.ToByteArray()));
            }
            return builder.ToString();
        }

        internal static void Append(StringBuilder builder, string value) {
            builder.Append(value.Length).Append(':').Append(value).Append('|');
        }
    }
}
