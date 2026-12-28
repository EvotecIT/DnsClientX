namespace DnsClientX {
    internal static class DnsWireQueryBuilder {
        // RFC 8467 section 4.1: clients pad queries to the closest multiple of 128 octets.
        private const int PaddingBlockLength = 128;

        /// <summary>Builds a query for an encrypted transport, padded unless the configuration says otherwise.</summary>
        internal static DnsMessage BuildEncryptedQuery(string name, DnsRecordType type, bool requestDnsSec, Configuration cfg,
            bool checkingDisabled, ushort? transactionId = null, bool alwaysPad = false) {
            DnsMessage query = BuildQuery(name, type, requestDnsSec, cfg, checkingDisabled, transactionId);
            if (HasConfiguredPadding(cfg.EdnsOptions) || !(alwaysPad || AllowsAutomaticPadding(cfg))) {
                return query;
            }
            byte[] bytes = query.SerializeDnsWireFormat();
            bool hasOpt = bytes[10] != 0 || bytes[11] != 0;
            // The option header takes 4 octets, and a new OPT record 11 more.
            int unpaddedLength = bytes.Length + (hasOpt ? 4 : 15);
            int paddingLength = (PaddingBlockLength - unpaddedLength % PaddingBlockLength) % PaddingBlockLength;
            if (!alwaysPad && unpaddedLength + paddingLength > ushort.MaxValue) {
                return query;
            }
            return BuildQuery(name, type, requestDnsSec, cfg, checkingDisabled, query.TransactionId,
                new EdnsOption[] { new PaddingOption(paddingLength) });
        }

        // RFC 7830 forbids padding without encryption, and DNS over HTTP can be configured with a plain http URI.
        private static bool AllowsAutomaticPadding(Configuration cfg) => cfg.PadEncryptedQueries
            && (cfg.EdnsOptions?.EnableEdns ?? true) && cfg.BaseUri?.Scheme != System.Uri.UriSchemeHttp;

        private static bool HasConfiguredPadding(EdnsOptions? options) => options != null
            && (options.PaddingLength > 0 || options.Options.Exists(option => option.Code == PaddingOption.OptionCode));

        internal static DnsMessage BuildQuery(string name, DnsRecordType type, bool requestDnsSec, Configuration cfg,
            bool? checkingDisabled = null, ushort? transactionId = null,
            System.Collections.Generic.IEnumerable<EdnsOption>? additionalOptions = null) {
            var edns = cfg.EdnsOptions;
            bool enableEdns = cfg.EnableEdns;
            int udpSize = cfg.UdpBufferSize;
            string? subnet = cfg.Subnet;
            System.Collections.Generic.IEnumerable<EdnsOption>? options = null;
            if (edns != null) {
                enableEdns = edns.EnableEdns;
                udpSize = edns.UdpBufferSize;
                subnet = edns.Subnet?.Subnet;
                options = edns.GetEffectiveOptions();
            }
            if (additionalOptions != null) {
                var combined = new System.Collections.Generic.List<EdnsOption>();
                if (options != null) combined.AddRange(options);
                combined.AddRange(additionalOptions);
                options = combined;
                enableEdns = true;
            }
            return new DnsMessage(name, type, new DnsMessageOptions(
                RequestDnsSec: requestDnsSec,
                EnableEdns: enableEdns,
                UdpBufferSize: udpSize,
                Subnet: string.IsNullOrEmpty(subnet) ? null : new EdnsClientSubnetOption(subnet!),
                CheckingDisabled: checkingDisabled ?? cfg.CheckingDisabled,
                Options: options,
                RecursionDesired: cfg.RecursionDesired,
                TransactionId: transactionId) {
                CompactAnswersOk = requestDnsSec && (edns?.CompactAnswersOk ?? true)
            });
        }
    }
}
