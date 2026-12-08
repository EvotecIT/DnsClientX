namespace DnsClientX {
    /// <summary>Defines observable DNS results expected from one profile question and optional resolver.</summary>
    public sealed class ResolverHealthExpectation {
        /// <summary>Gets or sets the name to match in the existing query catalog.</summary>
        public string Name { get; set; } = string.Empty;

        /// <summary>Gets or sets the record type to match in the existing query catalog.</summary>
        public DnsRecordType RecordType { get; set; } = DnsRecordType.A;

        /// <summary>Gets or sets the exact configured endpoint value or built-in resolver name. Null applies to all targets.</summary>
        public string? Resolver { get; set; }

        /// <summary>Gets or sets the expected DNS response code. A local error does not satisfy this condition.</summary>
        public DnsResponseCode? ResponseCode { get; set; }

        /// <summary>Gets or sets whether the requested record type must be present in the answer.</summary>
        public bool? HasAnswer { get; set; }

        /// <summary>Gets or sets an exact normalized answer value that must be present.</summary>
        public string? RequiredAnswer { get; set; }

        /// <summary>Gets or sets an exact normalized answer value that must be absent.</summary>
        public string? ForbiddenAnswer { get; set; }

        /// <summary>Gets or sets the expected upstream DNSSEC Authenticated Data flag.</summary>
        public bool? AuthenticData { get; set; }

        /// <summary>Gets or sets the expected Extended DNS Error code.</summary>
        public ushort? ExtendedDnsErrorCode { get; set; }
    }
}
