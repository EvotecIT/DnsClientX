namespace DnsClientX {
    /// <summary>
    /// Describes the outcome of local DNSSEC validation.
    /// </summary>
    public enum DnsSecValidationStatus {
        /// <summary>DNSSEC validation was not requested.</summary>
        NotRequested,

        /// <summary>A complete chain from the answer to a configured trust anchor was verified.</summary>
        Secure,

        /// <summary>
        /// The answer has no DNSSEC protection that can be checked, and a secure parent or the zone itself proved why: the zone is
        /// unsigned, uses only unknown algorithms or digests, denies names with NSEC3 Opt-Out, or uses too many NSEC3 iterations.
        /// </summary>
        Insecure,

        /// <summary>Cryptographic data was present but failed validation.</summary>
        Bogus,

        /// <summary>The available data or supported algorithms were insufficient to prove a result.</summary>
        Indeterminate
    }
}
