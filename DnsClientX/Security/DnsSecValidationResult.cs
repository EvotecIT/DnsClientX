namespace DnsClientX {
    internal readonly struct DnsSecValidationResult {
        internal DnsSecValidationResult(DnsSecValidationStatus status, string message, bool overIterationLimit = false) {
            Status = status;
            Message = message;
            OverIterationLimit = overIterationLimit;
        }

        internal DnsSecValidationStatus Status { get; }
        internal string Message { get; }

        /// <summary>
        /// Whether the result is insecure only because NSEC3 records use too many hash iterations, which proves nothing
        /// about the name.
        /// </summary>
        internal bool OverIterationLimit { get; }

        internal static DnsSecValidationResult Secure(string message) => new(DnsSecValidationStatus.Secure, message);
        internal static DnsSecValidationResult Insecure(string message) => new(DnsSecValidationStatus.Insecure, message);
        internal static DnsSecValidationResult Bogus(string message) => new(DnsSecValidationStatus.Bogus, message);
        internal static DnsSecValidationResult Indeterminate(string message) => new(DnsSecValidationStatus.Indeterminate, message);
    }
}
