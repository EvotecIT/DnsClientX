namespace DnsClientX {
    /// <summary>
    /// Describes one ranked probe candidate in a shared probe report.
    /// </summary>
    public sealed class ResolverProbeReportResult {
        /// <summary>Gets or sets the TTL-independent answer signature used for factual comparison.</summary>
        public string AnswerSignature { get; set; } = string.Empty;

        /// <summary>Gets or sets captured query diagnostics with explicit unavailable evidence boundaries.</summary>
        public DnsQueryExplanation? Explanation { get; set; }

        /// <summary>Gets or sets endpoint hostname resolution provenance for this candidate.</summary>
        public DnsServerResolutionInfo? ServerResolution { get; set; }

        /// <summary>Gets or sets the lossless NSID hexadecimal value, empty when absent.</summary>
        public string EdnsNsidHex { get; set; } = string.Empty;

        /// <summary>Gets or sets NSID text when it consists of printable ASCII.</summary>
        public string? EdnsNsidText { get; set; }

        /// <summary>
        /// Gets or sets the candidate label.
        /// </summary>
        public string Target { get; set; } = string.Empty;

        /// <summary>Gets or sets the stable configured candidate identity; empty for legacy label-only observations.</summary>
        public string CandidateId { get; set; } = string.Empty;

        /// <summary>
        /// Gets or sets the resolver address observed for the candidate.
        /// </summary>
        public string Resolver { get; set; } = "none";

        /// <summary>
        /// Gets or sets the configured request format for the candidate.
        /// </summary>
        public DnsRequestFormat RequestFormat { get; set; }

        /// <summary>
        /// Gets or sets the effective transport observed for the candidate.
        /// </summary>
        public string Transport { get; set; } = "none";

        /// <summary>
        /// Gets or sets the DNS response status for the candidate.
        /// </summary>
        public string Status { get; set; } = "NoResponse";

        /// <summary>
        /// Gets or sets the effective error string for the candidate.
        /// </summary>
        public string Error { get; set; } = "none";

        /// <summary>Gets or sets the actual response code, or null when no DNS message arrived.</summary>
        public DnsResponseCode? ResponseCode { get; set; }

        /// <summary>Gets or sets the normalized failure category for the attempt.</summary>
        public DnsQueryErrorCode ErrorCode { get; set; }

        /// <summary>Gets or sets the normalized values of answer records of the requested type.</summary>
        public string[] RequestedAnswers { get; set; } = System.Array.Empty<string>();

        /// <summary>Gets or sets the profile expectation applied to this attempt, when configured.</summary>
        public ResolverHealthExpectation? Expectation { get; set; }

        /// <summary>Gets or sets whether the expectation matched. Null indicates insufficient evidence or no configured expectation.</summary>
        public bool? ExpectationMet { get; set; }

        /// <summary>
        /// Gets or sets why the expectation failed or could not be judged, such as
        /// "Expected NoError, got NXDomain". Null when the expectation matched or none applied.
        /// </summary>
        public string? ExpectationReason { get; set; }

        /// <summary>
        /// Gets or sets the elapsed duration in milliseconds.
        /// </summary>
        public double ElapsedMs { get; set; }

        /// <summary>
        /// Gets or sets the number of answers returned by the candidate.
        /// </summary>
        public int AnswerCount { get; set; }

        /// <summary>
        /// Gets or sets a value indicating whether the candidate succeeded.
        /// </summary>
        public bool Succeeded { get; set; }

        /// <summary>
        /// Gets or sets the ranking position of the candidate.
        /// </summary>
        public int Rank { get; set; }

        /// <summary>
        /// Gets or sets a value indicating whether the candidate was the fastest success.
        /// </summary>
        public bool IsFastestSuccess { get; set; }

        /// <summary>
        /// Gets or sets a value indicating whether the candidate was the fastest consensus responder.
        /// </summary>
        public bool IsFastestConsensus { get; set; }

        /// <summary>
        /// Gets or sets a value indicating whether the candidate is recommended.
        /// </summary>
        public bool IsRecommended { get; set; }

        /// <summary>
        /// Gets or sets a value indicating whether the overall policy passed.
        /// </summary>
        public bool PolicyPassed { get; set; }

        /// <summary>
        /// Gets or sets the overall policy reason.
        /// </summary>
        public string PolicyReason { get; set; } = "none";
    }
}
