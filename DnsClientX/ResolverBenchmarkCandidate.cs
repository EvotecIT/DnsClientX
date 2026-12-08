namespace DnsClientX {
    /// <summary>
    /// Represents one aggregated resolver candidate outcome from a benchmark workflow.
    /// </summary>
    public sealed class ResolverBenchmarkCandidate {
        /// <summary>Gets or sets the observed connection ownership mode, or Mixed for combined modes.</summary>
        public ResolverQueryConnectionMode ConnectionMode { get; set; }

        /// <summary>
        /// Gets or sets the human-readable candidate label.
        /// </summary>
        public string Target { get; set; } = string.Empty;

        /// <summary>Gets or sets the stable configured candidate identity; empty for legacy label-only observations.</summary>
        public string CandidateId { get; set; } = string.Empty;

        /// <summary>
        /// Gets or sets the resolver observed on the fastest successful attempt.
        /// </summary>
        public string Resolver { get; set; } = "none";

        /// <summary>
        /// Gets or sets the transport observed on the fastest successful attempt.
        /// </summary>
        public string Transport { get; set; } = "none";

        /// <summary>
        /// Gets or sets the total query attempts for the candidate.
        /// </summary>
        public int TotalQueries { get; set; }

        /// <summary>
        /// Gets or sets the successful query count for the candidate.
        /// </summary>
        public int SuccessCount { get; set; }

        /// <summary>
        /// Gets or sets the failed query count for the candidate.
        /// </summary>
        public int FailureCount { get; set; }

        /// <summary>
        /// Gets or sets the successful query percentage for the candidate.
        /// </summary>
        public int SuccessPercent { get; set; }

        /// <summary>
        /// Gets or sets the average successful latency in milliseconds.
        /// </summary>
        public double AverageMs { get; set; }

        /// <summary>
        /// Gets or sets the minimum successful latency in milliseconds.
        /// </summary>
        public double MinMs { get; set; }

        /// <summary>
        /// Gets or sets the maximum successful latency in milliseconds.
        /// </summary>
        public double MaxMs { get; set; }

        /// <summary>Gets or sets how many attempts received a DNS response, including negative answers.</summary>
        public int ResponseCount { get; set; }

        /// <summary>Gets or sets how many attempts timed out.</summary>
        public int TimeoutCount { get; set; }

        /// <summary>Gets or sets the nearest-rank 50th percentile latency of received responses, in milliseconds.</summary>
        public double? ResponseP50Ms { get; set; }

        /// <summary>Gets or sets the nearest-rank 95th percentile latency of received responses, in milliseconds.</summary>
        public double? ResponseP95Ms { get; set; }

        /// <summary>
        /// Gets or sets the number of distinct answer sets observed for the candidate.
        /// </summary>
        public int DistinctAnswerSets { get; set; }
    }
}
