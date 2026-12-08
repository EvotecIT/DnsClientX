using System;

namespace DnsClientX {
    /// <summary>
    /// Represents one executed resolver query attempt.
    /// </summary>
    public sealed class ResolverQueryAttemptResult {
        /// <summary>Gets or sets the executed query name, empty when not recorded by an external producer.</summary>
        public string Name { get; init; } = string.Empty;

        /// <summary>Gets or sets the executed query type, absent when not recorded by an external producer.</summary>
        public DnsRecordType? RecordType { get; init; }
        /// <summary>
        /// Gets or sets the human-readable target name for the attempt.
        /// </summary>
        public string Target { get; init; } = string.Empty;

        /// <summary>Gets or sets the stable configured candidate identity; empty for legacy label-only observations.</summary>
        public string CandidateId { get; init; } = string.Empty;

        /// <summary>
        /// Gets or sets the configured request format used for the attempt.
        /// </summary>
        public DnsRequestFormat RequestFormat { get; init; }

        /// <summary>
        /// Gets or sets the resolver address description used for the attempt.
        /// </summary>
        public string Resolver { get; init; } = "none";

        /// <summary>
        /// Gets or sets the DNS response returned by the attempt, when available.
        /// </summary>
        public DnsResponse? Response { get; init; }

        /// <summary>
        /// Gets or sets the complete request duration, including client setup, bootstrap and DNSSEC work.
        /// </summary>
        public TimeSpan Elapsed { get; init; }

        /// <summary>Gets or sets the primary transport execution duration, excluding HTTP bootstrap preparation and DNSSEC validation, when measured.</summary>
        public TimeSpan? TransportElapsed { get; init; }

        /// <summary>Gets or sets the connection ownership mode used by the attempt.</summary>
        public ResolverQueryConnectionMode ConnectionMode { get; init; }

        /// <summary>
        /// Gets or sets the execution error message, when one occurred.
        /// </summary>
        public string? Error { get; init; }

        internal DnsQueryErrorCode ExecutionErrorCode { get; init; }

        /// <summary>Gets whether the attempt returned a DNS message rather than a local error result.</summary>
        public bool ResponseReceived => Response != null &&
            (Response.ReceivedResponseCode.HasValue || Response.WireMessageLength > 0 || (Response.Exception == null &&
                string.IsNullOrWhiteSpace(Response.Error) && string.IsNullOrWhiteSpace(Error)));

        internal DnsResponseCode? ReceivedResponseCode => ResponseReceived
            ? Response!.ReceivedResponseCode ?? Response.Status
            : null;

        /// <summary>Gets the normalized failure category for an attempt with or without a response.</summary>
        public DnsQueryErrorCode ErrorCode => Response?.ErrorCode ?? ExecutionErrorCode;

        internal ResolverQueryAttemptResult WithConnectionMode(ResolverQueryConnectionMode mode) => new() {
            Target = Target, CandidateId = CandidateId, RequestFormat = RequestFormat, Resolver = Resolver, Response = Response,
            Elapsed = Elapsed, TransportElapsed = TransportElapsed, Error = Error, ConnectionMode = mode,
            Name = Name, RecordType = RecordType, ExecutionErrorCode = ExecutionErrorCode
        };

        internal ResolverQueryAttemptResult WithQuery(string name, DnsRecordType type) => new() {
            Target = Target, CandidateId = CandidateId, RequestFormat = RequestFormat, Resolver = Resolver, Response = Response,
            Elapsed = Elapsed, TransportElapsed = TransportElapsed, Error = Error, ConnectionMode = ConnectionMode,
            Name = name, RecordType = type, ExecutionErrorCode = ExecutionErrorCode
        };

        internal ResolverQueryAttemptResult WithCandidate(ResolverExecutionTarget target) => new() {
            Target = target.DisplayName, CandidateId = target.CandidateId, RequestFormat = RequestFormat,
            Resolver = Resolver, Response = Response, Elapsed = Elapsed, TransportElapsed = TransportElapsed,
            Error = Error, ConnectionMode = ConnectionMode, Name = Name, RecordType = RecordType,
            ExecutionErrorCode = ExecutionErrorCode
        };

        /// <summary>
        /// Gets a value indicating whether the attempt completed successfully.
        /// </summary>
        public bool Succeeded =>
            Response != null &&
            Response.Status == DnsResponseCode.NoError &&
            string.IsNullOrWhiteSpace(Response.Error);

        /// <summary>
        /// Gets the effective transport name for the attempt.
        /// </summary>
        public string Transport =>
            Response?.UsedTransport.ToString() ??
            DnsRequestFormatMapper.ToTransport(RequestFormat).ToString();

        /// <summary>
        /// Gets the response status name for the attempt.
        /// </summary>
        public string Status => Response?.Status.ToString() ?? "NoResponse";

        /// <summary>
        /// Gets the number of answer records returned by the attempt.
        /// </summary>
        public int AnswerCount => Response?.Answers?.Length ?? 0;

        /// <summary>
        /// Gets the normalized answer signature for the attempt.
        /// </summary>
        public string AnswerSignature => DnsResponseAnswerSignature.Build(Response);

        /// <summary>
        /// Gets the effective error string for the attempt.
        /// </summary>
        public string EffectiveError {
            get {
                if (!string.IsNullOrWhiteSpace(Error)) {
                    return Error!;
                }

                if (!string.IsNullOrWhiteSpace(Response?.Error)) {
                    return Response!.Error!;
                }

                if (Response != null && Response.ErrorCode != DnsQueryErrorCode.None) {
                    return Response.ErrorCode.ToString();
                }

                return "none";
            }
        }
    }
}
