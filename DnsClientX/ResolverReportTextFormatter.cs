using System;
using System.Collections.Generic;
using System.Linq;

namespace DnsClientX {
    /// <summary>
    /// Formats shared resolver reports into human-readable summary strings.
    /// </summary>
    public static class ResolverReportTextFormatter {
        /// <summary>
        /// Describes the fastest successful probe target.
        /// </summary>
        public static string DescribeProbeFastestSuccess(ResolverProbeReportSummary summary, Func<TimeSpan, string> durationFormatter) {
            if (summary == null) {
                throw new ArgumentNullException(nameof(summary));
            }

            if (string.Equals(summary.FastestSuccessTarget, "none", StringComparison.OrdinalIgnoreCase)) {
                return "none";
            }

            return DnsTerminalText.Escape($"{summary.FastestSuccessTarget} in {durationFormatter(TimeSpan.FromMilliseconds(summary.FastestSuccessMs))} via {summary.FastestSuccessTransport}{DescribeIdentitySuffix(summary.FastestSuccessCandidateId)}");
        }

        /// <summary>
        /// Describes the fastest consensus probe target.
        /// </summary>
        public static string DescribeProbeFastestConsensus(ResolverProbeReportSummary summary, Func<TimeSpan, string> durationFormatter) {
            if (summary == null) {
                throw new ArgumentNullException(nameof(summary));
            }

            if (string.Equals(summary.FastestConsensusTarget, "none", StringComparison.OrdinalIgnoreCase)) {
                return "none";
            }

            return DnsTerminalText.Escape($"{summary.FastestConsensusTarget} in {durationFormatter(TimeSpan.FromMilliseconds(summary.FastestConsensusMs))} via {summary.FastestConsensusTransport}{DescribeIdentitySuffix(summary.FastestConsensusCandidateId)}");
        }

        /// <summary>
        /// Describes probe transport coverage.
        /// </summary>
        public static string DescribeProbeTransportCoverage(ResolverProbeReportSummary summary) {
            if (summary == null) {
                throw new ArgumentNullException(nameof(summary));
            }

            return summary.TransportCoverage.Length == 0
                ? "none"
                : DnsTerminalText.Escape(string.Join(" | ", summary.TransportCoverage.Select(entry => $"{entry.Transport} {entry.SuccessfulCount}/{entry.TotalCount}")));
        }

        /// <summary>
        /// Describes probe answer consensus.
        /// </summary>
        public static string DescribeProbeAnswerConsensus(ResolverProbeReportSummary summary) {
            if (summary == null) {
                throw new ArgumentNullException(nameof(summary));
            }

            return summary.ConsensusTotal == 0
                ? "none"
                : $"{summary.ConsensusCount}/{summary.ConsensusTotal} successful probes agree";
        }

        /// <summary>
        /// Describes mismatched probe targets.
        /// </summary>
        public static string DescribeProbeMismatchedTargets(ResolverProbeReportSummary summary) {
            if (summary == null) {
                throw new ArgumentNullException(nameof(summary));
            }

            return summary.MismatchedTargets.Length == 0
                ? "none"
                : DnsTerminalText.Escape(DescribeCandidates(summary.MismatchedTargets, summary.MismatchedCandidateIds));
        }

        /// <summary>
        /// Describes distinct successful probe answer variants.
        /// </summary>
        public static string DescribeProbeAnswerVariants(ResolverProbeReportSummary summary) {
            if (summary == null) {
                throw new ArgumentNullException(nameof(summary));
            }

            return summary.AnswerVariants.Length == 0
                ? "none"
                : DnsTerminalText.Escape(string.Join(" | ", summary.AnswerVariants.Select((variant, index) => $"[{index + 1}] {variant.AnswerSet} <- {DescribeCandidates(variant.Targets, variant.CandidateIds)}")));
        }

        /// <summary>
        /// Describes the recommended probe target.
        /// </summary>
        public static string DescribeProbeRecommended(ResolverProbeReportSummary summary, Func<TimeSpan, string> durationFormatter) {
            if (summary == null) {
                throw new ArgumentNullException(nameof(summary));
            }

            if (!summary.RecommendationAvailable) {
                return "none";
            }

            return DnsTerminalText.Escape($"{summary.RecommendedTarget} in {durationFormatter(TimeSpan.FromMilliseconds(summary.RecommendedAverageMs))} via {summary.RecommendedTransport}{DescribeIdentitySuffix(summary.RecommendedCandidateId)}");
        }

        /// <summary>
        /// Describes runtime capability warnings captured during a probe run.
        /// </summary>
        public static string DescribeProbeRuntimeCapabilities(ResolverProbeReportSummary summary) {
            if (summary == null) {
                throw new ArgumentNullException(nameof(summary));
            }

            return summary.RuntimeCapabilityWarnings.Length == 0
                ? "all requested transports supported on this runtime"
                : DnsTerminalText.Escape(string.Join(" | ", summary.RuntimeCapabilityWarnings));
        }

        /// <summary>
        /// Builds the machine-readable probe summary line.
        /// </summary>
        public static string BuildProbeSummaryLine(ResolverProbeReportSummary summary, int exitCode) {
            if (summary == null) {
                throw new ArgumentNullException(nameof(summary));
            }

            return string.Join(" ", new[] {
                "PROBE_SUMMARY",
                "summary_version=1",
                $"result={(summary.PolicyPassed ? "pass" : "fail")}",
                $"exit_code={exitCode}",
                $"successful={summary.SuccessfulCandidates}",
                $"total={summary.CandidateCount}",
                $"success_percent={summary.SuccessPercent}",
                $"consensus_count={summary.ConsensusCount}",
                $"consensus_total={summary.ConsensusTotal}",
                $"consensus_percent={summary.ConsensusPercent}",
                $"distinct_answer_sets={summary.DistinctAnswerSets}",
                $"fastest_success_target={NormalizeSummaryToken(summary.FastestSuccessTarget)}",
                $"fastest_success_candidate_id={EncodeSummaryIdentity(summary.FastestSuccessCandidateId)}",
                $"fastest_success_transport={NormalizeSummaryToken(summary.FastestSuccessTransport)}",
                $"fastest_success_ms={(int)Math.Round(summary.FastestSuccessMs, MidpointRounding.AwayFromZero)}",
                $"fastest_consensus_target={NormalizeSummaryToken(summary.FastestConsensusTarget)}",
                $"fastest_consensus_candidate_id={EncodeSummaryIdentity(summary.FastestConsensusCandidateId)}",
                $"fastest_consensus_transport={NormalizeSummaryToken(summary.FastestConsensusTransport)}",
                $"fastest_consensus_ms={(int)Math.Round(summary.FastestConsensusMs, MidpointRounding.AwayFromZero)}",
                $"recommended_target={NormalizeSummaryToken(summary.RecommendedTarget)}",
                $"recommended_candidate_id={EncodeSummaryIdentity(summary.RecommendedCandidateId)}",
                $"recommended_resolver={NormalizeSummaryToken(summary.RecommendedResolver)}",
                $"recommended_transport={NormalizeSummaryToken(summary.RecommendedTransport)}",
                $"recommended_ms={(int)Math.Round(summary.RecommendedAverageMs, MidpointRounding.AwayFromZero)}",
                $"recommended_status={NormalizeSummaryToken(summary.RecommendationStatus)}",
                $"recommendation_source={NormalizeSummaryToken(summary.RecommendationSource)}",
                $"why_not_recommended={NormalizeSummaryToken(summary.RecommendationReason)}",
                $"runtime_unsupported_candidates={summary.RuntimeUnsupportedCandidateCount}",
                $"policy_reason={NormalizeSummaryToken(summary.PolicyReason)}"
            });
        }

        /// <summary>
        /// Builds the machine-readable benchmark summary line.
        /// </summary>
        public static string BuildBenchmarkSummaryLine(ResolverBenchmarkReportSummary summary, int exitCode) {
            if (summary == null) {
                throw new ArgumentNullException(nameof(summary));
            }

            return string.Join(" ", new[] {
                "BENCHMARK_SUMMARY",
                "summary_version=1",
                $"connections={summary.ConnectionMode}",
                $"result={(summary.PolicyPassed ? "pass" : "fail")}",
                $"exit_code={exitCode}",
                $"candidates={summary.CandidateCount}",
                $"successful_candidates={summary.SuccessfulCandidates}",
                $"total_queries={summary.OverallQueryCount}",
                $"successful_queries={summary.OverallSuccessCount}",
                $"success_percent={summary.OverallSuccessPercent}",
                $"timeout_ms={summary.TimeoutMs}",
                $"concurrency={summary.MaxConcurrency}",
                $"policy_result={(summary.PolicyPassed ? "pass" : "fail")}",
                $"policy_reason={NormalizeSummaryToken(summary.PolicyReason)}",
                $"runtime_unsupported_candidates={summary.RuntimeUnsupportedCandidateCount}",
                $"best_target={NormalizeSummaryToken(summary.RecommendedTarget)}",
                $"best_candidate_id={EncodeSummaryIdentity(summary.RecommendedCandidateId)}",
                $"best_resolver={NormalizeSummaryToken(summary.RecommendedResolver)}",
                $"best_transport={NormalizeSummaryToken(summary.RecommendedTransport)}",
                $"best_avg_ms={(int)Math.Round(summary.RecommendedAverageMs, MidpointRounding.AwayFromZero)}"
            });
        }

        /// <summary>
        /// Builds the human-readable ranked benchmark line for one result.
        /// </summary>
        public static string BuildBenchmarkRankedLine(ResolverBenchmarkReportResult result, int rankIndex, Func<TimeSpan, string> durationFormatter) {
            if (result == null) {
                throw new ArgumentNullException(nameof(result));
            }

            string average = result.SuccessCount == 0 ? "n/a" : durationFormatter(TimeSpan.FromMilliseconds(result.AverageMs));
            return DnsTerminalText.Escape($"  Ranked {rankIndex}: {result.Target} avg {average}, success {result.SuccessPercent}% ({result.SuccessCount}/{result.TotalQueries}), resolver {result.Resolver}{DescribeIdentitySuffix(result.CandidateId)}");
        }

        /// <summary>
        /// Describes the best benchmark endpoint.
        /// </summary>
        public static string DescribeBenchmarkBest(IReadOnlyList<ResolverBenchmarkReportResult> results, ResolverBenchmarkReportSummary summary, Func<TimeSpan, string> durationFormatter) {
            if (summary == null) {
                throw new ArgumentNullException(nameof(summary));
            }

            ResolverBenchmarkReportResult? best = summary.RecommendationAvailable
                ? results.FirstOrDefault(result => string.Equals(
                    ResolverCandidateIdentity.GroupKey(result.CandidateId, result.Target),
                    ResolverCandidateIdentity.GroupKey(summary.RecommendedCandidateId, summary.RecommendedTarget), StringComparison.Ordinal))
                : results.FirstOrDefault(result => result.SuccessCount > 0);

            return best == null
                ? "none"
                : DnsTerminalText.Escape($"{best.Target} in {durationFormatter(TimeSpan.FromMilliseconds(best.AverageMs))} average ({best.SuccessPercent}% success){DescribeIdentitySuffix(best.CandidateId)}");
        }

        /// <summary>
        /// Describes runtime capability warnings captured during a benchmark run.
        /// </summary>
        public static string DescribeBenchmarkRuntimeCapabilities(ResolverBenchmarkReportSummary summary) {
            if (summary == null) {
                throw new ArgumentNullException(nameof(summary));
            }

            return summary.RuntimeCapabilityWarnings.Length == 0
                ? "all requested transports supported on this runtime"
                : DnsTerminalText.Escape(string.Join(" | ", summary.RuntimeCapabilityWarnings));
        }

        /// <summary>
        /// Builds the human-readable lines for one probe result block.
        /// </summary>
        public static string[] BuildProbeResultLines(ResolverQueryAttemptResult result, Func<TimeSpan, string> durationFormatter) {
            if (result == null) {
                throw new ArgumentNullException(nameof(result));
            }

            string status = result.Succeeded ? "OK" : "FAIL";
            var lines = new List<string> {
                $"  [{status}] {result.Target} via {result.RequestFormat}{DescribeIdentitySuffix(result.CandidateId)}",
                $"      Resolver: {result.Resolver}",
                $"      Status: {result.Status}",
                $"      Transport: {result.Transport}",
                $"      Elapsed: {durationFormatter(result.Elapsed)}",
                $"      Answers: {result.AnswerCount}"
            };

            if (!string.Equals(result.EffectiveError, "none", StringComparison.OrdinalIgnoreCase)) {
                lines.Add($"      Error: {result.EffectiveError}");
            }

            return EscapeLines(lines);
        }

        /// <summary>
        /// Builds the human-readable lines for one probe result block from a shared probe report result.
        /// </summary>
        public static string[] BuildProbeResultLines(ResolverProbeReportResult result, Func<TimeSpan, string> durationFormatter) {
            if (result == null) {
                throw new ArgumentNullException(nameof(result));
            }

            string status = result.Expectation != null
                ? result.ExpectationMet switch { true => "PASS", false => "FAIL", null => "INCONCLUSIVE" }
                : result.Succeeded ? "OK" : result.ResponseCode.HasValue ? "REPLY" : "FAIL";
            var lines = new List<string> {
                $"  [{status}] {result.Target} via {result.RequestFormat}{DescribeIdentitySuffix(result.CandidateId)}",
                $"      Resolver: {result.Resolver}",
                $"      Status: {result.ResponseCode?.ToString() ?? "No DNS response"}",
                $"      Transport: {result.Transport}",
                $"      Elapsed: {durationFormatter(TimeSpan.FromMilliseconds(result.ElapsedMs))}",
                $"      Answers: {result.AnswerCount}"
            };

            if (result.RequestedAnswers.Length > 0) {
                lines.Add($"      Requested answers: {string.Join(", ", result.RequestedAnswers)}");
            }

            if (result.Explanation is { } evidence) {
                if (evidence.WireResponseBytes.HasValue || evidence.TruncatedUdpResponseBytes.HasValue) {
                    string fallback = evidence.TruncatedUdpResponseBytes is int udpBytes
                        ? $" after {udpBytes}-byte truncated UDP reply"
                        : string.Empty;
                    string size = evidence.WireResponseBytes is int bytes ? $"{bytes} bytes" : "no final DNS message";
                    lines.Add($"      Wire response: {size}{fallback}");
                }
                if (evidence.ResolverAuthenticData) {
                    lines.Add("      DNSSEC: resolver set AD");
                }
                foreach (ExtendedDnsErrorInfo ede in evidence.ExtendedDnsErrors) {
                    string name = string.IsNullOrEmpty(ede.Name) ? string.Empty : $" ({ede.Name})";
                    lines.Add(string.IsNullOrWhiteSpace(ede.Text) ? $"      EDE {ede.Code}{name}" : $"      EDE {ede.Code}{name}: {ede.Text}");
                }
            }

            if (!string.Equals(result.Error, "none", StringComparison.OrdinalIgnoreCase)) {
                lines.Add($"      Error: {result.Error}");
            }

            return EscapeLines(lines);
        }

        /// <summary>
        /// Builds the human-readable lines for one benchmark result block.
        /// </summary>
        public static string[] BuildBenchmarkResultLines(ResolverBenchmarkReportResult result, Func<TimeSpan, string> durationFormatter) {
            if (result == null) {
                throw new ArgumentNullException(nameof(result));
            }

            string status = result.SuccessCount > 0 ? "OK" : result.ResponseCount > 0 ? "REPLY" : "FAIL";
            return EscapeLines(new[] {
                $"  [{status}] {DescribeCandidate(result.Target, result.CandidateId)}",
                $"      Resolver: {result.Resolver}",
                $"      Transport: {result.Transport}",
                $"      Success rate: {result.SuccessPercent}% ({result.SuccessCount}/{result.TotalQueries})",
                $"      Average: {durationFormatter(TimeSpan.FromMilliseconds(result.AverageMs))}",
                $"      Min: {durationFormatter(TimeSpan.FromMilliseconds(result.MinMs))}",
                $"      Max: {durationFormatter(TimeSpan.FromMilliseconds(result.MaxMs))}",
                $"      DNS replies: {result.ResponseCount}/{result.TotalQueries}; timeouts: {result.TimeoutCount}/{result.TotalQueries}",
                $"      Response p50 / p95: {FormatPercentile(result.ResponseP50Ms, durationFormatter)} / {FormatPercentile(result.ResponseP95Ms, durationFormatter)}",
                $"      Distinct answer sets: {result.DistinctAnswerSets}"
            });
        }

        private static string FormatPercentile(double? value, Func<TimeSpan, string> durationFormatter) =>
            value.HasValue ? durationFormatter(TimeSpan.FromMilliseconds(value.Value)) : "unavailable";

        /// <summary>
        /// Builds the human-readable lines for single-target explain output.
        /// </summary>
        public static string[] BuildSingleOperationExplainLines(
            ResolverSingleOperationResult result,
            string operation,
            string target,
            DnsRecordType recordType,
            bool requestDnsSec,
            bool validateDnsSec,
            Func<TimeSpan, string> durationFormatter,
            string? zone = null,
            int? ttl = null) {
            if (result == null) {
                throw new ArgumentNullException(nameof(result));
            }

            if (durationFormatter == null) {
                throw new ArgumentNullException(nameof(durationFormatter));
            }

            DnsResponse response = result.Response;
            var lines = new List<string> {
                "Explain:",
                $"  Operation: {operation}"
            };

            if (!string.IsNullOrWhiteSpace(zone)) {
                lines.Add($"  Zone: {zone}");
            }

            lines.Add($"  Target: {target}");
            lines.Add($"  Type: {recordType}");

            if (ttl.HasValue) {
                lines.Add($"  TTL: {ttl.Value}");
            }

            lines.Add($"  Resolver profile: {result.SelectionStrategy} via {result.RequestFormat}");
            lines.Add($"  Resolver: {DescribeSingleOperationResolver(result)}");
            lines.Add($"  Runtime transport support: {DescribeTransportSupport(result.RequestFormat)}");
            lines.Add($"  Actual transport: {response.UsedTransport}");
            if (response.ServerResolution is { } resolution) {
                lines.Add($"  Endpoint address: {resolution.Hostname} -> {resolution.Address ?? "unavailable"}");
                lines.Add($"  Bootstrap resolver: {resolution.BootstrapResolver ?? "system"}");
                lines.Add($"  Endpoint address cached: {resolution.ServedFromCache}; stale: {resolution.UsedStaleAddress}");
                if (!string.IsNullOrEmpty(resolution.Error)) lines.Add($"  Endpoint resolution detail: {resolution.Error}");
            }
            if (response.EdnsNsid.Length > 0) {
                lines.Add($"  NSID hex: {response.EdnsNsidHex}");
                if (response.EdnsNsidText != null) lines.Add($"  NSID text: {response.EdnsNsidText}");
            }
            lines.Add($"  Cache enabled: {result.CacheEnabled}");
            lines.Add($"  Attempts recorded: {result.AuditTrail.Length}");
            lines.Add($"  Final source: {DescribeSingleOperationFinalSource(result)}");
            lines.Add($"  Resolvers tried: {DescribeSingleOperationAttemptResolvers(result)}");
            lines.Add($"  Retry reasons: {DescribeSingleOperationRetryReasons(result)}");
            lines.Add($"  DNSSEC requested: {requestDnsSec || validateDnsSec}");
            lines.Add($"  DNSSEC validation requested: {validateDnsSec}");
            lines.Add($"  DNSSEC validation status: {response.DnsSecValidationStatus}");
            if (!string.IsNullOrWhiteSpace(response.DnsSecValidationMessage)) {
                lines.Add($"  DNSSEC validation detail: {response.DnsSecValidationMessage}");
            }
            lines.Add($"  Retries: {response.RetryCount}");
            lines.Add($"  Elapsed: {durationFormatter(response.RoundTripTime > TimeSpan.Zero ? response.RoundTripTime : result.Elapsed)}");
            lines.Add($"  Answers: {response.Answers?.Length ?? 0}");
            lines.Add($"  Authorities: {response.Authorities?.Length ?? 0}");
            lines.Add($"  Additional: {response.Additional?.Length ?? 0}");
            lines.Add($"  Truncated: {response.IsTruncated}");
            lines.Add($"  AuthenticData: {response.AuthenticData}");
            lines.Add($"  CheckingDisabled: {response.CheckingDisabled}");

            return EscapeLines(lines);
        }

        /// <summary>
        /// Builds the human-readable lines for single-target trace output.
        /// </summary>
        public static string[] BuildSingleOperationTraceLines(ResolverSingleOperationResult result, Func<TimeSpan, string> durationFormatter) {
            if (result == null) {
                throw new ArgumentNullException(nameof(result));
            }

            if (durationFormatter == null) {
                throw new ArgumentNullException(nameof(durationFormatter));
            }

            DnsResponse response = result.Response;
            var lines = new List<string> {
                "Trace:",
                $"  Audit entries: {result.AuditTrail.Length}",
                $"  Question count: {response.Questions?.Length ?? 0}",
                $"  Used transport: {response.UsedTransport}",
                $"  Error code: {response.ErrorCode}"
            };

            foreach (string diagnostic in DnsResponseTextFormatter.BuildDiagnosticLines(response)) { lines.Add("  " + diagnostic); }

            foreach (DnsQuestion question in response.Questions ?? Array.Empty<DnsQuestion>()) {
                lines.Add($"  Question: {question.Name} {question.Type} via {question.RequestFormat}");
            }

            foreach (AuditEntry entry in result.AuditTrail) {
                int attempt = entry.AttemptNumber > 0 ? entry.AttemptNumber : 1;
                string outcome = entry.Response != null ? entry.Response.Status.ToString() : "NoResponse";
                string exception = entry.Exception?.GetType().Name ?? "None";
                string resolver = !string.IsNullOrWhiteSpace(entry.ResolverHost)
                    ? $"{entry.ResolverHost}:{entry.ResolverPort}"
                    : "(unknown)";
                string cache = entry.ServedFromCache ? "cache" : "network";
                string retry = string.IsNullOrWhiteSpace(entry.RetryReason) ? string.Empty : $", retry: {entry.RetryReason}";
                lines.Add($"  Attempt {attempt}: {entry.Name} {entry.RecordType} via {entry.RequestFormat}/{entry.UsedTransport} to {resolver} => {outcome} in {durationFormatter(entry.Duration)} ({cache}, exception: {exception}{retry})");
            }

            return EscapeLines(lines);
        }

        private static string DescribeSingleOperationResolver(ResolverSingleOperationResult result) {
            string? host = result.Response.ServerAddress;
            if (string.IsNullOrWhiteSpace(host)) {
                host = result.ConfiguredResolverHost;
            }

            if (string.IsNullOrWhiteSpace(host)) {
                host = "(unknown)";
            }

            return $"{host}:{result.ConfiguredResolverPort}";
        }

        private static string DescribeSingleOperationFinalSource(ResolverSingleOperationResult result) {
            AuditEntry? last = null;
            foreach (AuditEntry entry in result.AuditTrail) {
                last = entry;
            }

            if (last == null) {
                return "unknown";
            }

            return last.ServedFromCache ? "cache" : "network";
        }

        private static string DescribeSingleOperationAttemptResolvers(ResolverSingleOperationResult result) {
            string[] resolvers = result.AuditTrail
                .Select(entry => !string.IsNullOrWhiteSpace(entry.ResolverHost)
                    ? $"{entry.ResolverHost}:{entry.ResolverPort}"
                    : "(unknown)")
                .Distinct(StringComparer.OrdinalIgnoreCase)
                .ToArray();

            return resolvers.Length == 0 ? "none" : string.Join(" -> ", resolvers);
        }

        private static string DescribeSingleOperationRetryReasons(ResolverSingleOperationResult result) {
            string[] reasons = result.AuditTrail
                .Select(entry => entry.RetryReason)
                .Where(reason => !string.IsNullOrWhiteSpace(reason))
                .Select(reason => reason!)
                .Distinct(StringComparer.Ordinal)
                .ToArray();

            return reasons.Length == 0 ? "none" : string.Join(" | ", reasons);
        }

        private static string DescribeTransportSupport(DnsRequestFormat requestFormat) {
            return DnsTransportCapabilities.Supports(requestFormat)
                ? "supported"
                : DnsTransportCapabilities.GetUnsupportedMessage(requestFormat);
        }

        private static string DescribeCandidate(string target, string candidateId) =>
            target + DescribeIdentitySuffix(candidateId);

        private static string DescribeIdentitySuffix(string candidateId) =>
            string.IsNullOrWhiteSpace(candidateId) ? string.Empty : $" (candidate: {candidateId})";

        private static string DescribeCandidates(string[] targets, string[] candidateIds) =>
            string.Join(", ", targets.Select((target, index) => DescribeCandidate(target,
                candidateIds.Length == targets.Length ? candidateIds[index] : string.Empty)));

        // Preserve opaque IDs exactly, while keeping each machine-summary value in one token.
        private static string EncodeSummaryIdentity(string? value) =>
            string.IsNullOrWhiteSpace(value) ? "none" : Uri.EscapeDataString(value!);

        private static string NormalizeSummaryToken(string? value) {
            if (string.IsNullOrWhiteSpace(value)) {
                return "none";
            }

            string text = value!;
            var chars = new char[text.Length];
            int length = 0;
            bool previousUnderscore = false;

            foreach (char c in text) {
                char normalized;
                if (char.IsLetterOrDigit(c)) {
                    normalized = char.ToLowerInvariant(c);
                    previousUnderscore = false;
                } else {
                    if (previousUnderscore) {
                        continue;
                    }

                    normalized = '_';
                    previousUnderscore = true;
                }

                chars[length++] = normalized;
            }

            if (length == 0) {
                return "none";
            }

            while (length > 0 && chars[length - 1] == '_') {
                length--;
            }

            return length == 0 ? "none" : new string(chars, 0, length);
        }

        private static string[] EscapeLines(IEnumerable<string> lines) =>
            lines.Select(DnsTerminalText.Escape).ToArray();
    }
}
