using System;
using System.Collections.Generic;
using System.Linq;

namespace DnsClientX {
    /// <summary>
    /// Builds shared benchmark reports from executed query attempts.
    /// </summary>
    public static class ResolverBenchmarkReportBuilder {
        /// <summary>
        /// Builds a shared benchmark report from executed attempts and policy settings.
        /// </summary>
        public static ResolverBenchmarkReport Build(
            IReadOnlyList<ResolverQueryAttemptResult> attempts,
            string[] names,
            DnsRecordType[] recordTypes,
            int attemptsPerCombination,
            int maxConcurrency,
            int timeoutMs,
            ResolverBenchmarkPolicy policy) {
            if (attempts == null) {
                throw new ArgumentNullException(nameof(attempts));
            }

            policy ??= new ResolverBenchmarkPolicy();
            ResolverBenchmarkCandidate[] candidates = attempts
                .GroupBy(result => ResolverCandidateIdentity.GroupKey(result.CandidateId, result.Target), StringComparer.Ordinal)
                .Select(group => {
                    ResolverBenchmarkCandidate candidate = ResolverBenchmarkAggregator.Aggregate(
                        group.First().Target,
                        group.Select(result => new ResolverBenchmarkAttemptObservation {
                            ConnectionMode = result.ConnectionMode,
                            Resolver = result.Resolver,
                            Transport = result.Transport,
                            ElapsedMs = Math.Round(result.Elapsed.TotalMilliseconds, 2, MidpointRounding.AwayFromZero),
                            Succeeded = result.Succeeded,
                            ResponseReceived = result.ResponseReceived,
                            ErrorCode = result.ErrorCode,
                            AnswerSignature = result.AnswerSignature
                        }));
                    candidate.CandidateId = ResolverCandidateIdentity.NormalizeId(group.First().CandidateId);
                    return candidate;
                })
                .ToArray();

            ResolverBenchmarkReport report = Build(
                candidates,
                names,
                recordTypes,
                attemptsPerCombination,
                maxConcurrency,
                timeoutMs,
                policy);

            report.Summary.RuntimeUnsupportedCandidateCount = DnsTransportCapabilities.CountUnsupportedTargets(attempts);
            report.Summary.RuntimeCapabilityWarnings = DnsTransportCapabilities.GetUnsupportedWarnings(attempts);
            report.Snapshot.Summary.RuntimeUnsupportedCandidateCount = report.Summary.RuntimeUnsupportedCandidateCount;
            report.Snapshot.Summary.RuntimeCapabilityWarnings = report.Summary.RuntimeCapabilityWarnings;
            if (attempts.Count > 0) {
                report.Attempts = attempts.Select(attempt => {
                    return new ResolverBenchmarkAttemptReport { Target = attempt.Target, CandidateId = ResolverCandidateIdentity.NormalizeId(attempt.CandidateId), Name = attempt.Name, RecordType = attempt.RecordType,
                        Status = attempt.Status, Error = attempt.EffectiveError, ErrorCode = attempt.ErrorCode,
                        ResponseCode = attempt.ResponseReceived ? attempt.Response!.Status : (DnsResponseCode?)null,
                        ElapsedMs = attempt.Elapsed.TotalMilliseconds,
                        TransportElapsedMs = attempt.TransportElapsed?.TotalMilliseconds,
                        Explanation = attempt.Response == null ? null : DnsQueryExplanation.Create(attempt.Response) };
                }).ToArray();
                report.Snapshot.Answers = attempts.Where(attempt => !string.IsNullOrWhiteSpace(attempt.Name) && attempt.RecordType.HasValue).Select(attempt => new ResolverAnswerObservation {
                    Target = attempt.Target, CandidateId = ResolverCandidateIdentity.NormalizeId(attempt.CandidateId), Name = attempt.Name, RecordType = attempt.RecordType!.Value,
                    Status = attempt.Status, AnswerSignature = attempt.AnswerSignature
                }).ToArray();
            }
            return report;
        }

        /// <summary>
        /// Builds a shared benchmark report from aggregated candidate summaries and policy settings.
        /// </summary>
        public static ResolverBenchmarkReport Build(
            IReadOnlyList<ResolverBenchmarkCandidate> candidates,
            string[] names,
            DnsRecordType[] recordTypes,
            int attemptsPerCombination,
            int maxConcurrency,
            int timeoutMs,
            ResolverBenchmarkPolicy policy) {
            if (candidates == null) {
                throw new ArgumentNullException(nameof(candidates));
            }

            policy ??= new ResolverBenchmarkPolicy();

            ResolverBenchmarkEvaluation evaluation = ResolverBenchmarkScorer.Evaluate(candidates, policy);
            Dictionary<string, ResolverBenchmarkCandidate> candidateMap = candidates.ToDictionary(candidate => ResolverCandidateIdentity.GroupKey(candidate.CandidateId, candidate.Target), StringComparer.Ordinal);

            ResolverBenchmarkReportResult[] results = evaluation.Results
                .Select(entry => {
                    ResolverBenchmarkCandidate candidate = candidateMap[ResolverCandidateIdentity.GroupKey(entry.CandidateId, entry.Target)];
                    return new ResolverBenchmarkReportResult {
                        Target = entry.Target, CandidateId = entry.CandidateId,
                        ConnectionMode = candidate.ConnectionMode,
                        Resolver = candidate.Resolver,
                        Transport = candidate.Transport,
                        Domains = names ?? Array.Empty<string>(),
                        RecordTypes = recordTypes ?? Array.Empty<DnsRecordType>(),
                        AttemptsPerCombination = attemptsPerCombination,
                        MaxConcurrency = maxConcurrency,
                        TimeoutMs = timeoutMs,
                        TotalQueries = candidate.TotalQueries,
                        SuccessCount = candidate.SuccessCount,
                        FailureCount = candidate.FailureCount,
                        SuccessPercent = candidate.SuccessPercent,
                        AverageMs = candidate.AverageMs,
                        MinMs = candidate.MinMs,
                        MaxMs = candidate.MaxMs,
                        ResponseCount = candidate.ResponseCount,
                        TimeoutCount = candidate.TimeoutCount,
                        ResponseP50Ms = candidate.ResponseP50Ms,
                        ResponseP95Ms = candidate.ResponseP95Ms,
                        DistinctAnswerSets = candidate.DistinctAnswerSets,
                        Rank = entry.Rank,
                        IsBest = entry.IsBest,
                        IsRecommended = entry.IsRecommended,
                        PolicyPassed = evaluation.PolicyPassed,
                        PolicyReason = evaluation.PolicyReason,
                        RequiredMinSuccessPercent = policy.MinSuccessPercent,
                        RequiredMinSuccessfulCandidates = policy.MinSuccessfulCandidates,
                        CandidateCount = evaluation.CandidateCount,
                        SuccessfulCandidates = evaluation.SuccessfulCandidates,
                        OverallSuccessPercent = evaluation.OverallSuccessPercent,
                        OverallSuccessCount = evaluation.OverallSuccessCount,
                        OverallQueryCount = evaluation.OverallQueryCount
                    };
                })
                .ToArray();

            ResolverBenchmarkReportSummary summary = new ResolverBenchmarkReportSummary {
                ConnectionMode = ResolverQueryConnectionModes.Combine(candidates.Select(candidate => candidate.ConnectionMode)),
                Domains = names ?? Array.Empty<string>(),
                RecordTypes = recordTypes ?? Array.Empty<DnsRecordType>(),
                AttemptsPerCombination = attemptsPerCombination,
                MaxConcurrency = maxConcurrency,
                TimeoutMs = timeoutMs,
                CandidateCount = evaluation.CandidateCount,
                SuccessfulCandidates = evaluation.SuccessfulCandidates,
                OverallSuccessCount = evaluation.OverallSuccessCount,
                OverallQueryCount = evaluation.OverallQueryCount,
                OverallSuccessPercent = evaluation.OverallSuccessPercent,
                PolicyPassed = evaluation.PolicyPassed,
                PolicyReason = evaluation.PolicyReason,
                RequiredMinSuccessPercent = policy.MinSuccessPercent,
                RequiredMinSuccessfulCandidates = policy.MinSuccessfulCandidates,
                RecommendedTarget = evaluation.RecommendedTarget,
                RecommendedCandidateId = evaluation.RecommendedCandidateId,
                RecommendedResolver = evaluation.RecommendedResolver,
                RecommendedTransport = evaluation.RecommendedTransport,
                RecommendedAverageMs = evaluation.RecommendedAverageMs,
                RecommendationAvailable = evaluation.RecommendationAvailable,
                RuntimeUnsupportedCandidateCount = 0,
                RuntimeCapabilityWarnings = Array.Empty<string>()
            };

            ResolverScoreSnapshot snapshot = evaluation.CreateSnapshot(policy, names ?? Array.Empty<string>(), recordTypes ?? Array.Empty<DnsRecordType>(), attemptsPerCombination, maxConcurrency, timeoutMs);
            snapshot.Summary.RuntimeUnsupportedCandidateCount = summary.RuntimeUnsupportedCandidateCount;
            snapshot.Summary.RuntimeCapabilityWarnings = summary.RuntimeCapabilityWarnings;

            return new ResolverBenchmarkReport {
                Results = results,
                Summary = summary,
                Evaluation = evaluation,
                Snapshot = snapshot
            };
        }
    }
}
