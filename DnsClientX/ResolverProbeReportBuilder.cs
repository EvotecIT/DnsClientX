using System;
using System.Collections.Generic;
using System.Globalization;
using System.Linq;

namespace DnsClientX {
    /// <summary>
    /// Builds shared probe reports from executed query attempts.
    /// </summary>
    public static class ResolverProbeReportBuilder {
        /// <summary>
        /// Builds a shared probe report from executed attempts and policy settings.
        /// </summary>
        public static ResolverProbeReport Build(
            IReadOnlyList<ResolverQueryAttemptResult> attempts,
            string name,
            DnsRecordType recordType,
            int timeoutMs,
            ResolverProbePolicy policy) {
            if (attempts == null) {
                throw new ArgumentNullException(nameof(attempts));
            }

            policy ??= new ResolverProbePolicy();
            ResolverProbeObservation[] observations = attempts
                .Select((result, index) => new ResolverProbeObservation {
                    SourceIndex = index,
                    Target = result.Target, CandidateId = result.CandidateId,
                    Resolver = result.Resolver,
                    Transport = result.Transport,
                    ElapsedMs = Math.Round(result.Elapsed.TotalMilliseconds, 2, MidpointRounding.AwayFromZero),
                    Succeeded = result.Succeeded,
                    AnswerSignature = result.AnswerSignature
                })
                .ToArray();

            ResolverProbeEvaluation evaluation = ResolverProbeScorer.Evaluate(observations, policy);

            ResolverProbeReportResult[] results = evaluation.Results
                .Select(result => {
                    ResolverQueryAttemptResult attempt = attempts[result.SourceIndex];
                    return new ResolverProbeReportResult {
                        Target = result.Target, CandidateId = result.CandidateId,
                        AnswerSignature = attempt.AnswerSignature,
                        Explanation = attempt.Response == null ? null : DnsQueryExplanation.Create(attempt.Response),
                        Resolver = attempt.Resolver,
                        RequestFormat = attempt.RequestFormat,
                        Transport = attempt.Transport,
                        Status = attempt.Status,
                        ResponseCode = attempt.ResponseReceived ? attempt.Response!.Status : (DnsResponseCode?)null,
                        Error = attempt.EffectiveError,
                        ErrorCode = attempt.ErrorCode,
                        RequestedAnswers = attempt.Response?.Answers?
                            .Where(answer => recordType == DnsRecordType.ANY || answer.Type == recordType)
                            .Select(answer => answer.Data).ToArray() ?? Array.Empty<string>(),
                        ElapsedMs = result.ElapsedMs,
                        AnswerCount = attempt.AnswerCount,
                        ServerResolution = attempt.Response?.ServerResolution,
                        EdnsNsidHex = attempt.Response?.EdnsNsidHex ?? string.Empty,
                        EdnsNsidText = attempt.Response?.EdnsNsidText,
                        Succeeded = result.Succeeded,
                        Rank = result.Rank,
                        IsFastestSuccess = result.IsFastestSuccess,
                        IsFastestConsensus = result.IsFastestConsensus,
                        IsRecommended = result.IsRecommended,
                        PolicyPassed = evaluation.PolicyPassed,
                        PolicyReason = evaluation.PolicyReason
                    };
                })
                .ToArray();

            ResolverQueryAttemptResult[] successful = attempts.Where(result => result.Succeeded).ToArray();
            string[] runtimeCapabilityWarnings = DnsTransportCapabilities.GetUnsupportedWarnings(attempts);
            ResolverQueryAttemptResult[][] groups = successful
                .GroupBy(result => result.AnswerSignature, StringComparer.Ordinal)
                .OrderByDescending(group => group.Count())
                .ThenBy(group => group.Key, StringComparer.Ordinal)
                .Select(group => group.ToArray())
                .ToArray();
            ResolverQueryAttemptResult[] mismatched = groups.Skip(1).SelectMany(group => group)
                .OrderBy(result => result.Target, StringComparer.OrdinalIgnoreCase)
                .ThenBy(result => result.CandidateId, StringComparer.Ordinal).ToArray();

            ResolverProbeReportSummary summary = new ResolverProbeReportSummary {
                Name = name ?? string.Empty,
                RecordType = recordType,
                TimeoutMs = timeoutMs,
                CandidateCount = evaluation.CandidateCount,
                SuccessfulCandidates = evaluation.SuccessfulCandidates,
                FailedCandidates = evaluation.CandidateCount - evaluation.SuccessfulCandidates,
                SuccessPercent = evaluation.SuccessPercent,
                PolicyPassed = evaluation.PolicyPassed,
                PolicyReason = evaluation.PolicyReason,
                RequiredMinSuccessCount = policy.MinSuccessCount,
                RequiredMinSuccessPercent = policy.MinSuccessPercent,
                RequiredMinConsensusPercent = policy.MinConsensusPercent,
                RequireConsensus = policy.RequireConsensus,
                DistinctAnswerSets = evaluation.DistinctAnswerSets,
                ConsensusCount = evaluation.ConsensusCount,
                ConsensusTotal = evaluation.ConsensusTotal,
                ConsensusPercent = evaluation.ConsensusPercent,
                FastestSuccessTarget = evaluation.FastestSuccessTarget,
                FastestSuccessCandidateId = evaluation.FastestSuccessCandidateId,
                FastestSuccessResolver = evaluation.FastestSuccessResolver,
                FastestSuccessTransport = evaluation.FastestSuccessTransport,
                FastestSuccessMs = evaluation.FastestSuccessMs,
                FastestConsensusTarget = evaluation.FastestConsensusTarget,
                FastestConsensusCandidateId = evaluation.FastestConsensusCandidateId,
                FastestConsensusResolver = evaluation.FastestConsensusResolver,
                FastestConsensusTransport = evaluation.FastestConsensusTransport,
                FastestConsensusMs = evaluation.FastestConsensusMs,
                RecommendationAvailable = evaluation.RecommendationAvailable,
                RecommendedTarget = evaluation.RecommendedTarget,
                RecommendedCandidateId = evaluation.RecommendedCandidateId,
                RecommendedResolver = evaluation.RecommendedResolver,
                RecommendedTransport = evaluation.RecommendedTransport,
                RecommendedAverageMs = evaluation.RecommendedAverageMs,
                RecommendationSource = evaluation.RecommendationSource,
                RecommendationStatus = evaluation.RecommendationStatus,
                RecommendationReason = evaluation.RecommendationReason,
                TransportCoverage = attempts
                    .GroupBy(result => result.Transport, StringComparer.OrdinalIgnoreCase)
                    .OrderBy(group => group.Key, StringComparer.OrdinalIgnoreCase)
                    .Select(group => new ResolverProbeTransportCoverage {
                        Transport = group.Key,
                        SuccessfulCount = group.Count(result => result.Succeeded),
                        TotalCount = group.Count()
                    })
                    .ToArray(),
                RuntimeUnsupportedCandidateCount = DnsTransportCapabilities.CountUnsupportedTargets(attempts),
                RuntimeCapabilityWarnings = runtimeCapabilityWarnings,
                MismatchedTargets = mismatched.Select(result => result.Target).ToArray(),
                MismatchedCandidateIds = mismatched.Select(result => ResolverCandidateIdentity.NormalizeId(result.CandidateId)).ToArray(),
                AnswerVariants = groups
                    .Select(group => {
                        ResolverQueryAttemptResult[] responders = group.OrderBy(result => result.Target, StringComparer.OrdinalIgnoreCase)
                            .ThenBy(result => result.CandidateId, StringComparer.Ordinal).ToArray();
                        return new ResolverProbeAnswerVariant {
                            AnswerSet = DescribeAnswerSet(group[0]),
                            Targets = responders.Select(result => result.Target).ToArray(),
                            CandidateIds = responders.Select(result => ResolverCandidateIdentity.NormalizeId(result.CandidateId)).ToArray()
                        };
                    })
                    .ToArray()
            };

            ResolverScoreSnapshot snapshot = evaluation.CreateSnapshot(policy, new[] { name ?? string.Empty }, new[] { recordType }, timeoutMs);
            snapshot.Summary.RuntimeUnsupportedCandidateCount = summary.RuntimeUnsupportedCandidateCount;
            snapshot.Summary.RuntimeCapabilityWarnings = summary.RuntimeCapabilityWarnings;
            snapshot.Answers = attempts.Select(a => new ResolverAnswerObservation {
                Target = a.Target, CandidateId = ResolverCandidateIdentity.NormalizeId(a.CandidateId), Name = name ?? string.Empty, RecordType = recordType,
                Status = a.Status, AnswerSignature = a.AnswerSignature
            }).ToArray();

            return new ResolverProbeReport {
                Results = results,
                Summary = summary,
                Evaluation = evaluation,
                Snapshot = snapshot
            };
        }

        private static string DescribeAnswerSet(ResolverQueryAttemptResult attempt) {
            DnsResponse? response = attempt.Response;
            if (response?.Answers == null || response.Answers.Length == 0) {
                return "(no answers)";
            }

            string[] values = response.Answers
                .Select(answer => string.Format(CultureInfo.InvariantCulture, "{0} {1} {2}", answer.Name, answer.Type, answer.Data))
                .OrderBy(value => value, StringComparer.Ordinal)
                .ToArray();
            return string.Join("; ", values);
        }
    }
}
