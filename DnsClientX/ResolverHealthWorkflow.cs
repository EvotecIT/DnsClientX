using System;
using System.Collections.Generic;
using System.Linq;
using System.Threading;
using System.Threading.Tasks;

namespace DnsClientX {
    /// <summary>Applies a validated health profile to the existing probe and benchmark engines.</summary>
    public static class ResolverHealthWorkflow {
        /// <summary>Runs all profile queries and optionally benchmarks the same catalog. Configured candidate identities distinguish endpoints that share readable labels. Programmatic verifier providers remain supplied by the caller.</summary>
        public static async Task<ResolverHealthReport> RunAsync(
            ResolverHealthProfile profile,
            bool includeBenchmark = false,
            IDnsSecSignatureVerifier? dnsSecSignatureVerifier = null,
            Func<DnsEndpoint, string, DnsRecordType, CancellationToken, Task<ResolverQueryAttemptResult>>? builtInOverride = null,
            Func<DnsResolverEndpoint, string, DnsRecordType, CancellationToken, Task<ResolverQueryAttemptResult>>? explicitOverride = null,
            CancellationToken cancellationToken = default) {
            if (profile == null) throw new ArgumentNullException(nameof(profile));
            ResolverExecutionTarget[] targets = profile.ValidateAndResolveTargets();
            cancellationToken.ThrowIfCancellationRequested();
            string[] configuredNames = ResolverHealthExpectations.GetResolverNames(profile);
            var resolverNames = targets.Select((target, index) => (target.CandidateId, Name: configuredNames[index]))
                .ToDictionary(item => item.CandidateId, item => item.Name, StringComparer.Ordinal);
            var options = new ResolverQueryRunOptions {
                TimeoutMs = profile.TimeoutMs, ConnectionMode = profile.ConnectionMode,
                RequestDnsSec = profile.RequestDnsSec, ValidateDnsSec = profile.ValidateDnsSec,
                RequestNsid = profile.RequestNsid, DnsSecSignatureVerifier = dnsSecSignatureVerifier,
                BootstrapResolver = string.IsNullOrWhiteSpace(profile.BootstrapEndpoint) ? null : EndpointParser.ParseBootstrap(profile.BootstrapEndpoint!)
            };
            var queries = new List<ResolverProbeReport>();
            foreach (string name in profile.Names) {
                foreach (DnsRecordType type in profile.RecordTypes) {
                    cancellationToken.ThrowIfCancellationRequested();
                    ResolverProbeReport report = await ResolverProbeWorkflow.RunAsync(targets, name, type, profile.TimeoutMs, options, profile.ProbePolicy,
                        builtInOverride: builtInOverride, explicitOverride: explicitOverride, cancellationToken: cancellationToken).ConfigureAwait(false);
                    ResolverHealthExpectations.Apply(report, profile, resolverNames);
                    queries.Add(report);
                }
            }
            ResolverBenchmarkReport? benchmark = includeBenchmark
                ? await ResolverBenchmarkWorkflow.RunAsync(targets, profile.Names, profile.RecordTypes, profile.AttemptsPerCombination, profile.MaxConcurrency,
                    profile.TimeoutMs, options, profile.BenchmarkPolicy, builtInOverride: builtInOverride, explicitOverride: explicitOverride, cancellationToken: cancellationToken).ConfigureAwait(false)
                : null;
            bool requireBenchmarkSuccess = profile.Expectations.Length == 0 ||
                profile.BenchmarkPolicy.MinSuccessPercent.HasValue || profile.BenchmarkPolicy.MinSuccessfulCandidates.HasValue;
            return new ResolverHealthReport {
                ProfileName = profile.Name,
                Queries = queries.ToArray(),
                Benchmark = benchmark,
                PolicyPassed = queries.All(q => q.ExpectationsPassed ?? (q.Evaluation.PolicyPassed && q.Evaluation.SuccessfulCandidates > 0)) &&
                    (!requireBenchmarkSuccess || benchmark == null || benchmark.Evaluation.PolicyPassed)
            };
        }
    }
}
