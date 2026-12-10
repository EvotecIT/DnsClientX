using System;
using System.Collections.Generic;
using System.Linq;

namespace DnsClientX {
    internal static class ResolverHealthExpectations {
        internal static void Validate(ResolverHealthProfile profile) {
            ResolverHealthExpectation[] expectations = profile.Expectations;
            if (expectations == null || expectations.Length > 256) {
                throw new ArgumentException("Use at most 256 resolver health expectations.");
            }

            var names = new HashSet<string>(profile.Names.Select(CanonicalName), StringComparer.OrdinalIgnoreCase);
            var resolverNames = new HashSet<string>(GetResolverNames(profile), StringComparer.Ordinal);
            foreach (ResolverHealthExpectation expectation in expectations) {
                if (expectation == null || string.IsNullOrWhiteSpace(expectation.Name) ||
                    !names.Contains(CanonicalName(expectation.Name)) || !profile.RecordTypes.Contains(expectation.RecordType)) {
                    throw new ArgumentException("Each expectation must identify a question in the profile.");
                }

                if (expectation.Resolver != null && !resolverNames.Contains(expectation.Resolver)) {
                    throw new ArgumentException("Each expectation resolver must match a configured endpoint or built-in name exactly.");
                }

                if (!expectation.ResponseCode.HasValue && !expectation.HasAnswer.HasValue && !expectation.AuthenticData.HasValue &&
                    !expectation.ExtendedDnsErrorCode.HasValue && expectation.RequiredAnswer == null && expectation.ForbiddenAnswer == null) {
                    throw new ArgumentException("Each expectation must specify at least one check.");
                }
            }

            foreach (var question in expectations.GroupBy(expectation =>
                (CanonicalName(expectation.Name).ToUpperInvariant(), expectation.RecordType))) {
                if (question.Count() > 1 && (question.Any(item => item.Resolver == null) ||
                    question.Select(item => item.Resolver).Distinct(StringComparer.Ordinal).Count() != question.Count())) {
                    throw new ArgumentException("A profile can specify only one expectation per question and resolver.");
                }
            }
        }

        internal static string[] GetResolverNames(ResolverHealthProfile profile) =>
            profile.BuiltInEndpoints.Length > 0
                ? profile.BuiltInEndpoints.Select(endpoint => endpoint.ToString()).ToArray()
                : profile.ResolverEndpoints;

        internal static void Apply(ResolverProbeReport report, ResolverHealthProfile profile, IReadOnlyDictionary<string, string> resolverNames) {
            var relevant = profile.Expectations.Where(expectation => expectation.RecordType == report.Summary.RecordType &&
                string.Equals(CanonicalName(expectation.Name), CanonicalName(report.Summary.Name), StringComparison.OrdinalIgnoreCase)).ToArray();
            if (relevant.Length == 0) {
                return;
            }

            foreach (ResolverProbeReportResult result in report.Results) {
                ResolverHealthExpectation? expectation = relevant.FirstOrDefault(item =>
                    item.Resolver == null || string.Equals(item.Resolver, resolverNames[result.CandidateId], StringComparison.Ordinal));
                if (expectation == null) {
                    continue;
                }

                result.Expectation = expectation;
                (result.ExpectationMet, result.ExpectationReason) = Evaluate(result, expectation, profile.ValidateDnsSec);
            }

            ResolverProbeReportResult[] evaluated = report.Results.Where(result => result.Expectation != null).ToArray();
            report.ExpectationsPassed = evaluated.Length > 0 && evaluated.All(result => result.ExpectationMet == true);
        }

        private static (bool? Met, string? Reason) Evaluate(ResolverProbeReportResult result, ResolverHealthExpectation expectation, bool validateDnsSec) {
            DnsQueryExplanation? evidence = result.Explanation;
            if (!result.ResponseCode.HasValue || evidence == null) {
                return (null, "No DNS reply to judge");
            }
            if (evidence.IsTruncated) {
                return (null, "The reply stayed truncated");
            }

            if (expectation.ResponseCode is DnsResponseCode code && result.ResponseCode != code) {
                return (false, $"Expected {code}, got {result.ResponseCode}");
            }
            if (expectation.HasAnswer is bool hasAnswer && (result.RequestedAnswers.Length > 0) != hasAnswer) {
                return (false, hasAnswer ? "Expected answers, got none" : "Expected no answers, got " + result.RequestedAnswers.Length);
            }
            if (expectation.AuthenticData is bool authenticData && evidence.ResolverAuthenticData != authenticData) {
                return (false, authenticData ? "The resolver did not set AD" : "The resolver set AD");
            }
            if (expectation.RequiredAnswer != null && !result.RequestedAnswers.Contains(expectation.RequiredAnswer, StringComparer.Ordinal)) {
                return (false, $"Answer {expectation.RequiredAnswer} is missing");
            }
            if (expectation.ForbiddenAnswer != null && result.RequestedAnswers.Contains(expectation.ForbiddenAnswer, StringComparer.Ordinal)) {
                return (false, $"Answer {expectation.ForbiddenAnswer} was returned");
            }

            if (validateDnsSec) {
                switch (evidence.DnsSecValidationStatus) {
                    case DnsSecValidationStatus.Bogus:
                        return (false, "DNSSEC validation failed (bogus)");
                    case DnsSecValidationStatus.Secure:
                    case DnsSecValidationStatus.Insecure:
                        break;
                    default:
                        return (null, "DNSSEC validation was not completed");
                }
            }

            if (expectation.ExtendedDnsErrorCode is not ushort expectedError) {
                return (true, null);
            }
            if (evidence.ExtendedDnsErrors.Length == 0) {
                return (null, $"Expected EDE {expectedError}, the reply carried none");
            }
            return evidence.ExtendedDnsErrors.Any(error => error.Code == expectedError)
                ? (true, null)
                : (false, $"Expected EDE {expectedError}, got " + string.Join(", ", evidence.ExtendedDnsErrors.Select(error => error.Code)));
        }

        private static string CanonicalName(string name) => name.TrimEnd('.');
    }
}
