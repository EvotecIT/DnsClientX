using System;
using System.Threading.Tasks;

namespace DnsClientX.Tests {
    /// <summary>
    /// Tests shared probe report construction.
    /// </summary>
    public class ResolverProbeReportBuilderTests {
        /// <summary>
        /// Ensures probe reports include ranked results, summary fields, and variant details.
        /// </summary>
        [Fact]
        public void Build_ProducesSummaryAndVariants() {
            ResolverProbeReport report = ResolverProbeReportBuilder.Build(
                new[] {
                    CreateAttempt("udp@1.1.1.1:53", DnsRequestFormat.DnsOverUDP, "1.1.1.1:53", true, 5, "example.com", "203.0.113.10"),
                    CreateAttempt("tcp@1.1.1.1:53", DnsRequestFormat.DnsOverTCP, "1.1.1.1:53", true, 8, "example.com", "203.0.113.10"),
                    CreateAttempt("udp@9.9.9.9:53", DnsRequestFormat.DnsOverUDP, "9.9.9.9:53", true, 12, "example.com", "198.51.100.20")
                },
                "example.com",
                DnsRecordType.A,
                2000,
                new ResolverProbePolicy());

            Assert.Equal(3, report.Results.Length);
            Assert.Equal(3, report.Summary.CandidateCount);
            Assert.Equal(2, report.Summary.DistinctAnswerSets);
            Assert.Equal(67, report.Summary.ConsensusPercent);
            Assert.Equal(2, report.Summary.TransportCoverage.Length);
            var udp = Assert.Single(report.Summary.TransportCoverage, coverage => coverage.Transport == "Udp");
            Assert.Equal(2, udp.TotalCount);
            Assert.Equal(2, udp.SuccessfulCount);
            var tcp = Assert.Single(report.Summary.TransportCoverage, coverage => coverage.Transport == "Tcp");
            Assert.Equal(1, tcp.TotalCount);
            Assert.Equal(1, tcp.SuccessfulCount);
            Assert.Equal(2, report.Summary.AnswerVariants.Length);
            Assert.Contains("udp@9.9.9.9:53", report.Summary.MismatchedTargets);
            Assert.Equal("udp@1.1.1.1:53", report.Summary.FastestSuccessTarget);
        }

        /// <summary>
        /// Ensures probe summaries surface runtime capability warnings for unsupported transports.
        /// </summary>
        [Fact]
        public void Build_TracksUnsupportedTransportWarnings() {
            ResolverProbeReport report = ResolverProbeReportBuilder.Build(
                new[] {
                    CreateAttempt("doh3@dns.quad9.net:443", DnsRequestFormat.DnsOverHttp3, "dns.quad9.net:443", false, 1, "example.com", "203.0.113.10"),
                    CreateAttempt("udp@1.1.1.1:53", DnsRequestFormat.DnsOverUDP, "1.1.1.1:53", true, 5, "example.com", "203.0.113.10")
                },
                "example.com",
                DnsRecordType.A,
                2000,
                new ResolverProbePolicy());

            Assert.Equal(DnsTransportCapabilities.Supports(DnsRequestFormat.DnsOverHttp3) ? 0 : 1, report.Summary.RuntimeUnsupportedCandidateCount);
            Assert.Equal(report.Summary.RuntimeUnsupportedCandidateCount, report.Snapshot.Summary.RuntimeUnsupportedCandidateCount);
            Assert.Equal(report.Summary.RuntimeCapabilityWarnings, report.Snapshot.Summary.RuntimeCapabilityWarnings);
            if (!DnsTransportCapabilities.Supports(DnsRequestFormat.DnsOverHttp3)) {
                Assert.Contains(report.Summary.RuntimeCapabilityWarnings, warning => warning.Contains("doh3@dns.quad9.net:443", StringComparison.Ordinal));
            }
        }

        /// <summary>Projection preserves the query's resolver identity and endpoint-resolution evidence.</summary>
        [Fact]
        public void Build_RetainsResolverIdentityAndProvenance() {
            var attempt = new ResolverQueryAttemptResult {
                Target = "resolver.example", Response = new DnsResponse {
                    EdnsNsid = new byte[] { 0, 255, 128 },
                    ServerResolution = new DnsServerResolutionInfo("resolver.example", "192.0.2.53", "udp@192.0.2.1:53", true, true, "lookup unavailable")
                }
            };
            var report = ResolverProbeReportBuilder.Build(new[] { attempt }, "example.com", DnsRecordType.A, 1000, new ResolverProbePolicy());
            var result = Assert.Single(report.Results);
            Assert.Equal("00FF80", result.EdnsNsidHex);
            Assert.Null(result.EdnsNsidText);
            Assert.True(result.ServerResolution!.UsedStaleAddress);
            Assert.Equal("lookup unavailable", result.ServerResolution.Error);
        }

        /// <summary>Keeps the received RCODE distinct from a later local resolution failure.</summary>
        [Theory]
        [InlineData(DnsResponseCode.NoError)]
        [InlineData(DnsResponseCode.ServerFailure)]
        public async Task Build_PreservesWireResponseCodeWhenLocalResolutionFails(DnsResponseCode receivedCode) {
            byte[] message = { 0, 1, 0x80, (byte)receivedCode, 0, 0, 0, 0, 0, 0, 0, 0 };
            DnsResponse response = await DnsWire.DeserializeDnsWireFormat(null, bytes: message);
            response.Status = DnsResponseCode.ServerFailure;
            response.Error = "The final response was not authoritative.";
            var attempt = new ResolverQueryAttemptResult { Target = "root", Response = response };

            var report = ResolverProbeReportBuilder.Build(new[] { attempt }, "example.com", DnsRecordType.A, 1000, new ResolverProbePolicy());
            var result = Assert.Single(report.Results);
            Assert.Equal(receivedCode, result.ResponseCode);
            Assert.Equal(nameof(DnsResponseCode.ServerFailure), result.Status);
        }

        private static ResolverQueryAttemptResult CreateAttempt(string target, DnsRequestFormat requestFormat, string resolver, bool succeeded, int elapsedMs, string name, string data) {
            return new ResolverQueryAttemptResult {
                Target = target,
                RequestFormat = requestFormat,
                Resolver = resolver,
                Response = succeeded
                    ? new DnsResponse {
                        Status = DnsResponseCode.NoError,
                        UsedTransport = requestFormat == DnsRequestFormat.DnsOverTCP ? Transport.Tcp : Transport.Udp,
                        Answers = new[] {
                            new DnsAnswer {
                                Name = name,
                                Type = DnsRecordType.A,
                                DataRaw = data
                            }
                        }
                    }
                    : null,
                Elapsed = TimeSpan.FromMilliseconds(elapsedMs),
                Error = succeeded ? null : "failure"
            };
        }
    }
}
