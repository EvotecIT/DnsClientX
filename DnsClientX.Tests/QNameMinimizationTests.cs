using System;
using System.Collections.Generic;
using System.IO;
using System.Linq;
using System.Net;
using System.Net.Sockets;
using System.Text;
using System.Threading;
using System.Threading.Tasks;
using Xunit;

namespace DnsClientX.Tests {
    /// <summary>Exercises RFC 9156 behavior through the real iterative UDP path.</summary>
    [Collection("NoParallel")]
    public class QNameMinimizationTests {
        /// <summary>A failed trace shows the silent and refusing servers, and the lookups for name-server addresses.</summary>
        [Fact]
        public async Task TraceFromRoot_ShowsWhyALookupFails() {
            using var timeout = new CancellationTokenSource(TimeSpan.FromSeconds(20));
            using var server = new UdpClient(new IPEndPoint(IPAddress.Loopback, 0));
            int port = ((IPEndPoint)server.Client.LocalEndPoint!).Port;
            Task responder = Task.Run(async () => {
                for (int index = 0; index < 4; index++) {
                    UdpReceiveResult received = await ReceiveAsync(server, timeout.Token);
                    byte[] response = index switch {
                        0 => ReferralWithoutGlue(received.Buffer, "example.com", "ns1.example.com"),
                        1 => Address(received.Buffer, "ns1.example.com", new byte[] { 127, 0, 0, 1 }),
                        2 => NoData(received.Buffer, "example.com"),
                        _ => ServerFailure(received.Buffer)
                    };
                    await SendAsync(server, response, received.RemoteEndPoint, timeout.Token);
                }
            }, timeout.Token);

            using var client = new ClientX();
            client.EndpointConfiguration.EnableQNameMinimization = false;
            client.EndpointConfiguration.TimeOut = 1000;
            // Nothing listens on the first address.
            DnsRootTrace trace = await client.TraceFromRootAsync("www.example.com", servers: new[] { "127.0.0.2", "127.0.0.1" },
                port: port, cancellationToken: timeout.Token);
            await responder;

            Assert.Equal(DnsResponseCode.ServerFailure, trace.Response.Status);
            Assert.Equal(new[] {
                ("127.0.0.2", "www.example.com", 0, DnsRootTraceOutcome.NoReply),
                ("127.0.0.1", "www.example.com", 0, DnsRootTraceOutcome.Referral),
                ("127.0.0.2", "ns1.example.com", 1, DnsRootTraceOutcome.NoReply),
                ("127.0.0.1", "ns1.example.com", 1, DnsRootTraceOutcome.Answer),
                ("127.0.0.2", "ns1.example.com", 1, DnsRootTraceOutcome.NoReply),
                ("127.0.0.1", "ns1.example.com", 1, DnsRootTraceOutcome.NoRecords),
                ("127.0.0.1", "www.example.com", 0, DnsRootTraceOutcome.Rejected)
            }, trace.Steps.Select(step => (step.Server, step.Name, step.Depth, step.Outcome)));
            Assert.Null(trace.Steps[0].Status);
            Assert.NotNull(trace.Steps[0].Error);
            Assert.Equal(DnsResponseCode.ServerFailure, trace.Steps[6].Status);
            Assert.Equal(DnsRootTracePurpose.NameServerAddress, trace.Steps[2].Purpose);
        }

        /// <summary>A server name without an address is not reported as a reply.</summary>
        [Fact]
        public async Task TraceFromRoot_ReportsAServerNameWithoutAddress() {
            using var client = new ClientX();

            DnsRootTrace trace = await client.TraceFromRootAsync("example.com", servers: new[] { "invalid name" });

            Assert.All(trace.Steps, step => Assert.Equal((DnsRootTraceOutcome.NoReply, (DnsResponseCode?)null), (step.Outcome, step.Status)));
            Assert.NotNull(trace.Steps[0].Error);
        }

        /// <summary>The resolver reveals one label at a time and sends the final type only to the authoritative zone.</summary>
        [Fact]
        public async Task ResolveFromRoot_MinimizesDelegationQueries() {
            using var timeout = new CancellationTokenSource(TimeSpan.FromSeconds(10));
            using var server = new UdpClient(new IPEndPoint(IPAddress.Loopback, 0));
            int port = ((IPEndPoint)server.Client.LocalEndPoint!).Port;
            var observed = new List<(string Name, DnsRecordType Type)>();
            Task responder = Task.Run(async () => {
                for (int index = 0; index < 4; index++) {
                    UdpReceiveResult received = await ReceiveAsync(server, timeout.Token);
                    (string name, DnsRecordType type) = ReadQuestion(received.Buffer);
                    observed.Add((name, type));
                    byte[] response = index switch {
                        0 => Referral(received.Buffer, "com", "ns.com"),
                        1 => Referral(received.Buffer, "example.com", "ns.example.com"),
                        2 => NoData(received.Buffer, "example.com"),
                        _ => Address(received.Buffer, "www.example.com", new byte[] { 192, 0, 2, 80 })
                    };
                    await SendAsync(server, response, received.RemoteEndPoint, timeout.Token);
                }
            }, timeout.Token);

            using var client = new ClientX();
            DnsRootTrace trace = await client.TraceFromRootAsync(
                "www.example.com", DnsRecordType.A, new[] { "127.0.0.1" },
                maxHops: 10, port: port, cancellationToken: timeout.Token);
            await responder;
            DnsResponse response = trace.Response;

            Assert.Equal(new[] {
                (".", "com", DnsRootTraceOutcome.Referral),
                ("com", "example.com", DnsRootTraceOutcome.Referral),
                ("example.com", "www.example.com", DnsRootTraceOutcome.SameZone),
                ("example.com", "www.example.com", DnsRootTraceOutcome.Answer)
            }, trace.Steps.Select(step => (step.Zone, step.Name, step.Outcome)));
            Assert.Equal(("com", "127.0.0.1"), (trace.Steps[0].ReferralZone, Assert.Single(trace.Steps[0].NextServers)));
            Assert.All(trace.Steps, step => Assert.True(step.Target == "www.example.com" && step.Duration > TimeSpan.Zero));
            Assert.Equal(new[] {
                ("com", DnsRecordType.NS),
                ("example.com", DnsRecordType.NS),
                ("www.example.com", DnsRecordType.NS),
                ("www.example.com", DnsRecordType.A)
            }, observed);
            Assert.Equal(3, response.QNameMinimizedQueryCount);
            Assert.Equal(0, response.QNameMinimizationFallbackCount);
            Assert.Equal("192.0.2.80", Assert.Single(response.Answers).DataRaw);
        }

        /// <summary>The addresses of name servers are looked up from the closest zone already found, not from the root again.</summary>
        [Fact]
        public async Task TraceFromRoot_AsksOnceForEachReferral() {
            DnsRootTrace trace = await TraceAsync("www.example.com", DnsRecordType.A, minimize: true, (_, name, type, query) => name switch {
                "com" => Referral(query, "com", "ns.com"),
                "net" => Referral(query, "net", "ns.net"),
                "host.net" => Referral(query, "host.net", "ns.host.net"),
                "example.com" => ReferralWithoutGlue(query, "example.com", "ns1.host.net", "ns2.host.net"),
                _ when type == DnsRecordType.A => Address(query, name, new byte[] { 127, 0, 0, 1 }),
                _ => NoData(query, name)
            });

            Assert.Equal("127.0.0.1", Assert.Single(trace.Response.Answers).DataRaw);
            Assert.Equal(new[] {
                (".", "com", DnsRecordType.NS),
                ("com", "example.com", DnsRecordType.NS),
                (".", "net", DnsRecordType.NS),
                ("net", "host.net", DnsRecordType.NS),
                ("host.net", "ns1.host.net", DnsRecordType.NS),
                ("host.net", "ns1.host.net", DnsRecordType.A),
                ("host.net", "ns1.host.net", DnsRecordType.NS),
                ("host.net", "ns1.host.net", DnsRecordType.AAAA),
                ("host.net", "ns2.host.net", DnsRecordType.NS),
                ("host.net", "ns2.host.net", DnsRecordType.A),
                ("host.net", "ns2.host.net", DnsRecordType.NS),
                ("host.net", "ns2.host.net", DnsRecordType.AAAA),
                ("example.com", "www.example.com", DnsRecordType.NS),
                ("example.com", "www.example.com", DnsRecordType.A)
            }, trace.Steps.Select(step => (step.Zone, step.Name, step.Type)));
        }

        /// <summary>The DS records of a known zone come from its parent, not from its own servers.</summary>
        [Fact]
        public async Task TraceFromRoot_AsksTheParentForDsOfAKnownZone() {
            DnsRootTrace trace = await TraceAsync("alias.example.com", DnsRecordType.DS, minimize: true, (_, name, type, query) => name switch {
                "com" => Referral(query, "com", "ns.com"),
                "example.com" when type == DnsRecordType.NS => Referral(query, "example.com", "ns.example.com"),
                "example.com" => Authoritative(query, name, DnsRecordType.DS, new byte[] { 0, 1, 13, 2, 1, 2, 3, 4 }),
                _ => Authoritative(query, name, DnsRecordType.CNAME, Name("example.com"))
            });

            Assert.Contains(trace.Response.Answers, answer => answer.Type == DnsRecordType.DS);
            Assert.Equal(new[] {
                (".", "com", DnsRecordType.NS),
                ("com", "example.com", DnsRecordType.NS),
                ("example.com", "alias.example.com", DnsRecordType.DS),
                ("com", "example.com", DnsRecordType.DS)
            }, trace.Steps.Select(step => (step.Zone, step.Name, step.Type)));
        }

        /// <summary>When the servers of a known zone fail, the root is asked, and those servers are not asked again.</summary>
        [Theory]
        [InlineData(true, 0x8002, false)]
        [InlineData(true, 0x8402, false)]
        [InlineData(true, 0x8402, true)]
        [InlineData(false, 0x8002, false)]
        [InlineData(false, 0x8402, false)]
        [InlineData(false, 0x8402, true)]
        public async Task TraceFromRoot_FallsBackToTheRoot(bool rootKnowsOtherServers, int errorFlags, bool errorHasAnswer) {
            DnsRootTrace trace = await TraceAsync("www.example.com", DnsRecordType.A, minimize: false, (index, name, _, query) => index switch {
                0 => Referral(query, "com", "ns.com"),
                1 => Authoritative(query, name, DnsRecordType.CNAME, Name("www.other.com")),
                2 when errorHasAnswer => Authoritative(query, name, DnsRecordType.A, new byte[] { 192, 0, 2, 1 }, (ushort)errorFlags),
                2 => ServerFailure(query, (ushort)errorFlags),
                3 => Referral(query, rootKnowsOtherServers ? "other.com" : "com", "ns.com"),
                _ => Address(query, name, new byte[] { 192, 0, 2, 80 })
            });

            var expected = new List<(string, string)> {
                (".", "www.example.com"),
                ("com", "www.example.com"),
                ("com", "www.other.com"),
                (".", "www.other.com")
            };
            if (rootKnowsOtherServers) {
                expected.Add(("other.com", "www.other.com"));
            }
            Assert.Equal(expected, trace.Steps.Select(step => (step.Zone, step.Name)));
            Assert.Equal(rootKnowsOtherServers ? DnsResponseCode.NoError : DnsResponseCode.ServerFailure, trace.Response.Status);
        }

        /// <summary>A rejected reply of a known zone stays rejected after the root was asked, and does not hide a failure of the root.</summary>
        [Theory]
        [InlineData(true, 10)]
        [InlineData(true, 3)]
        [InlineData(false, 10)]
        public async Task TraceFromRoot_KeepsARejectedReplyOutOfTheFallback(bool rootAnswers, int maxHops) {
            DnsRootTrace trace = await TraceAsync("www.example.com", DnsRecordType.A, minimize: false, (index, name, _, query) => index switch {
                0 => Referral(query, "com", "ns.com"),
                1 => Authoritative(query, name, DnsRecordType.CNAME, Name("www.other.com")),
                2 => NonAuthoritativeAddress(query, name, new byte[] { 192, 0, 2, 80 }),
                _ => rootAnswers ? Referral(query, "com", "ns.com") : ServerFailure(query)
            }, maxHops);

            Assert.Equal(4, trace.Steps.Count);
            Assert.Equal(DnsResponseCode.ServerFailure, trace.Response.Status);
            Assert.Equal(DnsRecordType.CNAME, Assert.Single(trace.Response.Answers).Type);
            Assert.Equal(rootAnswers, (trace.Response.Error ?? string.Empty).Contains("non-authoritative"));
        }

        /// <summary>Servers that refer to a zone above their own do not become the servers of that zone for other names.</summary>
        [Fact]
        public async Task TraceFromRoot_DoesNotRememberReferralsOutsideTheZone() {
            DnsRootTrace trace = await TraceAsync("a.sub.example.com", DnsRecordType.A, minimize: false, (index, name, _, query) => index switch {
                0 => Referral(query, "sub.example.com", "ns.sub.example.com"),
                1 => Referral(query, "com", "ns.sub.example.com"),
                2 => Referral(query, "example.com", "ns.sub.example.com"),
                3 => Authoritative(query, name, DnsRecordType.CNAME, Name("www.example.com")),
                _ => Address(query, name, new byte[] { 192, 0, 2, 80 })
            });

            Assert.Equal(new[] {
                (".", "a.sub.example.com"),
                ("sub.example.com", "a.sub.example.com"),
                ("com", "a.sub.example.com"),
                ("example.com", "a.sub.example.com"),
                (".", "www.example.com")
            }, trace.Steps.Select(step => (step.Zone, step.Name)));
        }

        /// <summary>Traces a name against one loopback server that plays every name server.</summary>
        private static async Task<DnsRootTrace> TraceAsync(string name, DnsRecordType type, bool minimize,
            Func<int, string, DnsRecordType, byte[], byte[]> answer, int maxHops = 10) {
            using var timeout = new CancellationTokenSource(TimeSpan.FromSeconds(20));
            using var server = new UdpClient(new IPEndPoint(IPAddress.Loopback, 0));
            int port = ((IPEndPoint)server.Client.LocalEndPoint!).Port;
            Task responder = Task.Run(async () => {
                for (int index = 0; ; index++) {
                    UdpReceiveResult received = await ReceiveAsync(server, timeout.Token);
                    (string queryName, DnsRecordType queryType) = ReadQuestion(received.Buffer);
                    await SendAsync(server, answer(index, queryName, queryType, received.Buffer), received.RemoteEndPoint, timeout.Token);
                }
            }, timeout.Token);

            using var client = new ClientX();
            client.EndpointConfiguration.EnableQNameMinimization = minimize;
            // A query that is sent again would change the order of the replies.
            client.EndpointConfiguration.TimeOut = 10000;
            DnsRootTrace trace = await client.TraceFromRootAsync(name, type, new[] { "127.0.0.1" },
                maxHops, port: port, cancellationToken: timeout.Token);
            timeout.Cancel();
            await Assert.ThrowsAnyAsync<OperationCanceledException>(() => responder);
            return trace;
        }

        /// <summary>A glueless referral retains every name-server address and both address families before failover.</summary>
        [Fact]
        public async Task ResolveFromRoot_RetainsAllGluelessReferralAddresses() {
            using var timeout = new CancellationTokenSource(TimeSpan.FromSeconds(10));
            using var server = new UdpClient(new IPEndPoint(IPAddress.Loopback, 0));
            int port = ((IPEndPoint)server.Client.LocalEndPoint!).Port;
            var observed = new List<(string Name, DnsRecordType Type)>();
            Task responder = Task.Run(async () => {
                for (int index = 0; index < 6; index++) {
                    UdpReceiveResult received = await ReceiveAsync(server, timeout.Token);
                    (string name, DnsRecordType type) = ReadQuestion(received.Buffer);
                    observed.Add((name, type));
                    byte[] response = index switch {
                        0 => ReferralWithoutGlue(received.Buffer, "example.com",
                            "ns1.example.com", "ns2.example.com"),
                        1 => Address(received.Buffer, "ns1.example.com", new byte[] { 192, 0, 2, 1 }),
                        2 => NoData(received.Buffer, "example.com"),
                        3 => Address(received.Buffer, "ns2.example.com", new byte[] { 127, 0, 0, 1 }),
                        4 => NoData(received.Buffer, "example.com"),
                        _ => Address(received.Buffer, "www.example.com", new byte[] { 192, 0, 2, 80 })
                    };
                    await SendAsync(server, response, received.RemoteEndPoint, timeout.Token);
                }
            }, timeout.Token);

            using var client = new ClientX();
            client.EndpointConfiguration.EnableQNameMinimization = false;
            // Allow scheduling latency on hosted runners while keeping dead-server failover bounded.
            client.EndpointConfiguration.TimeOut = 1000;
            DnsResponse response = await client.ResolveFromRoot(
                "www.example.com", DnsRecordType.A, new[] { "127.0.0.1" },
                maxHops: 10, port: port, cancellationToken: timeout.Token);
            await responder;

            Assert.Equal(new[] {
                ("www.example.com", DnsRecordType.A),
                ("ns1.example.com", DnsRecordType.A),
                ("ns1.example.com", DnsRecordType.AAAA),
                ("ns2.example.com", DnsRecordType.A),
                ("ns2.example.com", DnsRecordType.AAAA),
                ("www.example.com", DnsRecordType.A)
            }, observed);
            Assert.Equal("192.0.2.80", Assert.Single(response.Answers).DataRaw);
        }

        /// <summary>Referrals that keep naming more servers without addresses end at the query limit (CVE-2020-12662).</summary>
        [Fact]
        public async Task ResolveFromRoot_BoundsReferralFanOut() {
            using var timeout = new CancellationTokenSource(TimeSpan.FromSeconds(25));
            using var server = new UdpClient(new IPEndPoint(IPAddress.Loopback, 0));
            int port = ((IPEndPoint)server.Client.LocalEndPoint!).Port;
            int queries = 0;
            Task responder = Task.Run(async () => {
                while (true) {
                    UdpReceiveResult received = await ReceiveAsync(server, timeout.Token);
                    int number = Interlocked.Increment(ref queries);
                    var nameServers = new string[10];
                    for (int index = 0; index < nameServers.Length; index++) {
                        nameServers[index] = $"ns{index}.z{number}.test";
                    }
                    await SendAsync(server, ReferralWithoutGlue(received.Buffer, ReadQuestion(received.Buffer).Name, nameServers),
                        received.RemoteEndPoint, timeout.Token);
                }
            }, timeout.Token);

            using var client = new ClientX();
            client.EndpointConfiguration.EnableQNameMinimization = false;
            client.EndpointConfiguration.TimeOut = 5000;
            DnsResponse response = await client.ResolveFromRoot("www.example.com", DnsRecordType.A,
                new[] { "127.0.0.1" }, maxHops: 10, port: port, cancellationToken: timeout.Token);

            Assert.Equal(DnsResponseCode.ServerFailure, response.Status);
            Assert.Contains("stopped after 200 queries", response.Error, StringComparison.Ordinal);
            Assert.Equal(200, Volatile.Read(ref queries));
            Assert.False(DnsQueryDiagnostics.IsTransient(response));
            timeout.Cancel();
            await Assert.ThrowsAnyAsync<OperationCanceledException>(() => responder);
        }

        /// <summary>A referral whose usable server lies beyond the lookup limit is a failure, not an empty answer.</summary>
        [Fact]
        public async Task ResolveFromRoot_ReportsSkippedNameServers() {
            using var timeout = new CancellationTokenSource(TimeSpan.FromSeconds(10));
            using var server = new UdpClient(new IPEndPoint(IPAddress.Loopback, 0));
            int port = ((IPEndPoint)server.Client.LocalEndPoint!).Port;
            Task responder = Task.Run(async () => {
                for (int index = 0; index < 11; index++) {
                    UdpReceiveResult received = await ReceiveAsync(server, timeout.Token);
                    byte[] response = index == 0
                        ? ReferralWithoutGlue(received.Buffer, "example.com", "ns1.test", "ns2.test", "ns3.test", "ns4.test", "ns5.test", "ns6.test")
                        : NoData(received.Buffer, "test");
                    await SendAsync(server, response, received.RemoteEndPoint, timeout.Token);
                }
            }, timeout.Token);

            using var client = new ClientX();
            client.EndpointConfiguration.EnableQNameMinimization = false;
            DnsResponse response = await client.ResolveFromRoot("www.example.com", DnsRecordType.A,
                new[] { "127.0.0.1" }, maxHops: 10, port: port, cancellationToken: timeout.Token);
            await responder;

            Assert.Equal(DnsResponseCode.ServerFailure, response.Status);
            Assert.Contains("limit of name-server lookups for example.com", response.Error, StringComparison.Ordinal);
        }

        /// <summary>A server without a known address is looked up when the three servers with one all fail.</summary>
        [Fact]
        public async Task ResolveFromRoot_LooksUpPassedOverServersWhenTheOthersFail() {
            using var timeout = new CancellationTokenSource(TimeSpan.FromSeconds(10));
            using var server = new UdpClient(new IPEndPoint(IPAddress.Loopback, 0));
            int port = ((IPEndPoint)server.Client.LocalEndPoint!).Port;
            int finalQueries = 0;
            Task responder = Task.Run(async () => {
                while (true) {
                    UdpReceiveResult received = await ReceiveAsync(server, timeout.Token);
                    (string name, DnsRecordType type) = ReadQuestion(received.Buffer);
                    byte[] response = name switch {
                        "ns4.test" when type == DnsRecordType.A => Address(received.Buffer, name, new byte[] { 127, 0, 0, 1 }),
                        "ns4.test" => NoData(received.Buffer, "test"),
                        _ when ++finalQueries == 1 => ReferralWithDeadGlue(received.Buffer, "example.com",
                            new[] { "ns1.test", "ns2.test", "ns3.test" }, "ns4.test"),
                        _ => Address(received.Buffer, name, new byte[] { 192, 0, 2, 80 })
                    };
                    await SendAsync(server, response, received.RemoteEndPoint, timeout.Token);
                }
            }, timeout.Token);

            using var client = new ClientX();
            client.EndpointConfiguration.EnableQNameMinimization = false;
            client.EndpointConfiguration.TimeOut = 1000;
            DnsResponse response = await client.ResolveFromRoot("www.example.com", DnsRecordType.A,
                new[] { "127.0.0.1" }, maxHops: 10, port: port, cancellationToken: timeout.Token);

            Assert.Equal("192.0.2.80", Assert.Single(response.Answers).DataRaw);
            timeout.Cancel();
            await Assert.ThrowsAnyAsync<OperationCanceledException>(() => responder);
        }

        /// <summary>A name server whose own servers failed while others were left out counts as limited, not as missing.</summary>
        [Fact]
        public async Task ResolveFromRoot_ReportsServersLeftOutOfANestedLookup() {
            using var timeout = new CancellationTokenSource(TimeSpan.FromSeconds(10));
            using var server = new UdpClient(new IPEndPoint(IPAddress.Loopback, 0));
            int port = ((IPEndPoint)server.Client.LocalEndPoint!).Port;
            var seen = new HashSet<(string, DnsRecordType)>();
            Task responder = Task.Run(async () => {
                while (true) {
                    UdpReceiveResult received = await ReceiveAsync(server, timeout.Token);
                    (string name, DnsRecordType type) = ReadQuestion(received.Buffer);
                    byte[] response = name switch {
                        "www.example.com" => ReferralWithoutGlue(received.Buffer, "example.com", "ns.a.test"),
                        "ns.a.test" when seen.Add((name, type)) => ReferralWithGlueForFirst(received.Buffer, "a.test",
                            "ns0.test", "ns1.test", "ns2.test", "ns3.test", "ns4.test", "ns5.test", "ns6.test"),
                        "ns.a.test" => ServerFailure(received.Buffer),
                        _ => NoData(received.Buffer, "test")
                    };
                    await SendAsync(server, response, received.RemoteEndPoint, timeout.Token);
                }
            }, timeout.Token);

            using var client = new ClientX();
            client.EndpointConfiguration.EnableQNameMinimization = false;
            DnsResponse response = await client.ResolveFromRoot("www.example.com", DnsRecordType.A,
                new[] { "127.0.0.1" }, maxHops: 10, port: port, cancellationToken: timeout.Token);

            Assert.Contains("limit of name-server lookups for example.com", response.Error, StringComparison.Ordinal);
            timeout.Cancel();
            await Assert.ThrowsAnyAsync<OperationCanceledException>(() => responder);
        }

        /// <summary>A failure after the lookup limit was reached is not retried, which would repeat the same lookups.</summary>
        [Fact]
        public async Task ResolveFromRoot_DoesNotRetryAfterTheLookupLimit() {
            using var timeout = new CancellationTokenSource(TimeSpan.FromSeconds(10));
            using var server = new UdpClient(new IPEndPoint(IPAddress.Loopback, 0));
            int port = ((IPEndPoint)server.Client.LocalEndPoint!).Port;
            Task responder = Task.Run(async () => {
                for (int index = 0; index < 12; index++) {
                    UdpReceiveResult received = await ReceiveAsync(server, timeout.Token);
                    byte[] response = index == 0
                        ? ReferralWithGlueForFirst(received.Buffer, "example.com",
                            "ns0.test", "ns1.test", "ns2.test", "ns3.test", "ns4.test", "ns5.test", "ns6.test")
                        : ReadQuestion(received.Buffer).Name == "www.example.com"
                            ? ServerFailure(received.Buffer)
                            : NoData(received.Buffer, "test");
                    await SendAsync(server, response, received.RemoteEndPoint, timeout.Token);
                }
            }, timeout.Token);

            using var client = new ClientX();
            client.EndpointConfiguration.EnableQNameMinimization = false;
            DnsResponse response = await client.ResolveFromRoot("www.example.com", DnsRecordType.A,
                new[] { "127.0.0.1" }, maxHops: 10, port: port, cancellationToken: timeout.Token);
            await responder;

            Assert.Equal(DnsResponseCode.ServerFailure, response.Status);
            Assert.False(DnsQueryDiagnostics.IsTransient(response));
        }

        /// <summary>A limit reached at one referral still marks a failure at a later one.</summary>
        [Fact]
        public async Task ResolveFromRoot_KeepsTheLookupLimitOfAnEarlierReferral() {
            using var timeout = new CancellationTokenSource(TimeSpan.FromSeconds(10));
            using var server = new UdpClient(new IPEndPoint(IPAddress.Loopback, 0));
            int port = ((IPEndPoint)server.Client.LocalEndPoint!).Port;
            int questions = 0;
            Task responder = Task.Run(async () => {
                while (true) {
                    UdpReceiveResult received = await ReceiveAsync(server, timeout.Token);
                    byte[] response = ReadQuestion(received.Buffer).Name != "www.example.com"
                        ? NoData(received.Buffer, "test")
                        : ++questions switch {
                            1 => ReferralWithGlueForFirst(received.Buffer, "com",
                                "ns0.test", "ns1.test", "ns2.test", "ns3.test", "ns4.test", "ns5.test", "ns6.test"),
                            2 => Referral(received.Buffer, "example.com", "ns.example.com"),
                            _ => ServerFailure(received.Buffer)
                        };
                    await SendAsync(server, response, received.RemoteEndPoint, timeout.Token);
                }
            }, timeout.Token);

            using var client = new ClientX();
            client.EndpointConfiguration.EnableQNameMinimization = false;
            DnsResponse response = await client.ResolveFromRoot("www.example.com", DnsRecordType.A,
                new[] { "127.0.0.1" }, maxHops: 10, port: port, cancellationToken: timeout.Token);

            Assert.Equal(DnsResponseCode.ServerFailure, response.Status);
            Assert.True(questions >= 3);
            Assert.False(DnsQueryDiagnostics.IsTransient(response));
            timeout.Cancel();
            await Assert.ThrowsAnyAsync<OperationCanceledException>(() => responder);
        }

        /// <summary>Servers already looked up do not use up the limit when a passed-over one is needed.</summary>
        [Fact]
        public async Task ResolveFromRoot_DoesNotRepeatLookupsBeforeAPassedOverServer() {
            using var timeout = new CancellationTokenSource(TimeSpan.FromSeconds(10));
            using var server = new UdpClient(new IPEndPoint(IPAddress.Loopback, 0));
            int port = ((IPEndPoint)server.Client.LocalEndPoint!).Port;
            var seen = new HashSet<string>();
            Task responder = Task.Run(async () => {
                while (true) {
                    UdpReceiveResult received = await ReceiveAsync(server, timeout.Token);
                    (string name, DnsRecordType type) = ReadQuestion(received.Buffer);
                    byte[] response;
                    if (name == "www.example.com") {
                        response = seen.Add(name)
                            ? ReferralWithoutGlue(received.Buffer, "example.com", "ns.a1.test", "ns.a2.test", "ns.a3.test", "ns.b.test")
                            : Address(received.Buffer, name, new byte[] { 192, 0, 2, 80 });
                    } else if (name == "ns.b.test" && type == DnsRecordType.A) {
                        response = Address(received.Buffer, name, new byte[] { 127, 0, 0, 1 });
                    } else if (name.StartsWith("ns.a", StringComparison.Ordinal)) {
                        // The address is dead, and the AAAA lookup fails at the limit, so the result is not cached.
                        string zone = name.Substring(3);
                        response = type == DnsRecordType.A
                            ? Address(received.Buffer, name, new byte[] { 192, 0, 2, 1 })
                            : seen.Add(name)
                                ? ReferralWithGlueForFirst(received.Buffer, zone,
                                    Enumerable.Range(0, 7).Select(index => $"x{index}-{zone}").ToArray())
                                : ServerFailure(received.Buffer);
                    } else {
                        response = NoData(received.Buffer, "test");
                    }
                    await SendAsync(server, response, received.RemoteEndPoint, timeout.Token);
                }
            }, timeout.Token);

            using var client = new ClientX();
            client.EndpointConfiguration.EnableQNameMinimization = false;
            client.EndpointConfiguration.TimeOut = 1000;
            DnsResponse response = await client.ResolveFromRoot("www.example.com", DnsRecordType.A,
                new[] { "127.0.0.1" }, maxHops: 10, port: port, cancellationToken: timeout.Token);

            Assert.Equal("192.0.2.80", Assert.Single(response.Answers).DataRaw);
            timeout.Cancel();
            await Assert.ThrowsAnyAsync<OperationCanceledException>(() => responder);
        }

        /// <summary>Servers that never answer cannot hold one lookup longer than its time limit.</summary>
        [Fact]
        public async Task ResolveFromRoot_BoundsTotalTime() {
            using var guard = new CancellationTokenSource(TimeSpan.FromSeconds(20));
            // Bound to every loopback address, so no query is refused.
            using var silent = new UdpClient(new IPEndPoint(IPAddress.Any, 0));
            int port = ((IPEndPoint)silent.Client.LocalEndPoint!).Port;
            var servers = new string[100];
            for (int index = 0; index < servers.Length; index++) {
                servers[index] = $"127.0.0.{index + 1}";
            }
            using var client = new ClientX();
            client.EndpointConfiguration.TimeOut = 100;
            DnsRootTrace trace = await client.TraceFromRootAsync("www.example.com", DnsRecordType.A,
                servers, maxHops: 10, port: port, cancellationToken: guard.Token);
            Assert.Equal(DnsResponseCode.ServerFailure, trace.Response.Status);
            Assert.Contains("stopped after 1.5 seconds", trace.Response.Error, StringComparison.Ordinal);
            // The query that the time limit ended has its time and reason as well.
            Assert.All(trace.Steps, step => Assert.True(step.Duration > TimeSpan.Zero && step.Error != null));
            // The limit can also be reached between two queries. The last one then has its own timeout.
            Assert.Matches("The time limit of the lookup was reached|timed out", trace.Steps[trace.Steps.Count - 1].Error!);
        }

        /// <summary>Additional addresses outside a non-root parent's zone are ignored and resolved independently.</summary>
        [Fact]
        public async Task ResolveFromRoot_RejectsOutOfBailiwickReferralAddress() {
            using var timeout = new CancellationTokenSource(TimeSpan.FromSeconds(10));
            using var server = new UdpClient(new IPEndPoint(IPAddress.Loopback, 0));
            int port = ((IPEndPoint)server.Client.LocalEndPoint!).Port;
            var observed = new List<(string Name, DnsRecordType Type)>();
            Task responder = Task.Run(async () => {
                for (int index = 0; index < 5; index++) {
                    UdpReceiveResult received = await ReceiveAsync(server, timeout.Token);
                    (string name, DnsRecordType type) = ReadQuestion(received.Buffer);
                    observed.Add((name, type));
                    byte[] response = index switch {
                        0 => ReferralWithAdditionalAddress(received.Buffer, "test",
                            "ns.test", new byte[] { 127, 0, 0, 1 }),
                        1 => ReferralWithAdditionalAddress(received.Buffer, "child.test",
                            "ns.external.invalid", new byte[] { 192, 0, 2, 1 }),
                        2 => Address(received.Buffer, "ns.external.invalid", new byte[] { 127, 0, 0, 1 }),
                        3 => NoData(received.Buffer, "external.invalid"),
                        _ => Address(received.Buffer, "www.child.test", new byte[] { 192, 0, 2, 80 })
                    };
                    await SendAsync(server, response, received.RemoteEndPoint, timeout.Token);
                }
            }, timeout.Token);

            using var client = new ClientX();
            client.EndpointConfiguration.EnableQNameMinimization = false;
            client.EndpointConfiguration.TimeOut = 1000;
            DnsResponse response = await client.ResolveFromRoot(
                "www.child.test", DnsRecordType.A, new[] { "127.0.0.1" },
                maxHops: 10, port: port, cancellationToken: timeout.Token);
            await responder;

            Assert.Equal(new[] {
                ("www.child.test", DnsRecordType.A),
                ("www.child.test", DnsRecordType.A),
                ("ns.external.invalid", DnsRecordType.A),
                ("ns.external.invalid", DnsRecordType.AAAA),
                ("www.child.test", DnsRecordType.A)
            }, observed);
            Assert.Equal("192.0.2.80", Assert.Single(response.Answers).DataRaw);
        }

        /// <summary>A non-authoritative matching answer cannot terminate iterative resolution.</summary>
        [Fact]
        public async Task ResolveFromRoot_RejectsNonAuthoritativeRequestedAnswer() {
            using var timeout = new CancellationTokenSource(TimeSpan.FromSeconds(5));
            using var server = new UdpClient(new IPEndPoint(IPAddress.Loopback, 0));
            int port = ((IPEndPoint)server.Client.LocalEndPoint!).Port;
            Task responder = Task.Run(async () => {
                UdpReceiveResult received = await ReceiveAsync(server, timeout.Token);
                byte[] response = NonAuthoritativeAddress(received.Buffer,
                    "www.example.com", new byte[] { 192, 0, 2, 80 });
                await SendAsync(server, response, received.RemoteEndPoint, timeout.Token);
            }, timeout.Token);

            using var client = new ClientX();
            client.EndpointConfiguration.EnableQNameMinimization = false;
            DnsResponse response = await client.ResolveFromRoot(
                "www.example.com", DnsRecordType.A, new[] { "127.0.0.1" },
                maxHops: 10, port: port, cancellationToken: timeout.Token);
            await responder;

            Assert.Equal(DnsResponseCode.ServerFailure, response.Status);
            Assert.Empty(response.Answers);
            Assert.Contains("non-authoritative", response.Error, StringComparison.OrdinalIgnoreCase);
        }

        /// <summary>A non-authoritative alias cannot redirect iterative resolution.</summary>
        [Fact]
        public async Task ResolveFromRoot_RejectsNonAuthoritativeAliasAnswer() {
            using var timeout = new CancellationTokenSource(TimeSpan.FromSeconds(5));
            using var server = new UdpClient(new IPEndPoint(IPAddress.Loopback, 0));
            int port = ((IPEndPoint)server.Client.LocalEndPoint!).Port;
            Task responder = Task.Run(async () => {
                UdpReceiveResult received = await ReceiveAsync(server, timeout.Token);
                byte[] response = NonAuthoritativeAlias(received.Buffer,
                    "www.example.com", "target.example.com");
                await SendAsync(server, response, received.RemoteEndPoint, timeout.Token);
            }, timeout.Token);

            using var client = new ClientX();
            client.EndpointConfiguration.EnableQNameMinimization = false;
            DnsResponse response = await client.ResolveFromRoot(
                "www.example.com", DnsRecordType.A, new[] { "127.0.0.1" },
                maxHops: 10, port: port, cancellationToken: timeout.Token);
            await responder;

            Assert.Equal(DnsResponseCode.ServerFailure, response.Status);
            Assert.Empty(response.Answers);
            Assert.Contains("non-authoritative", response.Error, StringComparison.OrdinalIgnoreCase);
        }

        private static (string Name, DnsRecordType Type) ReadQuestion(byte[] message) {
            int offset = 12;
            string name = ReadName(message, ref offset).ToLowerInvariant();
            DnsRecordType type = (DnsRecordType)((message[offset] << 8) | message[offset + 1]);
            return (name, type);
        }

        private static byte[] Referral(byte[] query, string zone, string nameServer) {
            using var output = HeaderAndQuestion(query, flags: 0x8000, answers: 0, authorities: 1, additional: 1);
            Resource(output, zone, DnsRecordType.NS, Name(nameServer));
            Resource(output, nameServer, DnsRecordType.A, new byte[] { 127, 0, 0, 1 });
            return output.ToArray();
        }

        private static byte[] ReferralWithDeadGlue(byte[] query, string zone, string[] deadServers, string serverWithoutGlue) {
            using var output = HeaderAndQuestion(query, flags: 0x8000, answers: 0,
                authorities: checked((ushort)(deadServers.Length + 1)), additional: checked((ushort)deadServers.Length));
            foreach (string nameServer in deadServers.Append(serverWithoutGlue)) {
                Resource(output, zone, DnsRecordType.NS, Name(nameServer));
            }
            foreach (string nameServer in deadServers) {
                Resource(output, nameServer, DnsRecordType.A, new byte[] { 192, 0, 2, 1 });
            }
            return output.ToArray();
        }

        private static byte[] ReferralWithGlueForFirst(byte[] query, string zone, params string[] nameServers) {
            using var output = HeaderAndQuestion(query, flags: 0x8000, answers: 0,
                authorities: checked((ushort)nameServers.Length), additional: 1);
            foreach (string nameServer in nameServers) {
                Resource(output, zone, DnsRecordType.NS, Name(nameServer));
            }
            Resource(output, nameServers[0], DnsRecordType.A, new byte[] { 127, 0, 0, 1 });
            return output.ToArray();
        }

        private static byte[] ServerFailure(byte[] query, ushort flags = 0x8002) {
            using var output = HeaderAndQuestion(query, flags, answers: 0, authorities: 0, additional: 0);
            return output.ToArray();
        }

        private static byte[] ReferralWithoutGlue(byte[] query, string zone, params string[] nameServers) {
            using var output = HeaderAndQuestion(query, flags: 0x8000, answers: 0,
                authorities: checked((ushort)nameServers.Length), additional: 0);
            foreach (string nameServer in nameServers) {
                Resource(output, zone, DnsRecordType.NS, Name(nameServer));
            }
            return output.ToArray();
        }

        private static byte[] ReferralWithAdditionalAddress(byte[] query, string zone,
            string nameServer, byte[] address) {
            using var output = HeaderAndQuestion(query, flags: 0x8000, answers: 0, authorities: 1, additional: 1);
            Resource(output, zone, DnsRecordType.NS, Name(nameServer));
            Resource(output, nameServer, DnsRecordType.A, address);
            return output.ToArray();
        }

        private static byte[] NonAuthoritativeAddress(byte[] query, string owner, byte[] address) {
            using var output = HeaderAndQuestion(query, flags: 0x8000, answers: 1, authorities: 0, additional: 0);
            Resource(output, owner, DnsRecordType.A, address);
            return output.ToArray();
        }

        private static byte[] NonAuthoritativeAlias(byte[] query, string owner, string target) {
            using var output = HeaderAndQuestion(query, flags: 0x8000, answers: 1, authorities: 0, additional: 0);
            Resource(output, owner, DnsRecordType.CNAME, Name(target));
            return output.ToArray();
        }

        private static byte[] NoData(byte[] query, string zone) {
            using var output = HeaderAndQuestion(query, flags: 0x8400, answers: 0, authorities: 1, additional: 0);
            using var soa = new MemoryStream();
            Write(soa, Name("ns.example.com"));
            Write(soa, Name("hostmaster.example.com"));
            UInt32(soa, 1);
            UInt32(soa, 3600);
            UInt32(soa, 600);
            UInt32(soa, 86400);
            UInt32(soa, 60);
            Resource(output, zone, DnsRecordType.SOA, soa.ToArray());
            return output.ToArray();
        }

        private static byte[] Address(byte[] query, string owner, byte[] address) =>
            Authoritative(query, owner, DnsRecordType.A, address);

        private static byte[] Authoritative(byte[] query, string owner, DnsRecordType type, byte[] rdata, ushort flags = 0x8400) {
            using var output = HeaderAndQuestion(query, flags, answers: 1, authorities: 0, additional: 0);
            Resource(output, owner, type, rdata);
            return output.ToArray();
        }

        private static MemoryStream HeaderAndQuestion(byte[] query, ushort flags, ushort answers,
            ushort authorities, ushort additional) {
            int offset = 12;
            ReadName(query, ref offset);
            offset += 4;
            var output = new MemoryStream();
            output.WriteByte(query[0]);
            output.WriteByte(query[1]);
            UInt16(output, flags);
            UInt16(output, 1);
            UInt16(output, answers);
            UInt16(output, authorities);
            UInt16(output, additional);
            output.Write(query, 12, offset - 12);
            return output;
        }

        private static void Resource(Stream output, string owner, DnsRecordType type, byte[] rdata) {
            Write(output, Name(owner));
            UInt16(output, (ushort)type);
            UInt16(output, 1);
            UInt32(output, 300);
            UInt16(output, checked((ushort)rdata.Length));
            Write(output, rdata);
        }

        private static string ReadName(byte[] message, ref int offset) {
            var labels = new List<string>();
            while (message[offset] != 0) {
                int length = message[offset++];
                labels.Add(Encoding.ASCII.GetString(message, offset, length));
                offset += length;
            }
            offset++;
            return string.Join(".", labels);
        }

        private static byte[] Name(string value) => DnsWireNameCodec.ToCanonicalWire(value);

        private static void UInt16(Stream output, ushort value) {
            output.WriteByte((byte)(value >> 8));
            output.WriteByte((byte)value);
        }

        private static void UInt32(Stream output, uint value) {
            output.WriteByte((byte)(value >> 24));
            output.WriteByte((byte)(value >> 16));
            output.WriteByte((byte)(value >> 8));
            output.WriteByte((byte)value);
        }

        private static void Write(Stream output, byte[] value) => output.Write(value, 0, value.Length);

        private static async Task<UdpReceiveResult> ReceiveAsync(UdpClient server,
            CancellationToken cancellationToken) {
#if NET8_0_OR_GREATER
            return await server.ReceiveAsync(cancellationToken);
#else
            Task<UdpReceiveResult> receive = TestUtilities.ReceiveUdpAsync(server.Client);
            Task completed = await Task.WhenAny(receive, Task.Delay(Timeout.Infinite, cancellationToken));
            if (completed != receive) throw new OperationCanceledException(cancellationToken);
            return await receive;
#endif
        }

        private static async Task SendAsync(UdpClient server, byte[] response, IPEndPoint endpoint,
            CancellationToken cancellationToken) {
#if NET8_0_OR_GREATER
            await server.SendAsync(response, endpoint, cancellationToken);
#else
            cancellationToken.ThrowIfCancellationRequested();
            await server.SendAsync(response, response.Length, endpoint);
#endif
        }
    }
}
