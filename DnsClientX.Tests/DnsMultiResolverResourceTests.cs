using System;
using System.Net;
using System.Net.Sockets;
using System.Threading;
using System.Threading.Tasks;
using Xunit;

namespace DnsClientX.Tests {
    /// <summary>
    /// Resource lifetime and wire-flag tests for <see cref="DnsMultiResolver"/>.
    /// </summary>
    [Collection("DisposalTests")]
    public class DnsMultiResolverResourceTests {
        private static async Task<byte[]> RunUdpServerAsync(int port, CancellationToken token) {
            using var udp = new UdpClient(new IPEndPoint(IPAddress.Loopback, port));
            UdpReceiveResult result = await TestUtilities.ReceiveUdpAsync(udp.Client);
            token.ThrowIfCancellationRequested();
            byte[] response = TestUtilities.CreateResponseFromQuery(result.Buffer);
            await udp.SendAsync(response, response.Length, result.RemoteEndPoint);
            return result.Buffer;
        }

        private static int GetAdditionalCount(byte[] query) {
            return (query[10] << 8) | query[11];
        }

        private static void AssertDoBitWithoutCd(byte[] query, string name) {
            Assert.Equal(1, GetAdditionalCount(query));

            int offset = 12;
            foreach (var label in name.Split('.')) {
                offset += 1 + label.Length;
            }
            offset += 1 + 2 + 2;

            Assert.Equal(0, query[offset]);
            ushort type = (ushort)((query[offset + 1] << 8) | query[offset + 2]);
            Assert.Equal((ushort)DnsRecordType.OPT, type);
            uint ttl = (uint)((query[offset + 5] << 24) | (query[offset + 6] << 16) | (query[offset + 7] << 8) | query[offset + 8]);
            Assert.Equal(0x0000C000u, ttl);
        }

        /// <summary>
        /// The resolver should reuse an endpoint client and dispose it when the resolver is disposed.
        /// </summary>
        [Fact]
        public async Task QueryAsync_ShouldDisposePooledClientWithResolver() {
            var server = new ResolverBenchmarkTcpFixture();
            try {
                var endpoint = new DnsResolverEndpoint { Host = "127.0.0.1", Port = server.Port, Transport = Transport.Tcp };
                using var resolver = new DnsMultiResolver(new[] { endpoint });
                DnsResponse first = await resolver.QueryAsync("example.com", DnsRecordType.A);
                DnsResponse second = await resolver.QueryAsync("example.net", DnsRecordType.A);

                Assert.Equal(DnsResponseCode.NoError, first.Status);
                Assert.Equal(DnsResponseCode.NoError, second.Status);
                Assert.Equal(2, server.Queries);
                Assert.Equal(1, server.Connections);
                resolver.Dispose();
                await server.WaitForClosureAsync(1);
            } finally {
                await server.DisposeAsync();
            }
        }

        /// <summary>
        /// Disposed resolvers fail fast instead of recreating pooled clients.
        /// </summary>
        [Fact]
        public async Task QueryAsync_AfterDispose_ThrowsObjectDisposedException() {
            var endpoint = new DnsResolverEndpoint { Host = "127.0.0.1", Port = 53, Transport = Transport.Udp };
            var resolver = new DnsMultiResolver(new[] { endpoint });
            resolver.Dispose();

            await Assert.ThrowsAsync<ObjectDisposedException>(() => resolver.QueryAsync("example.com", DnsRecordType.A));
        }

        /// <summary>
        /// A false <see cref="DnsResolverEndpoint.DnsSecOk"/> value should not emit EDNS or CD bits.
        /// </summary>
        [Fact]
        public async Task QueryAsync_DnsSecOkFalse_ShouldNotSetEdnsFlags() {
            int port = TestUtilities.GetFreeUdpPort();
            using var cts = new CancellationTokenSource(TimeSpan.FromSeconds(5));
            var udpTask = RunUdpServerAsync(port, cts.Token);

            var endpoint = new DnsResolverEndpoint { Host = "127.0.0.1", Port = port, Transport = Transport.Udp, DnsSecOk = false };
            using var resolver = new DnsMultiResolver(new[] { endpoint });

            DnsResponse response = await resolver.QueryAsync("example.com", DnsRecordType.A, cts.Token);
            byte[] query = await udpTask;

            Assert.Equal(DnsResponseCode.NoError, response.Status);
            Assert.Equal(0u, TestUtilities.ReadOptFlags(query));
        }

        /// <summary>
        /// A true <see cref="DnsResolverEndpoint.DnsSecOk"/> value should request DNSSEC without setting CD.
        /// </summary>
        [Fact]
        public async Task QueryAsync_DnsSecOkTrue_ShouldSetDoBitOnly() {
            int port = TestUtilities.GetFreeUdpPort();
            using var cts = new CancellationTokenSource(TimeSpan.FromSeconds(5));
            var udpTask = RunUdpServerAsync(port, cts.Token);

            var endpoint = new DnsResolverEndpoint { Host = "127.0.0.1", Port = port, Transport = Transport.Udp, DnsSecOk = true };
            using var resolver = new DnsMultiResolver(new[] { endpoint });

            DnsResponse response = await resolver.QueryAsync("example.com", DnsRecordType.A, cts.Token);
            byte[] query = await udpTask;

            Assert.Equal(DnsResponseCode.NoError, response.Status);
            Assert.Equal(0, query[3] & 0x10); // CD is separate from the OPT DO bit.
            AssertDoBitWithoutCd(query, "example.com");
        }
    }
}
