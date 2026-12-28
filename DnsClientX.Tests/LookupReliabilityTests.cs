using System;
using System.Collections.Generic;
using System.Diagnostics;
using System.Linq;
using System.Net;
using System.Net.Http;
using System.Net.Sockets;
using System.Text;
using System.Threading;
using System.Threading.Tasks;
using Xunit;

namespace DnsClientX.Tests;

/// <summary>Lost, stray and cut-off replies, and failures of one server or one name, must not cost a usable answer.</summary>
[Collection("NoParallel")]
public class LookupReliabilityTests {
    /// <summary>A stray datagram before the reply is ignored, also on a pooled socket.</summary>
    [Fact]
    public async Task UdpIgnoresDatagramsForOtherQueries() {
        using var server = new Server((query, send) => {
            byte[] wrongId = Answer(query);
            wrongId[0] ^= 0xFF;
            byte[] wrongName = Answer(query);
            wrongName[13] = (byte)'x';
            send(wrongId);
            send(wrongName);
            send(new byte[] { query[0], query[1] });
            byte[] twoQuestions = Answer(query);
            twoQuestions[5] = 2;
            twoQuestions[13] = (byte)'x';
            send(twoQuestions);
            byte[] noQuestion = Answer(query);
            noQuestion[2] |= 0x02;
            noQuestion[5] = 0;
            send(noQuestion);
            byte[] otherOpcode = Answer(query);
            otherOpcode[2] |= 0x22;
            send(otherOpcode);
            send(Answer(query));
            // The client has closed its socket by now.
            Thread.Sleep(50);
            send(Answer(query));
        });
        using ClientX client = server.CreateClient(2000);
        foreach (string name in new[] { "one.example", "two.example", "three.example" }) {
            DnsResponse response = await client.Resolve(name, DnsRecordType.A, retryOnTransient: false);
            Assert.Equal(DnsResponseCode.NoError, response.Status);
            Assert.Equal(name, Assert.Single(response.Answers).Name.TrimEnd('.'));
        }
    }

    /// <summary>One lost packet is sent again within the timeout.</summary>
    [Fact]
    public async Task UdpSendsALostQueryOnceMore() {
        int received = 0;
        using var server = new Server((query, send) => {
            if (Interlocked.Increment(ref received) > 1) send(Answer(query));
        });
        using var resolver = new DnsMultiResolver(new[] { new DnsResolverEndpoint { Host = "127.0.0.1", Port = server.Port } },
            new MultiResolverOptions { DefaultTimeout = TimeSpan.FromSeconds(3) });
        Assert.Equal(DnsResponseCode.NoError, (await resolver.QueryAsync("lost.example", DnsRecordType.A)).Status);
        Assert.Equal(2, received);
    }

    /// <summary>The timeout message names the timeout, not a canceled operation.</summary>
    [Fact]
    public async Task MultiResolverNamesTheTimeout() {
        using var server = new Server((_, _) => { });
        using var resolver = new DnsMultiResolver(new[] { new DnsResolverEndpoint { Host = "127.0.0.1", Port = server.Port } },
            new MultiResolverOptions { DefaultTimeout = TimeSpan.FromMilliseconds(200) });
        DnsResponse response = await resolver.QueryAsync("silent.example", DnsRecordType.A);
        Assert.Equal(DnsQueryErrorCode.Timeout, response.ErrorCode);
        Assert.Contains("timed out", response.Error, StringComparison.OrdinalIgnoreCase);
    }

    /// <summary>A reply cut off inside a record still falls back to TCP.</summary>
    [Fact]
    public async Task CutOffReplyFallsBackToTcp() {
        (Server udp, TcpListener tcp) = ListenOnOnePort((query, send) => {
            byte[] reply = Answer(query);
            reply[2] |= 0x02;
            send(reply.Take(reply.Length - 7).ToArray());
        });
        using Server server = udp;
        try {
            Task serving = Task.Run(async () => {
                using TcpClient peer = await tcp.AcceptTcpClientAsync();
                NetworkStream stream = peer.GetStream();
                byte[] query = await ReadAsync(stream, 2);
                query = await ReadAsync(stream, query[0] << 8 | query[1]);
                byte[] reply = Answer(query);
                await stream.WriteAsync(new[] { (byte)(reply.Length >> 8), (byte)reply.Length }.Concat(reply).ToArray(), 0, reply.Length + 2);
            });
            using ClientX client = server.CreateClient(3000);
            DnsResponse response = await client.Resolve("large.example", DnsRecordType.A, retryOnTransient: false);
            Assert.Equal(DnsResponseCode.NoError, response.Status);
            Assert.Equal(Transport.Tcp, response.UsedTransport);
            Assert.NotNull(response.TruncatedUdpResponseBytes);
            await serving;
        } finally {
            tcp.Stop();
        }
    }

    /// <summary>A server that does not answer is skipped on the retry and by later queries, also with the default strategy.</summary>
    [Fact]
    public async Task SilentServerIsSkipped() {
        if (!Socket.OSSupportsIPv6) return;
        int silent = 0;
        using var first = new Server((_, _) => Interlocked.Increment(ref silent));
        using var second = new Server((query, send) => send(Answer(query)), IPAddress.IPv6Loopback, first.Port);
        using ClientX client = first.CreateClient(300);
        client.EndpointConfiguration.UseDnsCookies = false; // Each attempt is one packet.
        ((List<string>)client.EndpointConfiguration.Hostnames).Add("::1");
        Assert.Equal(DnsResponseCode.NoError, (await client.Resolve("one.example", DnsRecordType.A, retryDelayMs: 1)).Status);
        Assert.Equal(DnsResponseCode.NoError, (await client.Resolve("two.example", DnsRecordType.A, retryOnTransient: false)).Status);
        Assert.Equal(1, silent);
    }

    /// <summary>Parallel failures on one host move to the next host once.</summary>
    [Fact]
    public void ParallelFailuresAdvanceOnce() {
        var configuration = new Configuration(DnsEndpoint.Cloudflare, DnsSelectionStrategy.Failover);
        configuration.AdvancePastHostname("1.1.1.1");
        configuration.AdvancePastHostname("1.1.1.1");
        configuration.SelectHostNameStrategy();
        Assert.Equal("1.0.0.1", configuration.Hostname);
    }

    /// <summary>A policy rule moves on by its own servers, whatever the base list is using.</summary>
    [Fact]
    public void PolicyFailoverIgnoresTheBaseSelection() {
        var rule = new SystemDnsPolicyRule("route", SystemDnsPolicySource.Local, new[] { ".corp.example" },
            new[] { "192.0.2.2", "192.0.2.3" }, dnsSecValidationRequired: false, isSupported: true, diagnostic: null);
        try {
            SystemInformation.SetDnsServerProvider(() => new List<string> { "192.0.2.1", "192.0.2.2" });
            SystemInformation.SetDnsPolicyProvider(() => new SystemDnsPolicyDiscoveryResult(new[] { rule }));
            var configuration = new Configuration(DnsEndpoint.System, DnsSelectionStrategy.Failover);
            Assert.Equal("192.0.2.2", configuration.CreateQuerySnapshot("host.corp.example").Hostname);
            configuration.AdvancePastHostname("192.0.2.2");
            configuration.AdvancePastHostname("192.0.2.2");
            Assert.Equal("192.0.2.3", configuration.CreateQuerySnapshot("host.corp.example").Hostname);
            Assert.Equal("192.0.2.1", configuration.CreateQuerySnapshot("outside.example").Hostname);
            configuration.AdvancePastHostname("192.0.2.3");
            Assert.Equal("192.0.2.2", configuration.CreateQuerySnapshot("host.corp.example").Hostname);
        } finally {
            SystemInformation.SetDnsServerProvider(null);
            SystemInformation.SetDnsPolicyProvider(null);
        }
    }

    /// <summary>A failed name in a batch reports the server that failed it.</summary>
    [Fact]
    public async Task BatchFailureKeepsItsServer() {
        try {
            ClientX.QueryDnsRequestOverride = (_, names, type, _) => {
                DnsResponse failure = Response(names[0], type, DnsResponseCode.ServerFailure);
                failure.AddServerDetails(new Configuration("192.0.2.9", DnsRequestFormat.DnsOverTLS).CreateQuerySnapshot());
                throw new DnsClientException("No reply.", failure);
            };
            DnsResponse[] responses = await ClientX.QueryDns(new ResolveDnsRequest {
                Names = new[] { "one.example", "two.example" }, RecordTypes = new[] { DnsRecordType.A },
                Servers = new[] { "192.0.2.1" }, RetryCount = 1
            });
            Assert.All(responses, response => {
                Assert.Equal("192.0.2.9", response.ServerAddress);
                Assert.Equal("192.0.2.9", response.Questions[0].HostName);
                Assert.Equal(Transport.Dot, response.UsedTransport);
            });
            Assert.Equal(new[] { "one.example", "two.example" }, responses.Select(response => response.Questions[0].Name));
        } finally { ClientX.QueryDnsRequestOverride = null; }
    }

    /// <summary>EDNS options without a subnet are cached apart from a configured subnet.</summary>
    [Fact]
    public void CacheKeyFollowsTheSubnetThatIsSent() {
        var configuration = new Configuration("192.0.2.1", DnsRequestFormat.DnsOverHttpsJSON) { Subnet = "192.0.2.0/24", EnableEdns = true };
        string withSubnet = Key(configuration);
        configuration.EdnsOptions = new EdnsOptions { EnableEdns = true, UdpBufferSize = configuration.UdpBufferSize };
        Assert.NotEqual(withSubnet, Key(configuration));
    }

    /// <summary>A canceled caller returns at once, while its unanswered query still counts against the endpoint limit.</summary>
    [Fact]
    public async Task CanceledStreamQueryKeepsItsEndpointSlot() {
        var listener = new TcpListener(IPAddress.Loopback, 0);
        listener.Start();
        try {
            using var resolver = new DnsMultiResolver(new[] {
                new DnsResolverEndpoint { Host = "127.0.0.1", Port = ((IPEndPoint)listener.LocalEndpoint).Port, Transport = Transport.Tcp }
            }, new MultiResolverOptions { EnableResponseCache = true, PerEndpointMaxInFlight = 2, DefaultTimeout = TimeSpan.FromSeconds(10) });
            using var caller = new CancellationTokenSource();
            Task<DnsResponse> first = resolver.QueryAsync("first.example", DnsRecordType.A, caller.Token);
            using TcpClient peer = await listener.AcceptTcpClientAsync();
            NetworkStream stream = peer.GetStream();
            byte[] firstQuery = await ReadFrameAsync(stream);
            await Task.Delay(50);
            caller.Cancel();
            await Assert.ThrowsAnyAsync<OperationCanceledException>(() => first);

            // The abandoned query keeps one of the two slots. A lookup that sends nothing gives the other one back.
            await resolver.QueryAsync("rejected.example", DnsRecordType.NXNAME);
            Task<DnsResponse> other = resolver.QueryAsync("other.example", DnsRecordType.A);
            Task<byte[]> readOther = ReadFrameAsync(stream);
            Assert.Same(readOther, await Task.WhenAny(readOther, Task.Delay(TimeSpan.FromSeconds(5))));
            byte[] otherQuery = await readOther;
            Task<DnsResponse> second = resolver.QueryAsync("second.example", DnsRecordType.A);
            Task<byte[]> secondQuery = ReadFrameAsync(stream);
            Assert.NotSame(secondQuery, await Task.WhenAny(secondQuery, Task.Delay(500)));
            Assert.False(listener.Pending());
            await WriteFrameAsync(stream, Answer(firstQuery));
            await WriteFrameAsync(stream, Answer(await secondQuery));
            Assert.Equal(DnsResponseCode.NoError, (await second).Status);
            await WriteFrameAsync(stream, Answer(otherQuery));
            Assert.Equal(DnsResponseCode.NoError, (await other).Status);
        } finally { listener.Stop(); }
    }

    /// <summary>When every host failed, the one that failed first is tried again first.</summary>
    [Fact]
    public void AllHostsUnavailableSelectsTheEarliestFailure() {
        var configuration = new Configuration(DnsEndpoint.Cloudflare);
        configuration.UnavailableCooldown = TimeSpan.FromMinutes(2);
        configuration.MarkHostnameUnavailable("1.1.1.1");
        configuration.UnavailableCooldown = TimeSpan.FromMinutes(1);
        configuration.MarkHostnameUnavailable("1.0.0.1");
        configuration.SelectHostNameStrategy();
        Assert.Equal("1.0.0.1", configuration.Hostname);
    }

    /// <summary>A retry repeats only the failed name, and that failure does not remove the other answers.</summary>
    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public async Task RetryKeepsAnswersOfOtherNames(bool streamed) {
        var asked = new List<string>();
        try {
            ClientX.QueryDnsRequestOverride = (_, names, type, _) => {
                asked.AddRange(names);
                if (names.Contains("bad.example")) throw new TimeoutException("No reply.");
                return Task.FromResult(names.Select(name => Response(name, type, DnsResponseCode.NoError)).ToArray());
            };
            var request = new ResolveDnsRequest {
                Names = new[] { "good.example", "bad.example" }, RecordTypes = new[] { DnsRecordType.A },
                Servers = new[] { "192.0.2.1" }, RetryCount = 3, RetryDelayMs = 0, MaxConcurrency = 1
            };
            DnsResponse[] responses = await Run(request, streamed);
            Assert.Equal(new[] { DnsResponseCode.NoError, DnsResponseCode.ServerFailure }, responses.Select(response => response.Status));
            Assert.Equal(DnsQueryErrorCode.Timeout, responses[1].ErrorCode);
            Assert.Equal(1, asked.Count(name => name == "good.example"));
            Assert.Equal(3, asked.Count(name => name == "bad.example"));
        } finally { ClientX.QueryDnsRequestOverride = null; }
    }

    /// <summary>Fallback asks the next server for each name that failed, not only when every name failed.</summary>
    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public async Task FallbackContinuesForUnansweredNames(bool streamed) {
        var asked = new List<string>();
        try {
            ClientX.QueryDnsRequestOverride = (_, names, type, _) => {
                bool failed = names[0] == "bad.example" && !asked.Contains("bad.example");
                asked.Add(names[0]);
                return Task.FromResult(new[] { Response(names[0], type, failed ? DnsResponseCode.Refused : DnsResponseCode.NoError) });
            };
            var request = new ResolveDnsRequest {
                Names = new[] { "good.example", "bad.example" }, RecordTypes = new[] { DnsRecordType.A },
                Servers = new[] { "192.0.2.1", "192.0.2.2" }, Fallback = true, RetryCount = 1, MaxConcurrency = 1
            };
            DnsResponse[] responses = await Run(request, streamed);
            Assert.Equal(new[] { "good.example", "bad.example", "bad.example" }, asked);
            Assert.Equal(new[] { DnsResponseCode.NoError, DnsResponseCode.Refused, DnsResponseCode.NoError }, responses.Select(response => response.Status));
        } finally { ClientX.QueryDnsRequestOverride = null; }
    }

    /// <summary>With the cache on, a canceled or timed-out TCP query returns promptly even when the server stays silent.</summary>
    [Theory]
    [InlineData(true)]
    [InlineData(false)]
    public async Task CachedTcpQueryDoesNotOutliveItsDeadline(bool cancel) {
        var listener = new TcpListener(IPAddress.Loopback, 0);
        listener.Start();
        try {
            using var client = new ClientX("127.0.0.1", DnsRequestFormat.DnsOverTCP, timeOutMilliseconds: cancel ? 8000 : 2000, enableCache: true);
            client.EndpointConfiguration.Port = ((IPEndPoint)listener.LocalEndpoint).Port;
            client.EndpointConfiguration.EnableTcpConnectionReuse = true;
            using var caller = new CancellationTokenSource();
            var clock = Stopwatch.StartNew();
            Task<DnsResponse> run = client.Resolve("silent.example", DnsRecordType.A, retryOnTransient: false, cancellationToken: caller.Token);
            using TcpClient peer = await listener.AcceptTcpClientAsync();
            await ReadAsync(peer.GetStream(), 20);
            if (cancel) {
                caller.Cancel();
                await Assert.ThrowsAnyAsync<OperationCanceledException>(() => run);
            } else {
                Assert.Equal(DnsQueryErrorCode.Timeout, (await run).ErrorCode);
            }
            Assert.InRange(clock.ElapsedMilliseconds, 0, 3700);
        } finally { listener.Stop(); }
    }

    /// <summary>JSON queries carry the checking-disabled flag and the client subnet.</summary>
    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public async Task JsonQueryCarriesConfiguredOptions(bool post) {
        var handler = new CaptureHandler();
        using var http = new HttpClient(handler) { BaseAddress = new Uri("https://resolver.example/dns-query") };
        var configuration = new Configuration(http.BaseAddress, post ? DnsRequestFormat.DnsOverHttpsJSONPOST : DnsRequestFormat.DnsOverHttpsJSON) {
            CheckingDisabled = true, EdnsOptions = new EdnsOptions { Subnet = new EdnsClientSubnetOption("192.0.2.0/24") }
        };
        if (post) await http.ResolveJsonFormatPost("example.com", DnsRecordType.A, false, false, false, configuration, default);
        else await http.ResolveJsonFormat("example.com", DnsRecordType.A, false, false, false, configuration, default);
        Assert.Contains(post ? "\"cd\":1" : "cd=1", handler.Sent, StringComparison.Ordinal);
        Assert.Contains("edns_client_subnet", handler.Sent, StringComparison.Ordinal);
        Assert.Contains("192.0.2.0/24", Uri.UnescapeDataString(handler.Sent), StringComparison.Ordinal);
    }

    /// <summary>A cut-off answer is not cached.</summary>
    [Fact]
    public void TruncatedAnswerIsNotCached() {
        DnsResponse response = Response("example.com", DnsRecordType.A, DnsResponseCode.NoError);
        response.Answers = new[] { new DnsAnswer { Name = "example.com", Type = DnsRecordType.A, TTL = 60, DataRaw = "192.0.2.1" } };
        Assert.Equal(TimeSpan.FromSeconds(60), ClientX.GetCacheTtl(response, "example.com", DnsRecordType.A));
        response.IsTruncated = true;
        Assert.Equal(TimeSpan.Zero, ClientX.GetCacheTtl(response, "example.com", DnsRecordType.A));
    }

    /// <summary>ASCII labels that IDN rules reject are ordinary DNS labels.</summary>
    [Theory]
    [InlineData("-a.example")]
    [InlineData("xn--a.example")]
    [InlineData("a-.example")]
    [InlineData("a\u0001b.example")]
    public void AsciiLabelsAreSentAsWritten(string name) {
        byte[] wire = new DnsMessage(name, DnsRecordType.A, false).SerializeDnsWireFormat();
        string label = name.Split('.')[0];
        Assert.Equal(label, Encoding.ASCII.GetString(wire, 13, wire[12]));
    }

    private static string Key(Configuration configuration) =>
        DnsCacheKeyBuilder.Build(configuration, "example.com", DnsRecordType.A, false, false, false, false, false, TimeSpan.FromHours(1), false);

    private static async Task<DnsResponse[]> Run(ResolveDnsRequest request, bool streamed) {
        if (!streamed) return await ClientX.QueryDns(request);
        var responses = new List<DnsResponse>();
        await foreach (DnsResponse response in ClientX.QueryDnsStreaming(request)) responses.Add(response);
        return responses.ToArray();
    }

    private static DnsResponse Response(string name, DnsRecordType type, DnsResponseCode status) => new() {
        Status = status, Questions = new[] { new DnsQuestion { Name = name, OriginalName = name, Type = type } }
    };

    private static byte[] Answer(byte[] query) {
        int end = 12;
        while (query[end] != 0) end += query[end] + 1;
        end += 5;
        byte[] header = query.Take(end).ToArray();
        header[2] = 0x81; header[3] = 0x80; header[7] = 1;
        header[8] = header[9] = header[10] = header[11] = 0;
        return header.Concat(new byte[] { 0xc0, 0x0c, 0, 1, 0, 1, 0, 0, 0, 60, 0, 4, 192, 0, 2, 1 }).ToArray();
    }

    private static async Task<byte[]> ReadFrameAsync(NetworkStream stream) {
        byte[] length = await ReadAsync(stream, 2);
        return await ReadAsync(stream, length[0] << 8 | length[1]);
    }

    private static Task WriteFrameAsync(NetworkStream stream, byte[] message) =>
        stream.WriteAsync(new[] { (byte)(message.Length >> 8), (byte)message.Length }.Concat(message).ToArray(), 0, message.Length + 2);

    private static async Task<byte[]> ReadAsync(NetworkStream stream, int count) {
        var bytes = new byte[count];
        for (int offset = 0; offset < count;) {
            int read = await stream.ReadAsync(bytes, offset, count - offset);
            if (read == 0) throw new InvalidOperationException("The connection closed early.");
            offset += read;
        }
        return bytes;
    }

    private sealed class CaptureHandler : HttpMessageHandler {
        internal string Sent { get; private set; } = string.Empty;

        protected override async Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken cancellationToken) {
            Sent = request.RequestUri!.AbsoluteUri + (request.Content == null ? string.Empty : await request.Content.ReadAsStringAsync());
            return new HttpResponseMessage(HttpStatusCode.OK) { Content = new StringContent("{\"Status\":0}", Encoding.UTF8, "application/dns-json") };
        }
    }

    /// <summary>
    /// Windows reserves whole blocks of ports for one protocol, so a port that is free for UDP can be refused for TCP.
    /// It also hands out ports in order, so the next one is often in the same block. Random ports avoid that.
    /// </summary>
    private static (Server Udp, TcpListener Tcp) ListenOnOnePort(Action<byte[], Action<byte[]>> reply) {
        var random = new Random();
        for (int attempt = 1; ; attempt++) {
            int port = random.Next(20000, 48000);
            var tcp = new TcpListener(IPAddress.Loopback, port);
            try {
                tcp.Start();
                return (new Server(reply, port: port), tcp);
            } catch (SocketException) when (attempt < 20) {
                tcp.Stop();
            }
        }
    }

    private sealed class Server : IDisposable {
        private readonly UdpClient _socket;

        internal Server(Action<byte[], Action<byte[]>> reply, IPAddress? address = null, int port = 0) {
            address ??= IPAddress.Loopback;
            _socket = TestUtilities.KeepReceiving(new UdpClient(new IPEndPoint(address, port)));
            _ = Task.Run(async () => {
                try {
                    while (true) {
                        UdpReceiveResult packet = await _socket.ReceiveAsync();
                        reply(packet.Buffer, bytes => _socket.Send(bytes, bytes.Length, packet.RemoteEndPoint));
                    }
                } catch (Exception ex) when (ex is ObjectDisposedException or SocketException) {
                    // The test ended.
                }
            });
        }

        internal int Port => ((IPEndPoint)_socket.Client.LocalEndPoint!).Port;

        internal ClientX CreateClient(int timeout) {
            var client = new ClientX("127.0.0.1", DnsRequestFormat.DnsOverUDP, timeOutMilliseconds: timeout);
            client.EndpointConfiguration.Port = Port;
            return client;
        }

        public void Dispose() => _socket.Dispose();
    }
}
