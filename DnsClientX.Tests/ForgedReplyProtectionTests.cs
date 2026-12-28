using System;
using System.Collections.Generic;
using System.Linq;
using System.Net;
using System.Net.Http;
using System.Net.Sockets;
using System.Text;
using System.Reflection;
using System.Threading;
using System.Threading.Tasks;
using Xunit;

namespace DnsClientX.Tests;

/// <summary>DNS cookies, random query-name case, the EDNS size and padding, and the servers that cannot handle them.</summary>
[Collection("NoParallel")]
public class ForgedReplyProtectionTests {
    // Enough letters that a random case never equals the requested one by chance.
    private const string Name = "forged-reply-protection.abcdefghijklmnopqrstuvwxyz.example";
    private const byte Forged = 66;
    private const byte Genuine = 1;
    private static readonly byte[] ServerCookie = Enumerable.Range(1, 16).Select(value => (byte)value).ToArray();

    /// <summary>The server part of a cookie is returned on the next lookup, also by another client.</summary>
    [Fact]
    public async Task ServerCookieIsRememberedBetweenClients() {
        using var server = new Server((query, send) => send(Reply(query, cookie: ClientPart(query).Concat(ServerCookie).ToArray())));
        await AssertGenuine(server);
        await AssertGenuine(server);
        byte[][] cookies = server.Received.Select(query => Cookie(query)!).ToArray();
        Assert.Equal(8, cookies[0].Length);
        Assert.Equal(cookies[0].Concat(ServerCookie), cookies[1]);
    }

    /// <summary>A reply with a different client cookie is ignored, and the genuine one behind it is used.</summary>
    [Theory]
    [InlineData(8)]
    [InlineData(24)]
    [InlineData(9)]
    public async Task ReplyWithAnotherClientCookieIsRejected(int length) {
        using var server = new Server((query, send) => {
            byte[] wrong = ClientPart(query).Concat(ServerCookie).Take(length).ToArray();
            if (length != 9) {
                wrong[7] ^= 1; // Nine bytes are not a valid cookie at all.
            }
            send(Reply(query, Forged, wrong));
            send(Reply(query, cookie: ClientPart(query)));
        });
        await AssertGenuine(server);
        Assert.Single(server.Received);
    }

    /// <summary>Once a server uses cookies, a reply without one does not replace the genuine reply.</summary>
    [Fact]
    public async Task MissingCookieIsNotTrustedFromAServerThatUsesThem() {
        int lookups = 0;
        using var server = new Server((query, send) => {
            if (Interlocked.Increment(ref lookups) > 1) {
                send(Reply(query, Forged));
            }
            send(Reply(query, cookie: ClientPart(query).Concat(ServerCookie).ToArray()));
        });
        await AssertGenuine(server);
        await AssertGenuine(server);
        Assert.Equal(2, server.Received.Count);
    }

    /// <summary>A server that stops using cookies is asked once more, and then works without the extra query.</summary>
    [Fact]
    public async Task ServerMayStopUsingCookies() {
        int lookups = 0;
        using var server = new Server((query, send) => send(Interlocked.Increment(ref lookups) == 1
            ? Reply(query, cookie: ClientPart(query).Concat(ServerCookie).ToArray()) : Reply(query)));
        await AssertGenuine(server);
        await AssertGenuine(server);
        Assert.Equal(3, server.Received.Count);
        await AssertGenuine(server);
        Assert.Equal(4, server.Received.Count);
    }

    /// <summary>When a server that used cookies goes silent, the retry starts over and finds out that they are dropped.</summary>
    [Fact]
    public async Task ServerThatStartsDroppingCookiesStillAnswers() {
        int lookups = 0;
        using var server = new Server((query, send) => {
            if (Interlocked.Increment(ref lookups) == 1) {
                send(Reply(query, cookie: ClientPart(query).Concat(ServerCookie).ToArray()));
            } else if (!HasOpt(query)) {
                send(Reply(query));
            }
        });
        await AssertGenuine(server);
        using ClientX client = server.CreateClient(600);
        AssertGenuine(await client.Resolve(Name, DnsRecordType.A, retryDelayMs: 1));
        Assert.Equal(new int?[] { 8, 24, 8, null }, server.Received.Select(query => Cookie(query)?.Length));
    }

    /// <summary>BADCOOKIE is answered with the cookie that came with it.</summary>
    [Fact]
    public async Task BadCookieIsRetriedWithTheNewCookie() {
        using var server = new Server((query, send) => {
            byte[] full = ClientPart(query).Concat(ServerCookie).ToArray();
            send(Cookie(query)!.SequenceEqual(full) ? Reply(query, cookie: full) : Reply(query, Forged, full, responseCode: 23));
        });
        await AssertGenuine(server);
        Assert.Equal(2, server.Received.Count);
        Assert.NotEqual(server.Received[0].Take(2), server.Received[1].Take(2));
    }

    /// <summary>A server that keeps answering BADCOOKIE is asked over TCP, or reported when TCP is not allowed.</summary>
    [Theory]
    [InlineData(true, false)]
    [InlineData(true, true)] // Another lookup turns cookies off before the retry.
    [InlineData(false, false)]
    public async Task RepeatedBadCookieMovesToTcp(bool useTcpFallback, bool cookiesTurnedOff) {
        TcpListener tcp = ListenOnPortFreeForUdp();
        try {
            int port = ((IPEndPoint)tcp.LocalEndpoint).Port;
            using var server = new Server((query, send) => {
                byte[]? cookie = Cookie(query);
                if (cookiesTurnedOff && cookie != null) {
                    DnsUdpServerState state = DnsUdpServerState.Get(IPAddress.Loopback, IPAddress.Loopback, port);
                    state.StopCookies(state.GetCookie()!);
                }
                send(Reply(query, Forged, (cookie ?? new byte[8]).Take(8).Concat(ServerCookie).ToArray(), 23));
            }, port);
            Task serving = useTcpFallback ? ServeOneTcpQuery(tcp) : Task.CompletedTask;
            using ClientX client = server.CreateClient();
            client.EndpointConfiguration.UseTcpFallback = useTcpFallback;
            DnsResponse response = await client.Resolve(Name, DnsRecordType.A, retryOnTransient: false);
            Assert.Equal(new[] { true, !cookiesTurnedOff }, server.Received.Select(query => Cookie(query) != null));
            if (useTcpFallback) {
                AssertGenuine(response);
                Assert.Equal(Transport.Tcp, response.UsedTransport);
            } else {
                Assert.Equal(DnsResponseCode.BadCookie, response.Status);
            }
            await serving;
        } finally {
            tcp.Stop();
        }
    }

    /// <summary>A server that rejects EDNS is asked without it, and the next lookup starts without it.</summary>
    [Theory]
    [InlineData(1)]
    [InlineData(4)]
    public async Task ServerWithoutEdnsStillAnswers(int responseCode) {
        using var server = new Server((query, send) => send(HasOpt(query) ? Reply(query, Forged, responseCode: responseCode) : Reply(query)));
        await AssertGenuine(server);
        await AssertGenuine(server);
        Assert.Equal(new[] { true, false, false }, server.Received.Select(HasOpt));
    }

    /// <summary>When queries with EDNS disappear, the repeated query has none. After two of them, cookies are left out.</summary>
    [Theory]
    [InlineData(1000)]
    [InlineData(600)]
    public async Task ServerThatDropsEdnsStillAnswers(int timeout) {
        using var server = new Server((query, send) => {
            if (!HasOpt(query)) {
                send(Reply(query));
            }
        });
        for (int lookup = 0; lookup < 3; lookup++) {
            await AssertGenuine(server, timeout);
        }
        Assert.Equal(new[] { true, false, true, false, false }, server.Received.Select(HasOpt));
    }

    /// <summary>A reply that spells the name differently does not replace the genuine reply.</summary>
    [Fact]
    public async Task ReplyWithAnotherNameCaseIsNotTrusted() {
        using var server = new Server((query, send) => {
            send(Reply(WithRequestedCase(query), Forged));
            send(Reply(query));
        });
        await AssertGenuine(server);
        Assert.Single(server.Received);
        Assert.NotEqual(Name, QueryName(server.Received[0]));
        Assert.Equal(Name, QueryName(server.Received[0]), ignoreCase: true);
    }

    /// <summary>A server that does not keep the case is asked again with the requested name, and then without the extra query.</summary>
    [Fact]
    public async Task ServerThatChangesTheNameCaseStillAnswers() {
        using var server = new Server((query, send) => send(Reply(WithRequestedCase(query))));
        await AssertGenuine(server);
        Assert.Equal(2, server.Received.Count);
        await AssertGenuine(server);
        Assert.Equal(3, server.Received.Count);
        Assert.Equal(new[] { false, false, true }, server.Received.Select(query => QueryName(query) == Name));
    }

    /// <summary>A forged reply that came alone does not weaken later lookups, because the second query does not confirm it.</summary>
    [Fact]
    public async Task UnconfirmedReplyDoesNotTurnProtectionsOff() {
        int queries = 0;
        using var server = new Server((query, send) => {
            int number = Interlocked.Increment(ref queries);
            if (number is 2 or 4) {
                send(Reply(WithRequestedCase(query), Forged));
            }
            if (number != 2) {
                send(Reply(query, cookie: ClientPart(query).Concat(ServerCookie).ToArray()));
            }
        });
        for (int lookup = 0; lookup < 3; lookup++) {
            await AssertGenuine(server);
        }
        Assert.Equal(4, server.Received.Count);
        Assert.All(server.Received, query => Assert.NotEqual(Name, QueryName(query)));
    }

    /// <summary>An incomplete reply does not show that the server stopped using cookies or keeping the name case.</summary>
    [Theory]
    [InlineData(0, false)]
    [InlineData(1, false)] // Claims to have a question.
    [InlineData(1, true)] // Has the question, but not the answer it claims to have.
    public async Task IncompleteReplyDoesNotTurnProtectionsOff(byte questionCount, bool hasQuestion) {
        int queries = 0;
        using var server = new Server((query, send) => {
            int number = Interlocked.Increment(ref queries);
            if (number is 2 or 3) {
                send(IncompleteError(query, questionCount, hasQuestion));
                return;
            }
            if (number == 4) {
                send(Reply(query, Forged));
            }
            send(Reply(query, cookie: ClientPart(query).Concat(ServerCookie).ToArray()));
        });
        await AssertGenuine(server);
        // A long timeout, because a repeated query would shift the numbers.
        using (ClientX client = server.CreateClient(20000)) {
            Assert.Equal(DnsResponseCode.ServerFailure, (await client.Resolve(Name, DnsRecordType.A, retryOnTransient: false)).Status);
        }
        Assert.Equal(3, server.Received.Count);
        await AssertGenuine(server);
        Assert.Equal(4, server.Received.Count);
        Assert.All(server.Received, query => Assert.NotEqual(Name, QueryName(query)));
    }

    /// <summary>An incomplete reply to the repeated query does not show that the server drops queries with cookies.</summary>
    [Theory]
    [InlineData(0, false)]
    [InlineData(1, false)]
    [InlineData(1, true)]
    public async Task IncompleteReplyToRepeatedQueryDoesNotTurnCookiesOff(byte questionCount, bool hasQuestion) {
        using var server = new Server((query, send) => {
            if (!HasOpt(query)) {
                send(IncompleteError(query, questionCount, hasQuestion));
            }
        });
        for (int lookup = 0; lookup < 3; lookup++) {
            using ClientX client = server.CreateClient(600);
            Assert.Equal(DnsResponseCode.ServerFailure, (await client.Resolve(Name, DnsRecordType.A, retryOnTransient: false)).Status);
        }
        // Every new query still starts with a cookie. Only its repetition has none.
        Assert.True(server.Received.Count >= 6);
        Assert.Equal(server.Received.Select((_, index) => index % 2 == 0), server.Received.Select(HasOpt));
    }

    /// <summary>An error reply turns cookies off only when the query without one gets an answer.</summary>
    [Fact]
    public async Task UnconfirmedErrorDoesNotTurnCookiesOff() {
        int queries = 0;
        using var server = new Server((query, send) => {
            int number = Interlocked.Increment(ref queries);
            if (number == 1) {
                send(Reply(query, Forged, responseCode: 1));
            }
            if (number == 3) {
                send(Reply(query));
            }
        });
        using (ClientX client = server.CreateClient(600)) {
            Assert.Equal(DnsQueryErrorCode.Timeout, (await client.Resolve(Name, DnsRecordType.A, retryOnTransient: false)).ErrorCode);
        }
        await AssertGenuine(server);
        Assert.Equal(new[] { true, false, true }, server.Received.Select(HasOpt));
    }

    /// <summary>What happened to queries from before a server cookie arrived says nothing about a server that sends them.</summary>
    [Fact]
    public void OlderEvidenceKeepsTheServerCookie() {
        var state = new DnsUdpServerState();
        DnsUdpCookie sent = state.GetCookie()!;
        state.LearnCookie(sent, sent.Client.Concat(ServerCookie).ToArray());
        state.CookieGotNoReply(sent);
        state.CookieGotNoReply(sent);
        state.StopCookies(sent);
        state.MakeCookieOptional(sent);
        Assert.Equal(ServerCookie, state.GetCookie()?.Server);
        Assert.True(state.GetCookie()?.Expected);
    }

    /// <summary>A rejected cookie says nothing about the client cookie that has replaced it since.</summary>
    [Fact]
    public void RejectionOfAnOldClientCookieKeepsTheNewOne() {
        var state = new DnsUdpServerState();
        DnsUdpCookie current = state.GetCookie()!;
        state.StopCookies(new DnsUdpCookie(new byte[8], null, false));
        Assert.Same(current.Client, state.GetCookie()?.Client);
        state.StopCookies(current);
        Assert.Null(state.GetCookie());
    }

    /// <summary>A query that has no room for a cookie is sent without one.</summary>
    [Fact]
    public async Task CookieIsLeftOutWhenItDoesNotFit() {
        if (System.Runtime.InteropServices.RuntimeInformation.IsOSPlatform(System.Runtime.InteropServices.OSPlatform.OSX)) {
            return; // Datagrams are limited to 9216 bytes there.
        }
        using var server = new Server((query, send) => send(Reply(query)));
        using ClientX client = server.CreateClient();
        var filler = new FillerOption();
        client.EndpointConfiguration.EdnsOptions = new EdnsOptions();
        client.EndpointConfiguration.EdnsOptions.Options.Add(filler);
        filler.Length = 65500 - DnsWireQueryBuilder.BuildQuery(Name, DnsRecordType.A, false, client.EndpointConfiguration).SerializeDnsWireFormat().Length;
        AssertGenuine(await client.Resolve(Name, DnsRecordType.A, retryOnTransient: false));
        Assert.Equal(65500, Assert.Single(server.Received).Length);
    }

    /// <summary>Cookies also work for names with many labels.</summary>
    [Fact]
    public async Task ManyLabelsKeepTheCookie() {
        string name = string.Join(".", Enumerable.Repeat("a", 127));
        using var server = new Server((query, send) => {
            byte[] full = ClientPart(query).Concat(ServerCookie).ToArray();
            send(Cookie(query)!.SequenceEqual(full) ? Reply(query, cookie: full) : Reply(query, Forged, full, responseCode: 23));
        });
        using ClientX client = server.CreateClient();
        Assert.Equal(DnsResponseCode.NoError, (await client.Resolve(name, DnsRecordType.A, retryOnTransient: false)).Status);
        Assert.Equal(2, server.Received.Count);
    }

    /// <summary>A cookie counts only in an OPT record that belongs to the root name.</summary>
    [Fact]
    public void CookieNeedsAValidOptRecord() {
        byte[] reply = Reply(new DnsMessage(Name, DnsRecordType.A, false).SerializeDnsWireFormat(), cookie: ServerCookie);
        int owner = reply.Length - ServerCookie.Length - 15;
        Assert.Equal(ServerCookie, Cookie(reply));
        Assert.Null(Cookie(reply.Take(owner).Concat(new byte[] { 0xc0, 0x0c }).Concat(reply.Skip(owner + 1)).ToArray()));
    }

    /// <summary>Invalid options are reported to the caller instead of becoming a failed lookup.</summary>
    [Fact]
    public async Task InvalidOptionIsReportedBeforeTheLookup() {
        var configuration = new Configuration("127.0.0.1", DnsRequestFormat.DnsOverUDP) {
            EdnsOptions = new EdnsOptions { Subnet = new EdnsClientSubnetOption("invalid") }
        };
        await Assert.ThrowsAsync<ArgumentException>(() => DnsWireResolveUdp.ResolveWireFormatUdp("127.0.0.1", 1, Name,
            DnsRecordType.A, false, false, false, configuration, 1, default));
    }

    /// <summary>The response shows the requested spelling, also where the server writes out some or all labels.</summary>
    [Theory]
    [InlineData(0)]
    [InlineData(1)]
    [InlineData(2)]
    [InlineData(3)]
    public async Task ResponseKeepsTheRequestedSpelling(int writtenLabels) {
        const string name = "Forged-Reply.AbcdefghijklmnopqrstuvwxyZ.example";
        using var server = new Server((query, send) => send(Reply(query, writtenLabels: writtenLabels)));
        using ClientX client = server.CreateClient();
        DnsResponse response = await client.Resolve(name, DnsRecordType.A, retryOnTransient: false);
        Assert.NotEqual(name, QueryName(server.Received[0]));
        Assert.Equal(name, Assert.Single(response.Questions).Name.TrimEnd('.'));
        Assert.Equal(name, Assert.Single(response.Answers).Name.TrimEnd('.'));
    }

    /// <summary>The settings turn both protections off, and a cookie from the caller is sent as given.</summary>
    [Fact]
    public async Task ProtectionsCanBeTurnedOff() {
        byte[] cookie = Enumerable.Repeat((byte)7, 8).ToArray();
        using var server = new Server((query, send) => send(Reply(query)));
        using ClientX client = server.CreateClient();
        client.EndpointConfiguration.RandomizeQueryNameCase = false;
        client.EndpointConfiguration.EdnsOptions = new EdnsOptions { Cookie = cookie };
        AssertGenuine(await client.Resolve(Name, DnsRecordType.A, retryOnTransient: false));
        client.EndpointConfiguration.EdnsOptions = new EdnsOptions { EnableEdns = false };
        AssertGenuine(await client.Resolve(Name, DnsRecordType.A, retryOnTransient: false));
        client.EndpointConfiguration.EdnsOptions = null;
        client.EndpointConfiguration.UseDnsCookies = false;
        AssertGenuine(await client.Resolve(Name, DnsRecordType.A, retryOnTransient: false));
        Assert.All(server.Received, query => Assert.Equal(Name, QueryName(query)));
        Assert.Equal(cookie, Cookie(server.Received[0]));
        Assert.Equal(new[] { true, false, false }, server.Received.Select(HasOpt));
    }

    /// <summary>Direct probes send the caller's message byte for byte, also to a server that is known to use cookies.</summary>
    [Fact]
    public async Task DirectProbeIsSentAsGiven() {
        using var server = new Server((query, send) => send(Reply(query,
            cookie: Cookie(query) == null ? null : ClientPart(query).Concat(ServerCookie).ToArray())));
        await AssertGenuine(server);
        foreach (DnsMessageOptions options in new[] { new DnsMessageOptions(), new DnsMessageOptions(EnableEdns: true, UdpBufferSize: 4096) }) {
            var probe = new DnsMessage(Name, DnsRecordType.A, options);
            DnsWireQueryResult result = await DnsWireQueryClient.QueryUdpAsync("127.0.0.1", server.Port, probe);
            Assert.Equal(probe.SerializeDnsWireFormat(), server.Received.Last());
            Assert.Equal(server.Received.Last(), result.QueryMessage);
        }
        Assert.Equal(3, server.Received.Count);
    }

    /// <summary>A cached answer is found whatever case was sent, but not by a client with other protections.</summary>
    [Fact]
    public async Task CacheIgnoresTheRandomCase() {
        using var server = new Server((query, send) => send(Reply(query, cookie: Cookie(query) == null ? null : ClientPart(query))));
        for (int lookup = 0; lookup < 3; lookup++) {
            using var client = new ClientX("127.0.0.1", DnsRequestFormat.DnsOverUDP, timeOutMilliseconds: 5000, enableCache: true);
            client.EndpointConfiguration.Port = server.Port;
            client.EndpointConfiguration.RandomizeQueryNameCase = lookup < 2;
            DnsResponse response = await client.Resolve(Name, DnsRecordType.A, retryOnTransient: false);
            AssertGenuine(response);
            Assert.Equal(lookup == 1 ? DnsResponseSource.Cache : DnsResponseSource.Network, response.ResponseSource);
        }
        Assert.Equal(2, server.Received.Count);
    }

    /// <summary>Queries announce 1232 bytes unless the caller chooses another size.</summary>
    [Fact]
    public async Task EdnsSizeAvoidsFragmentation() {
        using var server = new Server((query, send) => send(Reply(query)));
        await AssertGenuine(server);
        byte[][] queries = {
            server.Received[0],
            new DnsMessage(Name, DnsRecordType.A, new DnsMessageOptions(EnableEdns: true)).SerializeDnsWireFormat(),
            DnsWireQueryBuilder.BuildQuery(Name, DnsRecordType.A, false, new Configuration("192.0.2.1", DnsRequestFormat.DnsOverUDP) {
                EdnsOptions = new EdnsOptions()
            }).SerializeDnsWireFormat()
        };
        foreach (byte[] query in queries) {
            Assert.True(DnsWireMessageParser.TryParseEdns(query, out DnsWireEdnsInfo edns));
            Assert.Equal(1232, edns.UdpPayloadSize);
        }
    }

    /// <summary>DNS over HTTPS queries fill 128-byte blocks. Padding gives nothing without encryption, so http has none.</summary>
    [Theory]
    [InlineData("https", true)]
    [InlineData("http", false)]
    public async Task HttpsQueriesArePadded(string scheme, bool padded) {
        var handler = new CaptureHandler();
        using var http = new HttpClient(handler) { BaseAddress = new Uri(scheme + "://resolver.example/dns-query") };
        foreach (string name in new[] { "a.example", Name }) {
            foreach (bool dnsSec in new[] { false, true }) {
                var configuration = new Configuration(http.BaseAddress, DnsRequestFormat.DnsOverHttpsPOST);
                await http.ResolveWireFormatPost(name, DnsRecordType.A, dnsSec, false, false, configuration, default);
                await http.ResolveWireFormatGet(name, DnsRecordType.A, dnsSec, false, false, configuration, default);
            }
        }
        Assert.Equal(8, handler.Queries.Count);
        Assert.All(handler.Queries, query => Assert.Equal(padded, HasPadding(query)));
        if (padded) {
            Assert.All(handler.Queries, query => Assert.Equal(0, query.Length % 128));
        }
    }

    /// <summary>Padding can be turned off, and padding from the caller is kept.</summary>
    [Fact]
    public void AutomaticPaddingFollowsTheConfiguration() {
        var configuration = new Configuration("192.0.2.1", DnsRequestFormat.DnsOverTLS) { EdnsOptions = new EdnsOptions { PaddingLength = 5 } };
        Assert.Equal(5, Option(Build(), 12)!.Length);
        configuration.EdnsOptions = new EdnsOptions { EnableEdns = false };
        Assert.False(HasOpt(Build()));
        configuration.EdnsOptions = null;
        Assert.True(HasPadding(Build()));
        configuration.EdnsOptions = new EdnsOptions();
        var filler = new FillerOption();
        configuration.EdnsOptions.Options.Add(filler);
        configuration.PadEncryptedQueries = false;
        filler.Length = 65504 - Build().Length;
        configuration.PadEncryptedQueries = true;
        Assert.Equal(65504, Build().Length); // Padding would need 65536 bytes, more than a DNS message can have.
        configuration.EdnsOptions = null;
        configuration.PadEncryptedQueries = false;
        Assert.False(HasOpt(Build()));

        byte[] Build() => DnsWireQueryBuilder.BuildEncryptedQuery(Name, DnsRecordType.A, false, configuration, false).SerializeDnsWireFormat();
    }

    /// <summary>UDP and TCP queries are never padded on their own.</summary>
    [Fact]
    public async Task ClearTextQueriesAreNotPadded() {
        using var server = new Server((query, send) => send(Reply(query)));
        await AssertGenuine(server);
        var tcp = new TcpListener(IPAddress.Loopback, 0);
        tcp.Start();
        try {
            Task<byte[]> serving = ServeOneTcpQuery(tcp);
            using var client = new ClientX("127.0.0.1", DnsRequestFormat.DnsOverTCP, timeOutMilliseconds: 5000);
            client.EndpointConfiguration.Port = ((IPEndPoint)tcp.LocalEndpoint).Port;
            AssertGenuine(await client.Resolve(Name, DnsRecordType.A, retryOnTransient: false));
            Assert.False(HasPadding(server.Received[0]));
            Assert.False(HasOpt(await serving));
        } finally {
            tcp.Stop();
        }
    }

    /// <summary>Response codes have the numbers that servers send.</summary>
    [Fact]
    public void ExtendedResponseCodesMatchTheRegistry() {
        Assert.Equal(new[] { 16, 17, 18, 19, 20, 21, 22, 23 }, new[] {
            DnsResponseCode.BadSignature, DnsResponseCode.BadKey, DnsResponseCode.BadTime, DnsResponseCode.BadMode, DnsResponseCode.BadName,
            DnsResponseCode.BadAlgorithm, DnsResponseCode.BadTruncation, DnsResponseCode.BadCookie
        }.Select(code => (int)code));
        Assert.Equal("BadVersion", ((DnsResponseCode)16).ToString());
    }

    private static async Task AssertGenuine(Server server, int timeout = 5000) {
        using ClientX client = server.CreateClient(timeout);
        AssertGenuine(await client.Resolve(Name, DnsRecordType.A, retryOnTransient: false));
    }

    private static void AssertGenuine(DnsResponse response) {
        Assert.Equal(DnsResponseCode.NoError, response.Status);
        DnsAnswer answer = Assert.Single(response.Answers);
        Assert.Equal("192.0.2." + Genuine, answer.Data);
        Assert.Equal(Name, answer.Name.TrimEnd('.'));
    }

    private static int QuestionEnd(byte[] query) {
        int end = 12;
        while (query[end] != 0) {
            end += query[end] + 1;
        }
        return end + 5;
    }

    private static string QueryName(byte[] query) {
        Assert.True(DnsWireMessageParser.TryParseQuestion(query, 0, out DnsWireQuestionInfo question));
        return question.Name;
    }

    private static byte[] WithRequestedCase(byte[] query) {
        byte[] copy = (byte[])query.Clone();
        byte[] name = new DnsMessage(Name, DnsRecordType.A, false).SerializeDnsWireFormat();
        Buffer.BlockCopy(name, 12, copy, 12, QuestionEnd(name) - 12);
        return copy;
    }

    private static byte[]? Option(byte[] query, ushort code) =>
        DnsWireMessageParser.TryReadEdnsOption(query, code, out byte[]? value) ? value : null;

    private static byte[]? Cookie(byte[] query) => Option(query, 10);

    private static byte[] ClientPart(byte[] query) => Cookie(query)!.Take(8).ToArray();

    private static bool HasPadding(byte[] query) => Option(query, 12) != null;

    private static bool HasOpt(byte[] query) => query[11] != 0;

    // SERVFAIL. With a question it also claims to have an answer, which is missing.
    private static byte[] IncompleteError(byte[] query, byte questionCount, bool hasQuestion) {
        var header = new byte[] { query[0], query[1], 0x81, 0x82, 0, questionCount, 0, (byte)(hasQuestion ? 1 : 0), 0, 0, 0, 0 };
        return hasQuestion ? header.Concat(WithRequestedCase(query).Take(QuestionEnd(query)).Skip(12)).ToArray() : header;
    }

    private static byte[] Reply(byte[] query, byte address = Genuine, byte[]? cookie = null, int responseCode = 0, int writtenLabels = 0) {
        int end = QuestionEnd(query);
        var reply = new List<byte>(query.Take(end));
        reply[2] = 0x81;
        reply[3] = (byte)(0x80 | (responseCode & 0x0F));
        reply[7] = (byte)(responseCode == 0 ? 1 : 0);
        reply[11] = (byte)(cookie == null ? 0 : 1);
        if (responseCode == 0) {
            int rest = 12;
            for (int label = 0; label < writtenLabels; label++) {
                rest += query[rest] + 1;
            }
            reply.AddRange(query.Skip(12).Take(rest - 12));
            reply.AddRange(query[rest] == 0 ? new byte[] { 0 } : new byte[] { 0xc0, (byte)rest });
            reply.AddRange(new byte[] { 0, 1, 0, 1, 0, 0, 0, 60, 0, 4, 192, 0, 2, address });
        }
        if (cookie != null) {
            reply.AddRange(new byte[] { 0, 0, 41, 4, 208, (byte)(responseCode >> 4), 0, 0, 0, 0, (byte)(cookie.Length + 4), 0, 10, 0, (byte)cookie.Length });
            reply.AddRange(cookie);
        }
        return reply.ToArray();
    }

    private static async Task<byte[]> ServeOneTcpQuery(TcpListener listener) {
        using TcpClient peer = await listener.AcceptTcpClientAsync();
        NetworkStream stream = peer.GetStream();
        var length = new byte[2];
        await DnsWire.ReadExactAsync(stream, length, 0, 2, default);
        var query = new byte[length[0] << 8 | length[1]];
        await DnsWire.ReadExactAsync(stream, query, 0, query.Length, default);
        byte[] reply = Reply(query);
        byte[] frame = new[] { (byte)(reply.Length >> 8), (byte)reply.Length }.Concat(reply).ToArray();
        await stream.WriteAsync(frame, 0, frame.Length);
        return query;
    }

    private sealed class FillerOption : EdnsOption {
        internal FillerOption() : base(65001) { }
        internal int Length { get; set; }
        protected override byte[] GetData() => new byte[Length];
    }

    private sealed class CaptureHandler : HttpMessageHandler {
        internal List<byte[]> Queries { get; } = new();

        protected override async Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken cancellationToken) {
            byte[] query = request.Content != null
                ? await request.Content.ReadAsByteArrayAsync()
                : FromBase64Url(request.RequestUri!.Query.Split('=')[1]);
            Queries.Add(query);
            var content = new ByteArrayContent(Reply(query));
            content.Headers.ContentType = new System.Net.Http.Headers.MediaTypeHeaderValue("application/dns-message");
            return new HttpResponseMessage(HttpStatusCode.OK) { Content = content, RequestMessage = request };
        }

        private static byte[] FromBase64Url(string value) {
            string text = value.Replace('-', '+').Replace('_', '/');
            return Convert.FromBase64String(text.PadRight((text.Length + 3) / 4 * 4, '='));
        }
    }

    private static TcpListener ListenOnPortFreeForUdp() {
        // Windows reserves whole ranges of neighboring ports, which the system would try one after the other.
        var random = new Random(Guid.NewGuid().GetHashCode());
        for (int attempt = 1; ; attempt++) {
            var listener = new TcpListener(IPAddress.Loopback, random.Next(20000, 60000));
            try {
                listener.Start();
                new UdpClient((IPEndPoint)listener.LocalEndpoint).Dispose();
                return listener;
            } catch (SocketException) when (attempt < 100) {
                listener.Stop();
            }
        }
    }

    private sealed class Server : IDisposable {
        private readonly UdpClient _socket;
        private readonly int _port;
        private readonly List<byte[]> _received = new();

        internal Server(Action<byte[], Action<byte[]>> reply, int port = 0) {
            _socket = TestUtilities.KeepReceiving(new UdpClient(new IPEndPoint(IPAddress.Loopback, port)));
            _port = ((IPEndPoint)_socket.Client.LocalEndPoint!).Port;
            ForgetServer();
            _ = Task.Run(async () => {
                try {
                    while (true) {
                        UdpReceiveResult packet = await _socket.ReceiveAsync();
                        lock (_received) {
                            _received.Add(packet.Buffer);
                        }
                        reply(packet.Buffer, bytes => _socket.Send(bytes, bytes.Length, packet.RemoteEndPoint));
                    }
                } catch (Exception ex) when (ex is ObjectDisposedException or SocketException) {
                    // The test ended.
                }
            });
        }

        internal List<byte[]> Received { get { lock (_received) return _received.ToList(); } }

        internal int Port => _port;

        internal ClientX CreateClient(int timeout = 5000) {
            var client = new ClientX("127.0.0.1", DnsRequestFormat.DnsOverUDP, timeOutMilliseconds: timeout);
            client.EndpointConfiguration.Port = Port;
            return client;
        }

        public void Dispose() {
            _socket.Dispose();
            ForgetServer();
        }

        /// <summary>The system can give the port of an earlier test server to this one, which has not been asked before.</summary>
        private void ForgetServer() {
            var servers = (Dictionary<(IPAddress Local, IPAddress Server, int Port), DnsUdpServerState>)typeof(DnsUdpServerState)
                .GetField("Servers", BindingFlags.NonPublic | BindingFlags.Static)!.GetValue(null)!;
            lock (servers) {
                foreach (var key in servers.Keys.Where(key => key.Port == _port).ToArray()) {
                    servers.Remove(key);
                }
            }
        }
    }
}
