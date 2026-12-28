using System;
using System.Collections.Generic;
using System.Diagnostics;
using System.Linq;
using System.Net;
using System.Net.Http;
using System.Net.Sockets;
using System.Reflection;
using System.Threading;
using System.Threading.Tasks;
using Xunit;

namespace DnsClientX.Tests;

/// <summary>Covers expired answers during an outage and cached answers that are refreshed early.</summary>
[Collection("NoParallel")]
public class StaleCacheTests {
    private const int Silent = -1;
    private const int ServerFailureUnreachable = -2;
    private const int ServerFailureBogus = -3;
    private const int NameErrorWithSoa = -4;

    /// <summary>Without the option an expired answer is never returned, also when another client kept it.</summary>
    [Fact]
    public async Task ExpiredAnswerIsNotUsedByDefault() {
        using var server = new Server();
        using var keeping = CreateClient(server, staleAge: TimeSpan.FromHours(1));
        using var client = CreateClient(server);
        string name = NewName();
        await keeping.Resolve(name);
        await Task.Delay(1100);
        server.Mode = Silent;

        DnsResponse response = await client.Resolve(name, retryOnTransient: false);

        Assert.Equal(DnsQueryErrorCode.Timeout, response.ErrorCode);
        Assert.Empty(response.Answers);
        Assert.Equal(DnsResponseSource.StaleCache, (await keeping.Resolve(name, retryOnTransient: false)).ResponseSource);
    }

    /// <summary>An expired answer is used after every attempt failed, and then without waiting again.</summary>
    [Theory]
    [InlineData(Silent, false)]
    [InlineData(Silent, true)]
    [InlineData(ServerFailureUnreachable, false)]
    public async Task ExpiredAnswerIsUsedWhenNoServerCanBeReached(int mode, bool retry) {
        using var server = new Server();
        using var client = CreateClient(server, staleAge: TimeSpan.FromHours(1));
        string name = NewName();
        Assert.Equal(DnsResponseSource.Network, (await client.Resolve(name, typedRecords: true)).ResponseSource);
        await Task.Delay(1100);
        server.Mode = mode;
        int before = server.Received;

        DnsResponse response = await client.Resolve(name, typedRecords: true, retryOnTransient: retry, maxRetries: 2, retryDelayMs: 1);

        Assert.Equal(DnsResponseSource.StaleCache, response.ResponseSource);
        Assert.True(response.ServedFromCache);
        Assert.Equal(DnsResponseCode.NoError, response.Status);
        Assert.Equal(("192.0.2.1", 30), (Assert.Single(response.Answers).Data, response.Answers[0].TTL));
        Assert.IsType<ARecord>(Assert.Single(response.TypedAnswers!));
        Assert.Equal(name, Assert.Single(response.Questions).OriginalName);
        int asked = server.Received;
        Assert.True(asked > before);

        DnsResponse next = await client.Resolve(name, typedRecords: true);
        Assert.Equal(DnsResponseSource.StaleCache, next.ResponseSource);
        Assert.Equal(asked, server.Received);
    }

    /// <summary>A reply that is an answer, even a refusal, is never hidden by an expired one.</summary>
    [Theory]
    [InlineData((int)DnsResponseCode.Refused)]
    [InlineData((int)DnsResponseCode.ServerFailure)]
    [InlineData((int)DnsResponseCode.NXDomain)]
    [InlineData(ServerFailureBogus)]
    public async Task ReplyIsNotReplacedByExpiredAnswer(int status) {
        using var server = new Server();
        using var client = CreateClient(server, staleAge: TimeSpan.FromHours(1));
        string name = NewName();
        await client.Resolve(name);
        await Task.Delay(1100);
        server.Mode = status;

        DnsResponse response = await client.Resolve(name, retryOnTransient: false);

        Assert.Equal(status < 0 ? DnsResponseCode.ServerFailure : (DnsResponseCode)status, response.Status);
        Assert.NotEqual(DnsResponseSource.StaleCache, response.ResponseSource);
    }

    /// <summary>A server that answers again is used, and a later attempt that succeeds wins over the expired answer.</summary>
    [Theory]
    [InlineData(0)]
    [InlineData(1)]
    public async Task FreshAnswerWins(int silentPackets) {
        using var server = new Server();
        using var client = CreateClient(server, staleAge: TimeSpan.FromHours(1));
        string name = NewName();
        await client.Resolve(name);
        await Task.Delay(1100);
        server.DropNext(silentPackets);

        DnsResponse response = await client.Resolve(name, maxRetries: 3, retryDelayMs: 1);

        Assert.Equal(DnsResponseSource.Network, response.ResponseSource);
        Assert.Equal("192.0.2.1", Assert.Single(response.Answers).Data);
    }

    /// <summary>Both options are off by default, and a negative age is rejected.</summary>
    [Fact]
    public void OptionsAreOffByDefault() {
        using var client = new ClientX(enableCache: true);
        Assert.Equal(TimeSpan.Zero, client.MaxStaleAge);
        Assert.False(client.RefreshCacheEarly);
        Assert.Throws<ArgumentOutOfRangeException>(() => client.MaxStaleAge = TimeSpan.FromSeconds(-1));
    }

    /// <summary>An answer that becomes too old during the attempts is not used.</summary>
    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public async Task AnswerCanBecomeTooOldDuringTheAttempts(bool retry) {
        using var server = new Server();
        using var client = CreateClient(server, staleAge: TimeSpan.FromMilliseconds(retry ? 1500 : 500));
        string name = NewName();
        await client.Resolve(name);
        await Task.Delay(1100);
        server.Mode = Silent;

        DnsResponse response = await client.Resolve(name, retryOnTransient: retry, maxRetries: 2, retryDelayMs: 1);

        Assert.Equal(DnsQueryErrorCode.Timeout, response.ErrorCode);
    }

    /// <summary>An answer in frequent use is refreshed before it expires, with one query and without a slow caller.</summary>
    [Fact]
    public async Task UsedAnswerIsRefreshedBeforeItExpires() {
        using var server = new Server { Ttl = 60 };
        using var client = CreateClient(server);
        client.RefreshCacheEarly = true;
        string name = NewName();
        await client.Resolve(name);
        await LookUpTwice();
        await Task.Delay(100);
        Assert.Equal(1, server.Received);

        // Moving the entry back in time leaves seconds to spare for a slow machine.
        Age(name, 45);
        await LookUpTwice();
        Assert.Equal(1, server.Received);
        Age(name, 10);
        await LookUpTwice();
        for (int wait = 0; wait < 200 && (await client.Resolve(name)).Answers[0].TTL < 30; wait++) {
            await Task.Delay(25);
        }
        await LookUpTwice();

        Assert.InRange((await client.Resolve(name)).Answers[0].TTL, 30, 60);
        Assert.Equal(2, server.Received);

        async Task LookUpTwice() {
            Task<DnsResponse[]> lookups;
            // The caller may have suppressed the flow of its context already.
            using (ExecutionContext.SuppressFlow()) {
                lookups = Task.WhenAll(client.Resolve(name), client.Resolve(name));
            }
            Assert.All(await lookups, response => Assert.Equal(DnsResponseSource.Cache, response.ResponseSource));
        }
    }

    /// <summary>A negative answer is not kept, also when it was read from the cache before it expired.</summary>
    [Fact]
    public async Task NegativeAnswerIsNeverUsedAfterItExpires() {
        using var server = new Server { Mode = NameErrorWithSoa };
        using var client = CreateClient(server, staleAge: TimeSpan.FromHours(1));
        string name = NewName();
        await client.Resolve(name);
        Assert.Equal(DnsResponseSource.Cache, (await client.Resolve(name)).ResponseSource);
        await Task.Delay(2100);
        server.Mode = Silent;

        DnsResponse response = await client.Resolve(name, retryOnTransient: false);

        Assert.Equal((DnsQueryErrorCode.Timeout, DnsResponseCode.ServerFailure), (response.ErrorCode, response.Status));
    }

    /// <summary>A client that wants expired answers also keeps those that a client without the option stored.</summary>
    [Fact]
    public async Task AnswerOfAnotherClientIsKept() {
        using var server = new Server { Ttl = 2 };
        using var storing = CreateClient(server);
        using var keeping = CreateClient(server, staleAge: TimeSpan.FromHours(1));
        string name = NewName();
        await storing.Resolve(name);
        Assert.Equal(DnsResponseSource.Cache, (await keeping.Resolve(name)).ResponseSource);
        await Task.Delay(2100);
        server.Mode = Silent;

        Assert.Equal(DnsQueryErrorCode.Timeout, (await storing.Resolve(name, retryOnTransient: false)).ErrorCode);
        Assert.Equal(DnsResponseSource.StaleCache, (await keeping.Resolve(name, retryOnTransient: false)).ResponseSource);
    }

    /// <summary>Signatures limit how long a validated answer is kept, and entries for outages make room first.</summary>
    [Fact]
    public async Task KeptEntriesRespectSignaturesAndCapacity() {
        using var cache = new DnsResponseCache(cleanupThreshold: 2);
        var hour = TimeSpan.FromHours(1);
        DnsResponse Validated(TimeSpan signatures) => new() {
            Status = DnsResponseCode.NoError,
            DnsSecValidationStatus = DnsSecValidationStatus.Secure,
            DnsSecValidationExpiresUtc = DateTimeOffset.UtcNow + signatures
        };
        cache.Set("short", Validated(TimeSpan.FromMilliseconds(50)), TimeSpan.FromSeconds(10), staleLifetime: hour);
        cache.Set("long", Validated(hour), TimeSpan.FromMilliseconds(50), staleLifetime: hour);
        await Task.Delay(100);

        Assert.Equal(0, cache.GetStatistics().EntryCount);
        Assert.False(cache.TryGetStale("short", hour, lookupFailed: true, out _));
        Assert.False(cache.TryGetStale("long", hour, lookupFailed: false, out _));
        Assert.False(cache.TryGetStale("long", TimeSpan.FromMilliseconds(1), lookupFailed: true, out _));
        Assert.True(cache.TryGetStale("long", hour, lookupFailed: true, out _));
        Assert.False(cache.TryGetStale("long", hour, lookupFailed: false, out _));
        cache.MarkUnreachable("long");
        Assert.True(cache.TryGetStale("long", hour, lookupFailed: false, out _));
        Assert.False(cache.TryGet("long", out _));
        // A new answer that arrives before the mark is not used after it expires.
        cache.Set("long", Validated(hour), TimeSpan.FromMilliseconds(300), staleLifetime: hour);
        cache.MarkUnreachable("long");
        await Task.Delay(350);
        Assert.False(cache.TryGetStale("long", hour, lookupFailed: false, out _));

        var valid = new DnsResponse { Status = DnsResponseCode.NoError };
        cache.Set("first", valid, hour);
        cache.Set("second", valid, hour);
        Assert.False(cache.TryGetStale("long", hour, lookupFailed: true, out _));
        Assert.True(cache.TryGet("first", out _));
        Assert.True(cache.TryGet("second", out _));
    }

    /// <summary>An HTTPS lookup that cannot connect also gives the expired answer.</summary>
    [Theory]
    [InlineData(false, DnsRequestFormat.DnsOverHttps, false)]
    [InlineData(true, DnsRequestFormat.DnsOverHttps, false)]
    [InlineData(true, DnsRequestFormat.DnsOverHttps, true)]
    [InlineData(false, DnsRequestFormat.DnsOverHttpsPOST, false)]
    [InlineData(true, DnsRequestFormat.DnsOverHttpsWirePost, false)]
    [InlineData(true, DnsRequestFormat.DnsOverHttpsWirePost, true)]
    public async Task ExpiredAnswerIsUsedWhenHttpsCannotConnect(bool retry, DnsRequestFormat format, bool frameworkError) {
        // .NET Framework reports a refused connection as a WebException.
        using var handler = new FailingAfterFirstHandler(frameworkError
            ? new WebException("Unable to connect.", WebExceptionStatus.ConnectFailure)
            : new SocketException((int)SocketError.ConnectionRefused));
        using var http = new HttpClient(handler) { BaseAddress = new Uri("https://resolver.example/dns-query") };
        using var client = new ClientX(new Configuration("https://resolver.example/dns-query", format),
            enableCache: true) { MaxStaleAge = TimeSpan.FromHours(1) };
        InjectClient(client, http);
        string name = NewName();
        await client.Resolve(name);
        await Task.Delay(1100);

        DnsResponse response = await client.Resolve(name, retryOnTransient: retry, maxRetries: 2, retryDelayMs: 1);

        Assert.Equal(DnsResponseSource.StaleCache, response.ResponseSource);
        Assert.Equal("192.0.2.1", Assert.Single(response.Answers).Data);
        Assert.Equal(retry ? 3 : 2, handler.Requests);
    }

    /// <summary>Another server's expired answer is used when the first server has none, unless a server replied last.</summary>
    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public async Task EveryServerThatFailedIsConsidered(bool lastServerReplies) {
        var unused = new ScriptedTransport();
        var used = new ScriptedTransport();
        using var client = new ClientX(new Configuration("192.0.2.53", DnsRequestFormat.DnsCrypt) { WireTransport = used }, enableCache: true) {
            MaxStaleAge = TimeSpan.FromHours(1)
        };
        string name = NewName();
        Assert.Equal(DnsResponseSource.Network, (await client.Resolve(name)).ResponseSource);
        await Task.Delay(1100);
        client.EndpointConfiguration.WireTransport = unused;
        unused.Fail = () => client.EndpointConfiguration.WireTransport = used;
        used.Fail = lastServerReplies ? null : () => { };
        used.Status = DnsResponseCode.ServerFailure;

        DnsResponse response = await client.Resolve(name, retryOnTransient: true, maxRetries: 2, retryDelayMs: 1);

        Assert.Equal(1, unused.Requests);
        Assert.Equal(2, used.Requests);
        Assert.Equal(!lastServerReplies, response.ResponseSource == DnsResponseSource.StaleCache);
        // The result is the reply of the last server, not the earlier timeout.
        Assert.NotEqual(DnsQueryErrorCode.Timeout, response.ErrorCode);
    }

    private sealed class ScriptedTransport : IDnsWireTransport {
        public DnsRequestFormat RequestFormat => DnsRequestFormat.DnsCrypt;
        internal Action? Fail { get; set; }
        internal DnsResponseCode Status { get; set; }
        internal int Requests { get; private set; }

        public Task<DnsWireTransportResponse> QueryAsync(byte[] query, CancellationToken cancellationToken = default) {
            Requests++;
            if (Fail != null) {
                Fail();
                throw new TimeoutException("No reply.");
            }
            byte[] reply = TestUtilities.CreateResponseFromQuery(query, (ushort)(0x8180 | (int)Status));
            if (Status == DnsResponseCode.NoError) {
                reply[7] = 1;
                reply = reply.Concat(new byte[] { 0xC0, 12, 0, 1, 0, 1, 0, 0, 0, 1, 0, 4, 192, 0, 2, 1 }).ToArray();
            }
            return Task.FromResult(new DnsWireTransportResponse(reply, Transport.Udp));
        }
    }

    /// <summary>A server that shows a wrong certificate is reported and not hidden by an expired answer.</summary>
    [Theory]
    [InlineData(false, false)]
    [InlineData(true, false)]
    [InlineData(false, true)]
    public async Task WrongCertificateIsNotHidden(bool frameworkError, bool thenUnreachable) {
        using var handler = new FailingAfterFirstHandler(frameworkError
            ? new WebException("The certificate is not trusted.", WebExceptionStatus.TrustFailure)
            : new System.Security.Authentication.AuthenticationException("The certificate is not trusted.")) {
            LaterCause = thenUnreachable ? new SocketException((int)SocketError.ConnectionRefused) : null
        };
        using var http = new HttpClient(handler) { BaseAddress = new Uri("https://resolver.example/dns-query") };
        using var client = new ClientX(new Configuration("https://resolver.example/dns-query", DnsRequestFormat.DnsOverHttps),
            enableCache: true) { MaxStaleAge = TimeSpan.FromHours(1) };
        InjectClient(client, http);
        string name = NewName();
        await client.Resolve(name);
        await Task.Delay(1100);

        DnsResponse response = await client.Resolve(name, retryOnTransient: thenUnreachable, maxRetries: 2, retryDelayMs: 1);

        Assert.Equal(thenUnreachable ? 3 : 2, handler.Requests);
        Assert.NotEqual(DnsResponseSource.StaleCache, response.ResponseSource);
        Assert.NotEqual(DnsResponseCode.NoError, response.Status);
    }

    private sealed class FailingAfterFirstHandler : HttpMessageHandler {
        private readonly Exception _cause;

        internal FailingAfterFirstHandler(Exception cause) => _cause = cause;

        internal Exception? LaterCause { get; set; }
        internal int Requests { get; private set; }

        protected override async Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken cancellationToken) {
            if (++Requests > 1) throw new HttpRequestException("Connection refused.", Requests > 2 ? LaterCause ?? _cause : _cause);
            byte[] query;
            if (request.Content != null) {
                query = await request.Content.ReadAsByteArrayAsync();
            } else {
                string encoded = request.RequestUri!.Query.Substring(5).Replace('-', '+').Replace('_', '/');
                query = Convert.FromBase64String(encoded.PadRight((encoded.Length + 3) / 4 * 4, '='));
            }
            byte[] reply = TestUtilities.CreateResponseFromQuery(query);
            reply[7] = 1;
            var content = new ByteArrayContent(reply.Concat(new byte[] { 0xC0, 12, 0, 1, 0, 1, 0, 0, 0, 1, 0, 4, 192, 0, 2, 1 }).ToArray());
            content.Headers.ContentType = new System.Net.Http.Headers.MediaTypeHeaderValue("application/dns-message");
            return new HttpResponseMessage(HttpStatusCode.OK) { Content = content };
        }
    }

    /// <summary>Makes a cached answer look as if it had been stored earlier.</summary>
    private static void Age(string name, int seconds) {
        object cache = typeof(ClientX).GetField("_cache", BindingFlags.NonPublic | BindingFlags.Static)!.GetValue(null)!;
        var entries = (System.Collections.IDictionary)typeof(DnsResponseCache).GetField("_cache", BindingFlags.NonPublic | BindingFlags.Instance)!.GetValue(cache)!;
        foreach (object entry in entries.Values) {
            Type type = entry.GetType();
            if ((string?)type.GetProperty("Name", BindingFlags.NonPublic | BindingFlags.Instance)!.GetValue(entry) == DnsWireNameCodec.Canonical(name)) {
                FieldInfo stored = type.GetField("<InsertedTimestamp>k__BackingField", BindingFlags.NonPublic | BindingFlags.Instance)!;
                stored.SetValue(entry, (long)stored.GetValue(entry)! - seconds * Stopwatch.Frequency);
            }
        }
    }

    private static void InjectClient(ClientX client, HttpClient httpClient) {
        var clientsField = typeof(ClientX).GetField("_clients", BindingFlags.NonPublic | BindingFlags.Instance)!;
        var clients = (Dictionary<DnsSelectionStrategy, HttpClient>)clientsField.GetValue(client)!;
        clients[client.EndpointConfiguration.SelectionStrategy] = httpClient;
        var clientField = typeof(ClientX).GetField("Client", BindingFlags.NonPublic | BindingFlags.Instance)!;
        clientField.SetValue(client, httpClient);
    }

    private static string NewName() => Guid.NewGuid().ToString("N") + ".example";

    private static ClientX CreateClient(Server server, TimeSpan staleAge = default) {
        var client = new ClientX("127.0.0.1", DnsRequestFormat.DnsOverUDP, timeOutMilliseconds: 900, enableCache: true) { MaxStaleAge = staleAge };
        client.EndpointConfiguration.Port = server.Port;
        return client;
    }

    /// <summary>Answers with one address, stays silent, or fails with the chosen status.</summary>
    private sealed class Server : IDisposable {
        private readonly UdpClient _socket = new(new IPEndPoint(IPAddress.Loopback, 0));
        private int _received;
        private int _drop;

        internal Server() {
            _ = Task.Run(async () => {
                try {
                    while (true) {
                        UdpReceiveResult packet = await _socket.ReceiveAsync();
                        Interlocked.Increment(ref _received);
                        int mode = Mode;
                        if (mode == Silent || Interlocked.Decrement(ref _drop) >= 0) continue;
                        byte[] reply = Answer(packet.Buffer, mode);
                        await _socket.SendAsync(reply, reply.Length, packet.RemoteEndPoint);
                    }
                } catch (Exception exception) when (exception is ObjectDisposedException or SocketException) {
                    // The test ended.
                }
            });
        }

        internal volatile int Mode;
        internal byte Ttl { get; set; } = 1;
        internal int Received => Volatile.Read(ref _received);
        internal int Port => ((IPEndPoint)_socket.Client.LocalEndPoint!).Port;
        internal void DropNext(int packets) => Volatile.Write(ref _drop, packets);

        private byte[] Answer(byte[] query, int mode) {
            int status = mode == NameErrorWithSoa ? (int)DnsResponseCode.NXDomain : mode < 0 ? (int)DnsResponseCode.ServerFailure : mode;
            byte[] reply = TestUtilities.CreateResponseFromQuery(query, (ushort)(0x8180 | status));
            if (mode == 0) {
                reply[7] = 1;
                return reply.Concat(new byte[] { 0xC0, 12, 0, 1, 0, 1, 0, 0, 0, Ttl, 0, 4, 192, 0, 2, 1 }).ToArray();
            }
            if (mode == ServerFailureUnreachable) {
                // OPT with extended error 22, "No Reachable Authority".
                reply[11] = 1;
                return reply.Concat(new byte[] { 0, 0, 41, 4, 208, 0, 0, 0, 0, 0, 6, 0, 15, 0, 2, 0, 22 }).ToArray();
            }
            if (mode == NameErrorWithSoa) {
                // SOA of the root with a negative lifetime of two seconds.
                reply[9] = 1;
                return reply.Concat(new byte[] { 0, 0, 6, 0, 1, 0, 0, 0, 2, 0, 22, 0, 0, 0, 0, 0, 1, 0, 0, 0, 1, 0, 0, 0, 1, 0, 0, 0, 1, 0, 0, 0, 2 }).ToArray();
            }
            if (mode == ServerFailureBogus) {
                // Extended error 6, "DNSSEC Bogus", as well as 22.
                reply[11] = 1;
                return reply.Concat(new byte[] { 0, 0, 41, 4, 208, 0, 0, 0, 0, 0, 12, 0, 15, 0, 2, 0, 22, 0, 15, 0, 2, 0, 6 }).ToArray();
            }
            return reply;
        }

        public void Dispose() => _socket.Dispose();
    }
}
