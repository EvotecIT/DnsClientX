using System;
using System.Collections.Concurrent;
using System.Collections.Generic;
using System.IO;
using System.Linq;
using System.Net;
using System.Net.Sockets;
using System.Threading;
using System.Threading.Tasks;
using Xunit;

namespace DnsClientX.Tests;

/// <summary>Lookups survive connections that stop answering, close early or would be easy to forge.</summary>
[Collection("NoParallel")]
public sealed class ConnectionRecoveryTests {
    /// <summary>A reused TCP connection that went silent is replaced within the same lookup, without a retry.</summary>
    [Fact]
    public async Task SilentTcpConnectionIsReplacedWithinTheLookup() {
        using var server = new TcpServer(async (connection, _, stream, token) => {
            int answered = 0;
            while (true) {
                byte[] query = await TcpServer.ReadAsync(stream, token);
                if (connection > 1 || ++answered == 1) {
                    await TcpServer.AnswerAsync(stream, query, token);
                }
            }
        });
        using ClientX client = server.CreateClient(2000);
        Assert.Equal(DnsResponseCode.NoError, (await Lookup(client, "one.example")).Status);
        Assert.Equal(DnsResponseCode.NoError, (await Lookup(client, "two.example")).Status);
        Assert.Equal(DnsResponseCode.NoError, (await Lookup(client, "three.example")).Status);
        Assert.Equal(2, server.Connections);
    }

    /// <summary>A slow reply on the first connection still counts after the query was repeated on a new one.</summary>
    [Fact]
    public async Task LateReplyOnTheFirstConnectionIsUsed() {
        var repeated = new TaskCompletionSource<bool>(TaskCreationOptions.RunContinuationsAsynchronously);
        using var server = new TcpServer(async (connection, _, stream, token) => {
            if (connection > 1) {
                await TcpServer.ReadAsync(stream, token);
                repeated.TrySetResult(true);
                await TcpServer.AnswerAsync(stream, await TcpServer.ReadAsync(stream, token), token);
                await TcpServer.ReadAsync(stream, token);
                return;
            }
            await TcpServer.AnswerAsync(stream, await TcpServer.ReadAsync(stream, token), token);
            byte[] slow = await TcpServer.ReadAsync(stream, token);
            await repeated.Task;
            await TcpServer.AnswerAsync(stream, slow, token);
        });
        using ClientX client = server.CreateClient(3000);
        Assert.Equal(DnsResponseCode.NoError, (await Lookup(client, "one.example")).Status);
        Assert.Equal(DnsResponseCode.NoError, (await Lookup(client, "slow.example")).Status);
        Assert.True(repeated.Task.IsCompleted);
        // The unanswered copy still counts against an endpoint limit, and leaves the new connection usable.
        Assert.NotNull(client.TakeAbandonedQuery());
        Assert.Equal(DnsResponseCode.NoError, (await Lookup(client, "next.example")).Status);
        Assert.Equal(2, server.Connections);
    }

    /// <summary>A repeated query that is never answered holds its endpoint slot past its deadline, until its ID is free.</summary>
    [Fact]
    public async Task UnansweredCopyHoldsItsSlotWhileItDrains() {
        const int timeout = 2000;
        var repeated = new TaskCompletionSource<bool>(TaskCreationOptions.RunContinuationsAsynchronously);
        using var server = new TcpServer(async (connection, _, stream, token) => {
            if (connection > 1) {
                await TcpServer.ReadAsync(stream, token);
                repeated.TrySetResult(true);
                await TcpServer.ReadAsync(stream, token);
                return;
            }
            await TcpServer.AnswerAsync(stream, await TcpServer.ReadAsync(stream, token), token);
            byte[] slow = await TcpServer.ReadAsync(stream, token);
            await repeated.Task;
            await TcpServer.AnswerAsync(stream, slow, token);
        });
        using ClientX client = server.CreateClient(timeout);
        Assert.Equal(DnsResponseCode.NoError, (await Lookup(client, "one.example")).Status);
        Task pastDeadline = Task.Delay(timeout * 14 / 10);
        Assert.Equal(DnsResponseCode.NoError, (await Lookup(client, "slow.example")).Status);

        Task? slot = client.TakeAbandonedQuery();
        Assert.NotNull(slot);
        Assert.Same(pastDeadline, await Task.WhenAny(slot!, pastDeadline));
        Assert.Null(client.TakeAbandonedQuery());
        Assert.Same(slot, await Task.WhenAny(slot!, Task.Delay(timeout * 4)));
    }

    /// <summary>When both copies time out, one slot stays taken until both of their IDs are free.</summary>
    [Fact]
    public async Task TwoUnansweredCopiesHoldOneSlot() {
        const int timeout = 2000;
        var answerLate = new TaskCompletionSource<bool>(TaskCreationOptions.RunContinuationsAsynchronously);
        using var server = new TcpServer(async (connection, _, stream, token) => {
            if (connection == 1) {
                await TcpServer.AnswerAsync(stream, await TcpServer.ReadAsync(stream, token), token);
                await TcpServer.ReadAsync(stream, token);
            } else {
                byte[] copy = await TcpServer.ReadAsync(stream, token);
                await answerLate.Task;
                await TcpServer.AnswerAsync(stream, copy, token);
            }
            await TcpServer.ReadAsync(stream, token);
        });
        using ClientX client = server.CreateClient(timeout);
        Assert.Equal(DnsResponseCode.NoError, (await Lookup(client, "one.example")).Status);
        Assert.Equal(DnsQueryErrorCode.Timeout, (await Lookup(client, "silent.example")).ErrorCode);
        Assert.Equal(2, server.Connections);

        Task? slot = client.TakeAbandonedQuery();
        Assert.NotNull(slot);
        Assert.Null(client.TakeAbandonedQuery());
        answerLate.TrySetResult(true);
        Task whileOneIsLeft = Task.Delay(timeout / 4);
        Assert.Same(whileOneIsLeft, await Task.WhenAny(slot!, whileOneIsLeft));
        Assert.Same(slot, await Task.WhenAny(slot!, Task.Delay(timeout * 4)));
    }

    /// <summary>Once the first connection has answered, the copy on the new one is not sent yet another time.</summary>
    [Fact]
    public async Task LosingCopyIsNotSentAgain() {
        var copySent = new TaskCompletionSource<bool>(TaskCreationOptions.RunContinuationsAsynchronously);
        var closeCopy = new TaskCompletionSource<bool>(TaskCreationOptions.RunContinuationsAsynchronously);
        using var server = new TcpServer(async (connection, _, stream, token) => {
            byte[] query = await TcpServer.ReadAsync(stream, token);
            if (connection > 1) {
                copySent.TrySetResult(true);
                await closeCopy.Task;
                return;
            }
            await TcpServer.AnswerAsync(stream, query, token);
            query = await TcpServer.ReadAsync(stream, token);
            await copySent.Task;
            await TcpServer.AnswerAsync(stream, query, token);
            await TcpServer.ReadAsync(stream, token);
        });
        using ClientX client = server.CreateClient(3000);
        Assert.Equal(DnsResponseCode.NoError, (await client.Resolve("one.example", retryOnTransient: false)).Status);
        Assert.Equal(DnsResponseCode.NoError, (await client.Resolve("two.example", retryOnTransient: false)).Status);
        closeCopy.TrySetResult(true);
        await Task.Delay(500);
        Assert.Equal(2, server.Connections);
    }

    /// <summary>With one slot per server, a waiting lookup is sent only after both unanswered copies have ended.</summary>
    [Fact]
    public async Task WaitingLookupIsHeldUntilBothCopiesEnd() {
        var answerCopy = new TaskCompletionSource<bool>(TaskCreationOptions.RunContinuationsAsynchronously);
        var copyAnswered = new TaskCompletionSource<bool>(TaskCreationOptions.RunContinuationsAsynchronously);
        var closeFirst = new TaskCompletionSource<bool>(TaskCreationOptions.RunContinuationsAsynchronously);
        var next = new TaskCompletionSource<bool>(TaskCreationOptions.RunContinuationsAsynchronously);
        using var server = new TcpServer(async (connection, _, stream, token) => {
            byte[] query = await TcpServer.ReadAsync(stream, token);
            if (connection == 1) {
                await TcpServer.AnswerAsync(stream, query, token);
                await TcpServer.ReadAsync(stream, token);
                await closeFirst.Task;
                return;
            }
            if (connection == 2) {
                await answerCopy.Task;
                await TcpServer.AnswerAsync(stream, query, token);
                copyAnswered.TrySetResult(true);
                query = await TcpServer.ReadAsync(stream, token);
            }
            next.TrySetResult(true);
            await TcpServer.AnswerAsync(stream, query, token);
            await TcpServer.ReadAsync(stream, token);
        });
        using var resolver = new DnsMultiResolver(new[] {
            new DnsResolverEndpoint { Host = "127.0.0.1", Port = server.Port, Transport = Transport.Tcp }
        }, new MultiResolverOptions { PerEndpointMaxInFlight = 1, DefaultTimeout = TimeSpan.FromSeconds(3) });
        Assert.Equal(DnsResponseCode.NoError, (await resolver.QueryAsync("one.example", DnsRecordType.A)).Status);
        Assert.Equal(DnsQueryErrorCode.Timeout, (await resolver.QueryAsync("silent.example", DnsRecordType.A)).ErrorCode);
        Assert.Equal(2, server.Connections);

        Task<DnsResponse> waiting = resolver.QueryAsync("next.example", DnsRecordType.A);
        answerCopy.TrySetResult(true);
        await SignalAsync(copyAnswered.Task, waiting);
        Task whileOneIsLeft = Task.Delay(500);
        Assert.Same(whileOneIsLeft, await Task.WhenAny(next.Task, whileOneIsLeft));
        closeFirst.TrySetResult(true);
        Assert.Equal(DnsResponseCode.NoError, (await waiting).Status);
        Assert.True(next.Task.IsCompleted);
    }

    /// <summary>Waits for a server's signal, but fails when the query ends first or neither happens.</summary>
    private static async Task SignalAsync(Task signal, Task query) {
        Task first = await Task.WhenAny(signal, query, Task.Delay(TimeSpan.FromSeconds(15)));
        if (first == query) {
            await query;
        }
        Assert.Same(signal, first);
    }

    /// <summary>A slot covers every query its lookup left unanswered, not just the first one that ends.</summary>
    [Fact]
    public async Task SlotCoversEveryUnansweredQueryOfALookup() {
        AbandonedQueryScope scope = AbandonedQueryScope.Begin();
        var answer = new TaskCompletionSource<bool>(TaskCreationOptions.RunContinuationsAsynchronously);
        var keys = new TaskCompletionSource<bool>(TaskCreationOptions.RunContinuationsAsynchronously);
        await Task.Run(() => Assert.True(AbandonedQueryScope.TryAdd(answer.Task)));
        await Task.Run(() => Assert.True(AbandonedQueryScope.TryAdd(keys.Task)));
        Task? slot = scope.Close();
        Assert.NotNull(slot);
        Assert.False(AbandonedQueryScope.TryAdd(Task.CompletedTask));
        answer.SetResult(true);
        await Task.Yield();
        Assert.False(slot!.IsCompleted);
        keys.SetResult(true);
        await slot;
        Assert.Null(AbandonedQueryScope.Begin().Close());
    }

    /// <summary>When the new connection answers first, a write still under way on the old one is not broken off.</summary>
    [Fact]
    public async Task WinningCopyLeavesOtherQueriesOnTheFirstConnectionAlone() {
        const byte warmUp = 1, waiting = 2, wake = 3, repeated = 4;
        var received = new ConcurrentQueue<byte>();
        var bothSent = new TaskCompletionSource<bool>(TaskCreationOptions.RunContinuationsAsynchronously);
        var answerWake = new TaskCompletionSource<bool>(TaskCreationOptions.RunContinuationsAsynchronously);
        var answerCopy = new TaskCompletionSource<bool>(TaskCreationOptions.RunContinuationsAsynchronously);
        var answerWaiting = new TaskCompletionSource<bool>(TaskCreationOptions.RunContinuationsAsynchronously);
        var copySent = new TaskCompletionSource<bool>(TaskCreationOptions.RunContinuationsAsynchronously);
        using var server = new TcpServer(async (connection, _, stream, token) => {
            byte[] first = await TcpServer.ReadAsync(stream, token);
            received.Enqueue(first[1]);
            if (connection > 1) {
                copySent.TrySetResult(true);
                await answerCopy.Task;
                await TcpServer.AnswerAsync(stream, first, token);
                while (true) {
                    received.Enqueue((await TcpServer.ReadAsync(stream, token))[1]);
                }
            }
            await TcpServer.AnswerAsync(stream, first, token);
            byte[] waitingQuery = await TcpServer.ReadAsync(stream, token);
            received.Enqueue(waitingQuery[1]);
            byte[] wakeQuery = await TcpServer.ReadAsync(stream, token);
            received.Enqueue(wakeQuery[1]);
            bothSent.TrySetResult(true);
            await answerWake.Task;
            await TcpServer.AnswerAsync(stream, wakeQuery, token);
            await answerWaiting.Task;
            await TcpServer.AnswerAsync(stream, waitingQuery, token);
            await TcpServer.ReadAsync(stream, token);
        });
        int repeatedWrites = 0;
        using var pool = new DnsStreamConnectionPool(writeOverride: async (stream, frame, token) => {
            if (frame[3] == repeated && Interlocked.Increment(ref repeatedWrites) == 1) {
                await Task.Delay(Timeout.Infinite, token);
            }
            await stream.WriteAsync(frame, 0, frame.Length, token);
        });
        Task<byte[]> Query(byte id, int timeout) => pool.QueryTcpAsync(IPAddress.Loopback, server.Port, null,
            new byte[] { 0, id, 1, 0, 0, 1, 0, 0, 0, 0, 0, 0, 1, (byte)'a', 0, 0, 1, 0, 1 }, timeout, 100, CancellationToken.None);

        await Query(warmUp, 20000);
        Task<byte[]> waitingReply = Query(waiting, 20000);
        Task<byte[]> wakeReply = Query(wake, 20000);
        await SignalAsync(bothSent.Task, Task.WhenAny(waitingReply, wakeReply).Unwrap());
        Task<byte[]> repeatedReply = Query(repeated, 4000);
        await SignalAsync(copySent.Task, repeatedReply);
        answerWake.TrySetResult(true);
        await wakeReply;
        answerCopy.TrySetResult(true);
        await repeatedReply;
        await Task.Delay(300);
        answerWaiting.TrySetResult(true);
        await waitingReply;
        Assert.Equal(1, received.Count(id => id == waiting));
        Assert.Equal(2, server.Connections);
    }

    /// <summary>A server that answers one query per connection loses none of a parallel burst.</summary>
    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public async Task BurstSurvivesServerThatClosesAfterEachReply(bool reset) {
        using var server = new TcpServer(async (_, peer, stream, token) => {
            await TcpServer.AnswerAsync(stream, await TcpServer.ReadAsync(stream, token), token);
            if (reset) {
                peer.LingerState = new LingerOption(true, 0);
            } else {
                peer.Client.Shutdown(SocketShutdown.Send);
                var rest = new byte[512];
                while (await stream.ReadAsync(rest, 0, rest.Length, token) > 0) { }
            }
        });
        using ClientX client = server.CreateClient(8000);
        DnsResponse[] responses = await Task.WhenAll(Enumerable.Range(0, 100).Select(index => Lookup(client, $"host{index}.example")));
        Assert.Empty(responses.Where(response => response.Status != DnsResponseCode.NoError).Select(response => response.Error));
    }

    /// <summary>A failure to pick a random port is tried again on a new socket, and other failures are reported.</summary>
    [Theory]
    [InlineData(SocketError.NoBufferSpaceAvailable, 3, 4, true)]
    [InlineData(SocketError.NoBufferSpaceAvailable, 9, 4, false)]
    [InlineData(SocketError.AddressAlreadyInUse, 1, 1, false)]
    public void UdpSocketIsOpenedAgainWhenNoPortWasPicked(SocketError error, int failures, int expectedAttempts, bool succeeds) {
        var sockets = new HashSet<Socket>();
        UdpClient Open() => SocketBinding.CreateUdpClient(AddressFamily.InterNetwork, null, (socket, _, _) => {
            sockets.Add(socket);
            if (sockets.Count <= failures) throw new SocketException((int)error);
        });

        if (succeeds) {
            Open().Dispose();
        } else {
            Assert.Equal(error, Assert.Throws<SocketException>(() => Open()).SocketErrorCode);
        }
        Assert.Equal(expectedAttempts, sockets.Count);
    }

    /// <summary>The port is picked while the socket is opened, where a failure is tried again, and not on connect.</summary>
    [Fact]
    public void UdpSocketHasItsPortWhenOpened() {
        using UdpClient client = SocketBinding.CreateUdpClient(AddressFamily.InterNetwork);
        Assert.NotEqual(0, Assert.IsType<IPEndPoint>(client.Client.LocalEndPoint).Port);
    }

    /// <summary>Each UDP query leaves from its own port, and the ports do not follow each other.</summary>
    [Fact]
    public async Task UdpLookupsUseUnpredictablePorts() {
        const int lookups = 40;
        var ports = new ConcurrentQueue<int>();
        using var socket = new UdpClient(new IPEndPoint(IPAddress.Loopback, 0));
        _ = Task.Run(async () => {
            try {
                while (true) {
                    UdpReceiveResult packet = await socket.ReceiveAsync();
                    ports.Enqueue(packet.RemoteEndPoint.Port);
                    byte[] reply = TestUtilities.CreateResponseFromQuery(packet.Buffer);
                    await socket.SendAsync(reply, reply.Length, packet.RemoteEndPoint);
                }
            } catch (Exception exception) when (exception is ObjectDisposedException or SocketException) {
                // The test ended.
            }
        });
        using var client = new ClientX("127.0.0.1", DnsRequestFormat.DnsOverUDP, timeOutMilliseconds: 5000);
        client.EndpointConfiguration.Port = ((IPEndPoint)socket.Client.LocalEndPoint!).Port;
        for (int index = 0; index < lookups; index++) {
            Assert.Equal(DnsResponseCode.NoError, (await Lookup(client, $"host{index}.example")).Status);
        }

        int[] used = ports.ToArray();
        // Random ports may repeat once in a while.
        Assert.InRange(used.Distinct().Count(), lookups - 4, lookups);
        int neighbours = used.Zip(used.Skip(1), (left, right) => Math.Abs(left - right)).Count(step => step <= 2);
        Assert.InRange(neighbours, 0, lookups / 4);
    }

    private static Task<DnsResponse> Lookup(ClientX client, string name) =>
        client.Resolve(name, DnsRecordType.A, retryOnTransient: false);

    private sealed class TcpServer : IDisposable {
        private readonly TcpListener _listener = new(IPAddress.Loopback, 0);
        private readonly CancellationTokenSource _stop = new(TimeSpan.FromSeconds(30));
        private readonly ConcurrentBag<TcpClient> _peers = new();
        private int _connections;

        internal TcpServer(Func<int, TcpClient, NetworkStream, CancellationToken, Task> serve) {
            _listener.Start(200);
            _ = Task.Run(async () => {
                try {
                    while (true) {
                        TcpClient peer = await _listener.AcceptTcpClientAsync();
                        _peers.Add(peer);
                        int number = Interlocked.Increment(ref _connections);
                        _ = Task.Run(async () => {
                            using (peer) {
                                try {
                                    await serve(number, peer, peer.GetStream(), _stop.Token);
                                } catch (Exception exception) when (exception is IOException or SocketException
                                    or ObjectDisposedException or OperationCanceledException or InvalidOperationException) {
                                    // The client closed the connection or the test ended.
                                }
                            }
                        });
                    }
                } catch (Exception exception) when (exception is ObjectDisposedException or SocketException or InvalidOperationException) {
                    // The test ended.
                }
            });
        }

        internal int Connections => Volatile.Read(ref _connections);

        internal int Port => ((IPEndPoint)_listener.LocalEndpoint).Port;

        internal ClientX CreateClient(int timeout) {
            var client = new ClientX("127.0.0.1", DnsRequestFormat.DnsOverTCP, timeOutMilliseconds: timeout);
            client.EndpointConfiguration.Port = Port;
            client.EndpointConfiguration.EnableTcpConnectionReuse = true;
            return client;
        }

        internal static async Task<byte[]> ReadAsync(NetworkStream stream, CancellationToken token) {
            var length = new byte[2];
            await TestUtilities.ReadExactlyAsync(stream, length, 2, token);
            var query = new byte[(length[0] << 8) | length[1]];
            await TestUtilities.ReadExactlyAsync(stream, query, query.Length, token);
            return query;
        }

        internal static Task AnswerAsync(NetworkStream stream, byte[] query, CancellationToken token) {
            byte[] response = TestUtilities.CreateResponseFromQuery(query);
            byte[] frame = new[] { (byte)(response.Length >> 8), (byte)response.Length }.Concat(response).ToArray();
            return stream.WriteAsync(frame, 0, frame.Length, token);
        }

        public void Dispose() {
            _stop.Cancel();
            _listener.Stop();
            foreach (TcpClient peer in _peers) {
                peer.Dispose();
            }
        }
    }
}
