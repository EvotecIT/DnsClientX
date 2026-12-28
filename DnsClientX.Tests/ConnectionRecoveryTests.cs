using System;
using System.Collections.Concurrent;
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

        internal ClientX CreateClient(int timeout) {
            var client = new ClientX("127.0.0.1", DnsRequestFormat.DnsOverTCP, timeOutMilliseconds: timeout);
            client.EndpointConfiguration.Port = ((IPEndPoint)_listener.LocalEndpoint).Port;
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
