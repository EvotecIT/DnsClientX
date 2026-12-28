using System;
using System.Collections.Generic;
using System.IO;
using System.Linq;
using System.Net;
using System.Net.Sockets;
using System.Threading;
using System.Threading.Tasks;
using Xunit;

namespace DnsClientX.Tests;

/// <summary>Covers parallel queries over the shared TCP connections to one server.</summary>
[Collection("NoParallel")]
public class ParallelStreamQueryTests {
    /// <summary>Replies are found whether they arrive together, in pieces, or are larger than the read buffer.</summary>
    [Fact]
    public async Task RepliesAreSplitFromTheStreamInAnySizes() {
        using var server = new StreamServer(async (stream, number) => {
            byte[][] queries = { await StreamServer.ReadAsync(stream), await StreamServer.ReadAsync(stream), await StreamServer.ReadAsync(stream) };
            // Queries that start together can arrive in any order.
            Array.Sort(queries, (left, right) => left[1].CompareTo(right[1]));
            byte[] all = StreamServer.Frame(Reply(queries[0], 20)).Concat(StreamServer.Frame(Reply(queries[1], 9000)))
                .Concat(StreamServer.Frame(Reply(queries[2], 20))).ToArray();
            // The first reply and one length octet of the second, then the rest in uneven pieces.
            int[] ends = { 23, 24, 5000, all.Length };
            int start = 0;
            foreach (int end in ends) {
                await stream.WriteAsync(all, start, end - start);
                start = end;
                await Task.Delay(30);
            }
        });
        using var pool = new DnsStreamConnectionPool();

        byte[][] replies = await Task.WhenAll(Enumerable.Range(1, 3).Select(id => Query(pool, server.Port, id)));

        Assert.Equal(new[] { 20, 9000, 20 }, replies.Select(reply => reply.Length));
        for (int index = 0; index < replies.Length; index++) {
            Assert.Equal(Reply(QueryBytes(index + 1), replies[index].Length), replies[index]);
        }
    }

    /// <summary>A query does not wait for the server to acknowledge the one sent before it.</summary>
    [Fact]
    public async Task QueriesAreSentWithoutDelay() {
        using var server = new StreamServer(StreamServer.EchoAsync);
        bool? noDelay = null;
        using var pool = new DnsStreamConnectionPool(connectOverride: async (client, address, port, _, _) => {
            noDelay = client.NoDelay;
            await client.ConnectAsync(address, port);
        });

        await Query(pool, server.Port, 1);

        Assert.True(noDelay);
    }

    /// <summary>Another connection is opened only for more than eight unanswered queries, and never more than four.</summary>
    [Theory]
    [InlineData(8, 128, 1)]
    [InlineData(20, 128, 3)]
    [InlineData(60, 128, 4)]
    [InlineData(20, 8, 1)]
    public async Task BusyConnectionsShareTheQueries(int queries, int maxInFlight, int expectedConnections) {
        var release = new TaskCompletionSource<bool>(TaskCreationOptions.RunContinuationsAsynchronously);
        int received = 0;
        using var server = new StreamServer(async (stream, number) => {
            while (true) {
                byte[] query = await StreamServer.ReadAsync(stream);
                if (Interlocked.Increment(ref received) == Math.Min(queries, maxInFlight * expectedConnections)) release.TrySetResult(true);
                _ = AnswerAfterAsync(release.Task, stream, query);
            }
        });
        using var pool = new DnsStreamConnectionPool();

        byte[][] replies = await Task.WhenAll(Enumerable.Range(1, queries).Select(id => Query(pool, server.Port, id, maxInFlight)));

        Assert.Equal(Enumerable.Range(1, queries), replies.Select(reply => (reply[0] << 8) | reply[1]));
        Assert.Equal(expectedConnections, server.Accepted);
    }

    /// <summary>A server that refuses more connections still answers every query on the first one.</summary>
    [Fact]
    public async Task RefusedConnectionFallsBackToTheFirst() {
        var refused = new TaskCompletionSource<bool>(TaskCreationOptions.RunContinuationsAsynchronously);
        using var server = new StreamServer(async (stream, number) => {
            // The first connection stays busy until another one was tried.
            while (true) {
                _ = AnswerAfterAsync(refused.Task, stream, await StreamServer.ReadAsync(stream));
            }
        });
        int attempts = 0;
        using var pool = new DnsStreamConnectionPool(connectOverride: async (client, address, port, _, _) => {
            if (Interlocked.Increment(ref attempts) > 1) {
                refused.TrySetResult(true);
                throw new SocketException((int)SocketError.ConnectionRefused);
            }
            await client.ConnectAsync(address, port);
        });

        byte[][] replies = await Task.WhenAll(Enumerable.Range(1, 40).Select(id => Query(pool, server.Port, id)));

        Assert.Equal(Enumerable.Range(1, 40), replies.Select(reply => (reply[0] << 8) | reply[1]));
        Assert.Equal(1, server.Accepted);
        Assert.True(attempts > 1);
    }

    /// <summary>A server that accepts more connections and closes them still answers every query on the first one.</summary>
    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public async Task ClosedConnectionFallsBackToTheFirst(bool readsQuery) {
        var closed = new TaskCompletionSource<bool>(TaskCreationOptions.RunContinuationsAsynchronously);
        using var server = new StreamServer(async (stream, number) => {
            if (number > 1) {
                if (readsQuery) {
                    await StreamServer.ReadAsync(stream);
                }
                stream.Dispose();
                closed.TrySetResult(true);
                return;
            }
            while (true) {
                _ = AnswerAfterAsync(closed.Task, stream, await StreamServer.ReadAsync(stream));
            }
        });
        using var pool = new DnsStreamConnectionPool();

        byte[][] replies = await Task.WhenAll(Enumerable.Range(1, 40).Select(id => Query(pool, server.Port, id)));

        Assert.Equal(Enumerable.Range(1, 40), replies.Select(reply => (reply[0] << 8) | reply[1]));
        Assert.True(server.Accepted > 1);
    }

    /// <summary>An extra connection that never opens, or that the server never serves, leaves time for the first one.</summary>
    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public async Task HangingConnectionFallsBackToTheFirst(bool opens) {
        var tried = new TaskCompletionSource<bool>(TaskCreationOptions.RunContinuationsAsynchronously);
        using var server = new StreamServer(async (stream, number) => {
            if (number > 1) {
                await Task.Delay(Timeout.Infinite);
            }
            while (true) {
                _ = AnswerAfterAsync(tried.Task, stream, await StreamServer.ReadAsync(stream));
            }
        });
        int attempts = 0;
        using var pool = new DnsStreamConnectionPool(connectOverride: async (client, address, port, _, token) => {
            if (Interlocked.Increment(ref attempts) > 1) {
                tried.TrySetResult(true);
                if (!opens) {
                    await Task.Delay(Timeout.Infinite, token);
                }
            }
            await client.ConnectAsync(address, port);
        });

        byte[][] replies = await Task.WhenAll(Enumerable.Range(1, 40).Select(id => Query(pool, server.Port, id)));

        Assert.Equal(Enumerable.Range(1, 40), replies.Select(reply => (reply[0] << 8) | reply[1]));
        Assert.True(attempts > 1);
    }

    /// <summary>When every shared connection goes silent at once, for example after sleep, the next lookups still succeed.</summary>
    [Fact]
    public async Task EverySilentConnectionIsReplaced() {
        var release = new TaskCompletionSource<bool>(TaskCreationOptions.RunContinuationsAsynchronously);
        int received = 0;
        int silent = 0;
        using var server = new StreamServer(async (stream, number) => {
            while (true) {
                byte[] query = await StreamServer.ReadAsync(stream);
                if (Volatile.Read(ref silent) != 0 && number <= 4) continue;
                if (Interlocked.Increment(ref received) == 32) release.TrySetResult(true);
                _ = AnswerAfterAsync(release.Task, stream, query);
            }
        });
        using var pool = new DnsStreamConnectionPool();
        await Task.WhenAll(Enumerable.Range(1, 32).Select(id => Query(pool, server.Port, id)));
        Assert.Equal(4, server.Accepted);
        Volatile.Write(ref silent, 1);

        byte[][] replies = await Task.WhenAll(Enumerable.Range(101, 32).Select(id => Query(pool, server.Port, id)));

        Assert.Equal(32, replies.Length);
        Assert.Equal(5, server.Accepted);
    }

    /// <summary>An extra connection that worked before and goes silent also falls back to the first one.</summary>
    [Fact]
    public async Task ExtraConnectionThatGoesSilentFallsBackToTheFirst() {
        var warm = new TaskCompletionSource<bool>(TaskCreationOptions.RunContinuationsAsynchronously);
        var sent = new TaskCompletionSource<bool>(TaskCreationOptions.RunContinuationsAsynchronously);
        int received = 0;
        using var server = new StreamServer(async (stream, number) => {
            while (true) {
                byte[] query = await StreamServer.ReadAsync(stream);
                int count = Interlocked.Increment(ref received);
                if (count == 16) warm.TrySetResult(true);
                if (count == 32) sent.TrySetResult(true);
                // Only the first connection keeps answering, and new ones never do.
                if (count > 16 && number > 1) continue;
                _ = AnswerAfterAsync(count > 16 ? sent.Task : warm.Task, stream, query);
            }
        });
        using var pool = new DnsStreamConnectionPool();
        await Task.WhenAll(Enumerable.Range(1, 16).Select(id => Query(pool, server.Port, id)));
        Assert.Equal(2, server.Accepted);

        byte[][] replies = await Task.WhenAll(Enumerable.Range(101, 16).Select(id => Query(pool, server.Port, id)));

        Assert.Equal(16, replies.Length);
        Assert.Equal(2, server.Accepted);
    }

    private static Task<byte[]> Query(DnsStreamConnectionPool pool, int port, int id, int maxInFlight = 128) =>
        pool.QueryTcpAsync(IPAddress.Loopback, port, null, QueryBytes(id), 4000, maxInFlight, CancellationToken.None);

    private static async Task AnswerAfterAsync(Task release, NetworkStream stream, byte[] query) {
        await release;
        await StreamServer.WriteAsync(stream, query);
    }

    private static byte[] QueryBytes(int id) => new byte[] { (byte)(id >> 8), (byte)id, 1, 2, 3 };

    private static byte[] Reply(byte[] query, int length) {
        var reply = new byte[length];
        for (int index = 2; index < length; index++) reply[index] = (byte)(index * 7 + query[1]);
        reply[0] = query[0];
        reply[1] = query[1];
        return reply;
    }

    private sealed class StreamServer : IDisposable {
        private readonly TcpListener _listener = new(IPAddress.Loopback, 0);
        private readonly List<TcpClient> _clients = new();
        private int _accepted;

        internal StreamServer(Func<NetworkStream, int, Task> serve) {
            _listener.Start();
            Port = ((IPEndPoint)_listener.LocalEndpoint).Port;
            _ = Task.Run(async () => {
                try {
                    while (true) {
                        TcpClient client = await _listener.AcceptTcpClientAsync();
                        lock (_clients) _clients.Add(client);
                        int number = Interlocked.Increment(ref _accepted);
                        _ = Task.Run(async () => {
                            try {
                                await serve(client.GetStream(), number);
                            } catch (Exception exception) when (exception is IOException or ObjectDisposedException or InvalidOperationException) {
                                // The client closed the connection.
                            }
                        });
                    }
                } catch (Exception exception) when (exception is SocketException or ObjectDisposedException or InvalidOperationException) {
                    // The test ended.
                }
            });
        }

        internal int Port { get; }
        internal int Accepted => Volatile.Read(ref _accepted);
        internal static async Task EchoAsync(NetworkStream stream, int number) {
            while (true) {
                await WriteAsync(stream, await ReadAsync(stream));
            }
        }

        internal static async Task<byte[]> ReadAsync(Stream stream) {
            var length = new byte[2];
            await DnsWire.ReadExactAsync(stream, length, 0, 2, CancellationToken.None);
            var message = new byte[(length[0] << 8) | length[1]];
            await DnsWire.ReadExactAsync(stream, message, 0, message.Length, CancellationToken.None);
            return message;
        }

        internal static byte[] Frame(byte[] message) =>
            new[] { (byte)(message.Length >> 8), (byte)message.Length }.Concat(message).ToArray();

        internal static Task WriteAsync(Stream stream, byte[] message) {
            byte[] frame = Frame(message);
            return stream.WriteAsync(frame, 0, frame.Length);
        }

        public void Dispose() {
            _listener.Stop();
            lock (_clients) {
                foreach (TcpClient client in _clients) client.Dispose();
            }
        }
    }
}
