using System;
using System.Collections.Generic;
using System.Collections.Concurrent;
using System.Diagnostics;
using System.IO;
using System.Net;
using System.Net.Security;
using System.Net.Sockets;
using System.Security.Authentication;
using System.Threading;
using System.Threading.Tasks;

namespace DnsClientX {
    /// <summary>
    /// Owns persistent RFC 7766 TCP and DoT connections for one <see cref="ClientX"/> instance.
    /// </summary>
    internal sealed class DnsStreamConnectionPool : IDisposable, IAsyncDisposable {
        private const int MaximumSharedConnections = 4;
        private const int QueriesBeforeNextConnection = 8;
        private readonly ConcurrentDictionary<PoolKey, DnsStreamConnection> _connections = new();
        // Connections that take no new queries: silent ones that may still answer, and ones opened for a single query.
        private readonly ConcurrentDictionary<DnsStreamConnection, byte> _detached = new();
        private readonly ConcurrentDictionary<Task, byte> _abandoned = new();
        private readonly Func<TcpClient, IPAddress, int, int, CancellationToken, Task>? _connectOverride;
        private readonly Func<Stream, byte[], CancellationToken, Task>? _writeOverride;
        private int _disposed;

        internal DnsStreamConnectionPool(
            Func<TcpClient, IPAddress, int, int, CancellationToken, Task>? connectOverride = null,
            Func<Stream, byte[], CancellationToken, Task>? writeOverride = null) {
            _connectOverride = connectOverride;
            _writeOverride = writeOverride;
        }

        internal Task<byte[]> QueryTcpAsync(IPAddress address, int port, IPEndPoint? localEndPoint,
            byte[] query, int timeoutMilliseconds, int maxInFlight, CancellationToken cancellationToken,
            bool waitForCanceledQueryDrain = false) {
            var key = new PoolKey(address, port, localEndPoint, false, string.Empty, false,
                SslProtocols.None, maxInFlight);
            return QueryAsync(key, query, timeoutMilliseconds, cancellationToken, waitForCanceledQueryDrain);
        }

        internal Task<byte[]> QueryTlsAsync(IPAddress address, int port, IPEndPoint? localEndPoint,
            string tlsServerName, bool ignoreCertificateErrors, SslProtocols protocols,
            byte[] query, int timeoutMilliseconds, int maxInFlight, CancellationToken cancellationToken,
            bool waitForCanceledQueryDrain = false, Configuration? tlsConfiguration = null) {
            var key = new PoolKey(address, port, localEndPoint, true, tlsServerName,
                ignoreCertificateErrors, protocols, maxInFlight, tlsConfiguration);
            return QueryAsync(key, query, timeoutMilliseconds, cancellationToken, waitForCanceledQueryDrain);
        }

        private async Task<byte[]> QueryAsync(PoolKey key, byte[] query, int timeoutMilliseconds,
            CancellationToken cancellationToken, bool waitForCanceledQueryDrain) {
            ThrowIfDisposed();
            if (query == null) throw new ArgumentNullException(nameof(query));
            if (query.Length < 2 || query.Length > ushort.MaxValue) {
                throw new ArgumentException("A stream DNS query must contain a transaction ID and fit in 65535 octets.", nameof(query));
            }
            if (timeoutMilliseconds <= 0) throw new ArgumentOutOfRangeException(nameof(timeoutMilliseconds));

            // A repeated query keeps its slot, so it never moves to another connection that died at the same time.
            key = ChooseSlot(key);
            var deadline = CancellationTokenSource.CreateLinkedTokenSource(cancellationToken);
            deadline.CancelAfter(timeoutMilliseconds);
            var route = new QueryRoute();
            var secondRoute = new QueryRoute();
            Task<byte[]>? first = null;
            Task<byte[]>? second = null;
            try {
                first = SendAsync(key, query, timeoutMilliseconds, cancellationToken, deadline.Token,
                    waitForCanceledQueryDrain, route);
                // A connection can die without closing, for example after sleep or a network change. When a
                // reused one has sent nothing for half the timeout, the query is also sent on a new one.
                Task silence = Task.Delay(Math.Max(1, timeoutMilliseconds / 2), deadline.Token);
                if (await Task.WhenAny(first, silence).ConfigureAwait(false) == first
                    || deadline.IsCancellationRequested
                    || !TryDetachSilentConnection(route, out DnsStreamConnection? silent)) {
                    return await first.ConfigureAwait(false);
                }
                // An extra connection that did not open or answer may be one the server does not serve. The first one does.
                PoolKey secondKey = silent!.Key.WithSlot(0);
                if (_connections.TryGetValue(secondKey, out DnsStreamConnection? shared)
                    && shared.WasConnectedBefore(route.Started) && !shared.HasReceivedSince(route.Started)) {
                    // All connections may have died together, for example after sleep, so the copy gets a new one.
                    Replace(shared);
                }
                second = SendAsync(secondKey, query, timeoutMilliseconds, cancellationToken, deadline.Token,
                    waitForCanceledQueryDrain, secondRoute);
                ObserveFault(first);
                ObserveFault(second);
                Task<byte[]> winner = await Task.WhenAny(first, second).ConfigureAwait(false);
                if (winner.Status != TaskStatus.RanToCompletion) {
                    winner = winner == first ? second : first;
                }
                byte[] response = await winner.ConfigureAwait(false);
                if (winner == first) {
                    // Other lookups share the new connection, and canceling the copy there could break it. The copy
                    // runs until its reply or deadline, but is not sent again.
                    secondRoute.Superseded = true;
                    return response;
                }
                // The first copy is not canceled either: its connection may work again, or it may already be on the
                // shared one. It only stops trying again.
                route.Superseded = true;
                if (!silent.HasReceivedSince(route.Started)) {
                    // The new connection answered and the old one is still silent. Its other queries move over too.
                    silent.Retire(new DnsStreamConnectionException("The DNS stream connection stopped answering."));
                }
                return response;
            } catch (OperationCanceledException) when (!cancellationToken.IsCancellationRequested
                && deadline.IsCancellationRequested) {
                throw new TimeoutException(
                    $"The DNS stream query timed out after {timeoutMilliseconds} milliseconds.");
            } catch (DnsStreamConnectionException exception) when (!cancellationToken.IsCancellationRequested
                && deadline.IsCancellationRequested) {
                throw new TimeoutException(
                    $"The DNS stream query timed out after {timeoutMilliseconds} milliseconds.", exception);
            } finally {
                // Every copy counts as part of one unanswered query until all of their IDs are free again.
                Task released = Task.WhenAll(WaitForReleaseAsync(first, route), WaitForReleaseAsync(second, secondRoute));
                if (!released.IsCompleted) {
                    TrackAbandonedQuery(released);
                }
                _ = released.ContinueWith(_ => {
                    // Stops the timer that waits for a silent connection.
                    deadline.Cancel();
                    deadline.Dispose();
                }, CancellationToken.None, TaskContinuationOptions.ExecuteSynchronously, TaskScheduler.Default);
            }
        }

        /// <summary>
        /// Picks one of a few shared connections to the server. Many servers answer the queries on a connection one
        /// after another, so another one is opened once the earlier ones are busy.
        /// </summary>
        private PoolKey ChooseSlot(PoolKey key) {
            // A fixed local port allows only one connection, and a low limit asks for little parallel work.
            if (key.LocalPort != 0 || key.MaxInFlight <= QueriesBeforeNextConnection) {
                return key;
            }
            PoolKey best = key;
            int fewest = int.MaxValue;
            for (int slot = 0; slot < MaximumSharedConnections; slot++) {
                PoolKey candidate = key.WithSlot(slot);
                int inFlight = _connections.TryGetValue(candidate, out DnsStreamConnection? connection) ? connection.InFlight : 0;
                if (inFlight < QueriesBeforeNextConnection) {
                    return candidate;
                }
                if (inFlight < fewest) {
                    fewest = inFlight;
                    best = candidate;
                }
            }
            return best;
        }

        /// <summary>Sends one query, and sends it again when its connection closes before the reply arrives.</summary>
        private async Task<byte[]> SendAsync(PoolKey key, byte[] query, int timeoutMilliseconds,
            CancellationToken cancellationToken, CancellationToken deadlineToken, bool waitForCanceledQueryDrain, QueryRoute route) {
            const int maximumAttempts = 3;
            bool useDedicated = false;
            for (int attempt = 1; ; attempt++) {
                ThrowIfDisposed();
                bool dedicated = useDedicated;
                DnsStreamConnection connection;
                if (dedicated) {
                    connection = new DnsStreamConnection(key, _connectOverride, _writeOverride);
                    Detach(connection);
                } else {
                    connection = _connections.GetOrAdd(key,
                        item => new DnsStreamConnection(item, _connectOverride, _writeOverride));
                }
                if (Volatile.Read(ref _disposed) != 0) {
                    TryRemoveConnection(key, connection);
                    connection.Dispose();
                    ThrowIfDisposed();
                }
                route.Connection = connection;
                try {
                    return await connection.QueryAsync(
                            query, timeoutMilliseconds, cancellationToken, deadlineToken, waitForCanceledQueryDrain,
                            ending => route.AbandonedQuery = ending)
                        .ConfigureAwait(false);
                } catch (DnsStreamConnectionException exception) {
                    connection.Retire(exception);
                    TryRemoveConnection(key, connection);
                    if (route.Superseded
                        || deadlineToken.IsCancellationRequested
                        || !IsRetryableConnectionFailure(exception)) {
                        throw;
                    }
                    if (key.Slot != 0) {
                        // The server may limit connections per client, by refusing or by closing the extra ones.
                        // The query starts over on the first connection, as if there were no other.
                        key = key.WithSlot(0);
                        attempt = 0;
                        continue;
                    }
                    if (dedicated
                        || attempt == maximumAttempts
                        || (attempt == maximumAttempts - 1 && !connection.WasConnected)) {
                        throw;
                    }
                    // Some servers close after one reply and drop every other query on the connection. Sharing the
                    // next connection would lose queries again. A fixed local port allows only one connection.
                    useDedicated = key.LocalPort == 0
                        && (connection.HasReceivedSince(route.Started) || attempt == maximumAttempts - 1);
                } finally {
                    if (dedicated) {
                        connection.CloseWhenIdle();
                    }
                }
            }
        }

        private static async Task WaitForReleaseAsync(Task? query, QueryRoute route) {
            if (query == null) {
                return;
            }
            await Task.WhenAny(query).ConfigureAwait(false);
            if (route.AbandonedQuery is Task draining) {
                await Task.WhenAny(draining).ConfigureAwait(false);
            }
        }

        private bool TryDetachSilentConnection(QueryRoute route, out DnsStreamConnection? connection) {
            connection = route.Connection;
            // A fixed local port allows only one connection.
            if (connection == null || connection.Key.LocalPort != 0
                || (connection.Key.Slot == 0 && !connection.WasConnectedBefore(route.Started))
                || connection.HasReceivedSince(route.Started)) {
                return false;
            }
            Replace(connection);
            return true;
        }

        /// <summary>Makes later queries open a new connection. Queries already sent on this one can still be answered.</summary>
        private void Replace(DnsStreamConnection connection) {
            // Another query may have replaced it first.
            if (TryRemoveConnection(connection.Key, connection)) {
                Detach(connection);
                connection.CloseWhenIdle();
            }
        }

        private void Detach(DnsStreamConnection connection) {
            _detached[connection] = 0;
            _ = connection.Closed.ContinueWith(_ => _detached.TryRemove(connection, out byte _), CancellationToken.None,
                TaskContinuationOptions.ExecuteSynchronously, TaskScheduler.Default);
            if (Volatile.Read(ref _disposed) != 0) {
                connection.Dispose();
            }
        }

        private static void ObserveFault(Task task) =>
            _ = task.ContinueWith(item => _ = item.Exception, CancellationToken.None,
                TaskContinuationOptions.OnlyOnFaulted | TaskContinuationOptions.ExecuteSynchronously, TaskScheduler.Default);

        /// <summary>The connection that currently carries a query, and when the query started.</summary>
        private sealed class QueryRoute {
            private DnsStreamConnection? _connection;
            private Task? _abandonedQuery;
            private int _superseded;
            internal long Started { get; } = Stopwatch.GetTimestamp();
            internal DnsStreamConnection? Connection {
                get => Volatile.Read(ref _connection);
                set => Volatile.Write(ref _connection, value);
            }

            /// <summary>Whether another copy was answered, so this one must not be sent again.</summary>
            internal bool Superseded {
                get => Volatile.Read(ref _superseded) != 0;
                set => Volatile.Write(ref _superseded, value ? 1 : 0);
            }

            /// <summary>Completes when the abandoned query was answered late or its connection was retired.</summary>
            internal Task? AbandonedQuery {
                get => Volatile.Read(ref _abandonedQuery);
                set => Volatile.Write(ref _abandonedQuery, value);
            }
        }

        /// <summary>
        /// Hands out one query that was abandoned outside the scope of a running lookup, as a task that completes when it is answered late or its
        /// connection is retired. Each query is handed out once.
        /// </summary>
        internal Task? TakeAbandonedQuery() {
            foreach (KeyValuePair<Task, byte> item in _abandoned) {
                if (_abandoned.TryRemove(item.Key, out _)) return item.Key;
            }
            return null;
        }

        private void TrackAbandonedQuery(Task ending) {
            if (AbandonedQueryScope.TryAdd(ending)) {
                return;
            }
            _abandoned[ending] = 0;
            _ = ending.ContinueWith(task => _abandoned.TryRemove(task, out _), CancellationToken.None,
                TaskContinuationOptions.ExecuteSynchronously, TaskScheduler.Default);
        }

        private void ThrowIfDisposed() {
            if (Volatile.Read(ref _disposed) != 0) throw new ObjectDisposedException(nameof(DnsStreamConnectionPool));
        }

        private bool TryRemoveConnection(PoolKey key, DnsStreamConnection connection) =>
            ((ICollection<KeyValuePair<PoolKey, DnsStreamConnection>>)_connections).Remove(
                new KeyValuePair<PoolKey, DnsStreamConnection>(key, connection));

        private static bool IsRetryableConnectionFailure(Exception exception) {
            for (Exception? current = exception; current != null; current = current.InnerException) {
                if (current is AuthenticationException) return false;
            }
            return true;
        }

        public void Dispose() {
            if (Interlocked.Exchange(ref _disposed, 1) != 0) return;
            foreach (DnsStreamConnection connection in _connections.Values) {
                connection.Dispose();
            }
            _connections.Clear();
            foreach (DnsStreamConnection connection in _detached.Keys) {
                connection.Dispose();
            }
            _detached.Clear();
        }

        public ValueTask DisposeAsync() {
            Dispose();
            return default;
        }

        internal readonly struct PoolKey : IEquatable<PoolKey> {
            internal PoolKey(IPAddress address, int port, IPEndPoint? localEndPoint, bool useTls,
                string tlsServerName, bool ignoreCertificateErrors, SslProtocols protocols, int maxInFlight, Configuration? tlsConfiguration = null) {
                Address = address ?? throw new ArgumentNullException(nameof(address));
                Port = port;
                LocalAddress = localEndPoint?.Address;
                LocalPort = localEndPoint?.Port ?? 0;
                UseTls = useTls;
                TlsServerName = DnsTlsCertificateTrust.NormalizeAuthenticationName(tlsServerName ?? string.Empty);
                IgnoreCertificateErrors = ignoreCertificateErrors;
                Protocols = protocols;
                MaxInFlight = maxInFlight > 0 ? maxInFlight : throw new ArgumentOutOfRangeException(nameof(maxInFlight));
                TrustConfiguration = tlsConfiguration;
                TrustPolicyKey = tlsConfiguration?.TlsTrustPolicyKey ?? string.Empty;
                Slot = 0;
            }

            private PoolKey(in PoolKey key, int slot) {
                this = key;
                Slot = slot;
            }

            internal PoolKey WithSlot(int slot) => new(this, slot);

            /// <summary>Which of the shared connections to the same server this is.</summary>
            internal int Slot { get; }

            internal IPAddress Address { get; }
            internal int Port { get; }
            internal IPAddress? LocalAddress { get; }
            internal int LocalPort { get; }
            internal bool UseTls { get; }
            internal string TlsServerName { get; }
            internal bool IgnoreCertificateErrors { get; }
            internal SslProtocols Protocols { get; }
            internal int MaxInFlight { get; }
            internal Configuration? TrustConfiguration { get; }
            internal string TrustPolicyKey { get; }
            internal IPEndPoint? LocalEndPoint => LocalAddress == null ? null : new IPEndPoint(LocalAddress, LocalPort);

            public bool Equals(PoolKey other) =>
                Slot == other.Slot && Address.Equals(other.Address) && Port == other.Port &&
                Equals(LocalAddress, other.LocalAddress) && LocalPort == other.LocalPort &&
                UseTls == other.UseTls &&
                string.Equals(TlsServerName, other.TlsServerName, StringComparison.OrdinalIgnoreCase) &&
                IgnoreCertificateErrors == other.IgnoreCertificateErrors && Protocols == other.Protocols &&
                MaxInFlight == other.MaxInFlight && string.Equals(TrustPolicyKey, other.TrustPolicyKey, StringComparison.Ordinal);

            public override bool Equals(object? obj) => obj is PoolKey other && Equals(other);

            public override int GetHashCode() {
                unchecked {
                    int hash = Address.GetHashCode();
                    hash = (hash * 397) ^ Port;
                    hash = (hash * 397) ^ Slot;
                    hash = (hash * 397) ^ (LocalAddress?.GetHashCode() ?? 0);
                    hash = (hash * 397) ^ LocalPort;
                    hash = (hash * 397) ^ UseTls.GetHashCode();
                    hash = (hash * 397) ^ StringComparer.OrdinalIgnoreCase.GetHashCode(TlsServerName);
                    hash = (hash * 397) ^ IgnoreCertificateErrors.GetHashCode();
                    hash = (hash * 397) ^ (int)Protocols;
                    hash = (hash * 397) ^ MaxInFlight;
                    hash = (hash * 397) ^ StringComparer.Ordinal.GetHashCode(TrustPolicyKey);
                    return hash;
                }
            }
        }

        private sealed class DnsStreamConnection : IDisposable {
            private const int CanceledQueryDrainMilliseconds = 250;
            private const int ReadBufferSize = 4096;
            private readonly PoolKey _key;
            private readonly ConcurrentDictionary<ushort, PendingQuery> _pending = new();
            private readonly object _reservationGate = new();
            private readonly SemaphoreSlim _connectGate = new(1, 1);
            private readonly SemaphoreSlim _writeGate = new(1, 1);
            private readonly SemaphoreSlim _capacity;
            private readonly object _transportLock = new();
            private readonly Func<TcpClient, IPAddress, int, int, CancellationToken, Task>? _connectOverride;
            private readonly Func<Stream, byte[], CancellationToken, Task>? _writeOverride;
            private TcpClient? _client;
            private Stream? _stream;
            private CancellationTokenSource? _lifetime;
            private Task? _readerTask;
            private int _faulted;
            private int _retired;
            private int _disposed;
            private int _closeWhenIdle;
            private long _connectedAt;
            private long _lastReceivedAt;
            private readonly TaskCompletionSource<bool> _closed = new(TaskCreationOptions.RunContinuationsAsynchronously);

            internal DnsStreamConnection(PoolKey key,
                Func<TcpClient, IPAddress, int, int, CancellationToken, Task>? connectOverride,
                Func<Stream, byte[], CancellationToken, Task>? writeOverride) {
                _key = key;
                _capacity = new SemaphoreSlim(key.MaxInFlight, key.MaxInFlight);
                _connectOverride = connectOverride;
                _writeOverride = writeOverride;
            }

            /// <summary>Completes when the connection has failed or was closed.</summary>
            internal Task Closed => _closed.Task;

            internal PoolKey Key => _key;

            internal int InFlight => _key.MaxInFlight - _capacity.CurrentCount;

            internal bool WasConnected => Volatile.Read(ref _connectedAt) != 0;

            internal bool WasConnectedBefore(long timestamp) {
                long connectedAt = Volatile.Read(ref _connectedAt);
                return connectedAt != 0 && connectedAt < timestamp;
            }

            internal bool HasReceivedSince(long timestamp) => Volatile.Read(ref _lastReceivedAt) >= timestamp;

            /// <summary>Closes the connection as soon as no query waits on it.</summary>
            internal void CloseWhenIdle() {
                Volatile.Write(ref _closeWhenIdle, 1);
                CloseIfIdle();
            }

            private void CloseIfIdle() {
                if (Volatile.Read(ref _closeWhenIdle) != 0 && _pending.IsEmpty) {
                    Fault(new DnsStreamConnectionException("The DNS stream connection was replaced."));
                }
            }

            internal async Task<byte[]> QueryAsync(byte[] query, int timeoutMilliseconds,
                CancellationToken cancellationToken, CancellationToken deadlineToken, bool waitForCanceledQueryDrain,
                Action<Task> onAbandoned) {
                ThrowIfUnavailable();
                await _capacity.WaitAsync(deadlineToken).ConfigureAwait(false);
                bool capacityOwnedByPendingQuery = false;
                try {
                    await EnsureConnectedAsync(timeoutMilliseconds, deadlineToken).ConfigureAwait(false);
                    ushort transactionId = (ushort)((query[0] << 8) | query[1]);
                    PendingQuery pending = await ReserveTransactionIdAsync(transactionId, deadlineToken)
                        .ConfigureAwait(false);
                    capacityOwnedByPendingQuery = true;

                    try {
                        await WriteQueryAsync(query, timeoutMilliseconds, deadlineToken, pending).ConfigureAwait(false);
                    } catch (OperationCanceledException) when (deadlineToken.IsCancellationRequested) {
                        pending.Completion.TrySetCanceled();
                        if (pending.WriteStarted) {
                            Fault(new DnsStreamConnectionException(
                                "Writing the framed DNS query was canceled after the stream write began."));
                        } else if (TryRemovePending(transactionId, pending)) {
                            pending.ReleaseReservation();
                            CloseIfIdle();
                        }
                        throw;
                    } catch (Exception exception) {
                        var failure = ToConnectionException(exception, "Writing the framed DNS query failed.");
                        pending.Completion.TrySetException(failure);
                        Fault(failure);
                        // A peer may finish its reply and close while WriteAsync/FlushAsync
                        // is unwinding. The reader already owns that complete response;
                        // a late stream error must not replace it or trigger a duplicate query.
                        if (pending.Completion.Task.Status == TaskStatus.RanToCompletion) {
                            return await pending.Completion.Task.ConfigureAwait(false);
                        }
                        throw failure;
                    }

                    Task timeoutTask = Task.Delay(Timeout.Infinite, deadlineToken);
                    Task completed = await Task.WhenAny(pending.Completion.Task, timeoutTask).ConfigureAwait(false);
                    if (completed == pending.Completion.Task || pending.Completion.Task.IsCompleted) {
                        return await pending.Completion.Task.ConfigureAwait(false);
                    }

                    // Release the caller's slot while protecting its ID. Reservation admission
                    // also bounds all unanswered queries, including abandoned ones; a saturated
                    // quarantine or a waiter for this ID retires the stream immediately.
                    pending.Completion.TrySetCanceled();
                    pending.ReleaseCapacity();
                    onAbandoned(RetireUndrainedQueryAsync(transactionId, pending, timeoutMilliseconds));
                    // Waiting after the query's own timeout would double it.
                    if (waitForCanceledQueryDrain && cancellationToken.IsCancellationRequested) {
                        // The reservation outlives this wait, so a caller that cancels is not held for a silent server.
                        await Task.WhenAny(pending.ReservationReleased.Task, Task.Delay(CanceledQueryDrainMilliseconds)).ConfigureAwait(false);
                    }
                    cancellationToken.ThrowIfCancellationRequested();
                    deadlineToken.ThrowIfCancellationRequested();
                    throw new TimeoutException($"The DNS stream query timed out after {timeoutMilliseconds} milliseconds.");
                } finally {
                    if (!capacityOwnedByPendingQuery) {
                        _capacity.Release();
                    }
                }
            }

            private async Task RetireUndrainedQueryAsync(ushort transactionId, PendingQuery pending, int timeoutMilliseconds) {
                using var drainDeadline = new CancellationTokenSource();
                Task delay = Task.Delay(timeoutMilliseconds, drainDeadline.Token);
                try {
                    if (await Task.WhenAny(pending.ReservationReleased.Task, delay).ConfigureAwait(false) == delay
                        && _pending.TryGetValue(transactionId, out PendingQuery? current) && ReferenceEquals(current, pending)) {
                        Fault(new DnsStreamConnectionException("An abandoned DNS query did not receive its late response before the drain deadline."));
                    }
                } finally {
                    drainDeadline.Cancel();
                }
            }

            private async Task<PendingQuery> ReserveTransactionIdAsync(ushort transactionId,
                CancellationToken cancellationToken) {
                while (true) {
                    ThrowIfUnavailable();
                    var pending = new PendingQuery(_capacity);
                    PendingQuery? existing;
                    bool retire;
                    lock (_reservationGate) {
                        ThrowIfUnavailable();
                        _pending.TryGetValue(transactionId, out existing);
                        retire = existing?.Completion.Task.IsCanceled == true || _pending.Count >= _key.MaxInFlight;
                        if (!retire && _pending.TryAdd(transactionId, pending)) return pending;
                    }
                    if (retire) {
                        var failure = new DnsStreamConnectionException("Abandoned DNS queries require a fresh connection before admitting more work.");
                        Fault(failure);
                        throw failure;
                    }
                    if (existing != null) {
                        try {
                            // An abandoned query still owns its ID, but must wake an already
                            // queued caller so admission can retire and replace this stream.
                            await WaitWithCancellationAsync(Task.WhenAny(existing.Completion.Task,
                                existing.ReservationReleased.Task), cancellationToken)
                                .ConfigureAwait(false);
                        } catch (OperationCanceledException) when (cancellationToken.IsCancellationRequested) {
                            throw;
                        } catch {
                            // Completion/release is a signal only; retry atomic admission.
                        }
                    }
                }
            }

            private async Task EnsureConnectedAsync(int timeoutMilliseconds, CancellationToken cancellationToken) {
                ThrowIfUnavailable();
                if (_stream != null && Volatile.Read(ref _faulted) == 0) return;
                await _connectGate.WaitAsync(cancellationToken).ConfigureAwait(false);
                try {
                    ThrowIfUnavailable();
                    if (_stream != null && Volatile.Read(ref _faulted) == 0) return;
                    CloseTransport();

                    TcpClient client = DnsWireResolveTcp.TcpClientFactory(_key.Address.AddressFamily);
                    Stream? stream = null;
                    try {
                        // Otherwise a query waits until the server acknowledged the one before it.
                        client.NoDelay = true;
                        SocketBinding.Bind(client.Client, _key.LocalEndPoint, _key.Address.AddressFamily);
                        if (_connectOverride == null) {
                            await ConnectAsync(client, _key.Address, _key.Port, timeoutMilliseconds,
                                cancellationToken).ConfigureAwait(false);
                        } else {
                            await _connectOverride(client, _key.Address, _key.Port, timeoutMilliseconds,
                                cancellationToken).ConfigureAwait(false);
                        }
                        stream = client.GetStream();
                        if (_key.UseTls) {
                            var sslStream = new SslStream(stream, false,
                                (_, certificate, chain, errors) => _key.IgnoreCertificateErrors
                                    || DnsTlsCertificateTrust.Validate(certificate, chain, errors, _key.TlsServerName,
                                        _key.TrustConfiguration?.TlsTrustAnchors,
                                        _key.TrustConfiguration?.TlsRevocationMode ?? System.Security.Cryptography.X509Certificates.X509RevocationMode.Online));
                            stream = sslStream;
                            await AuthenticateAsync(sslStream, _key.TlsServerName, _key.Protocols,
                                timeoutMilliseconds, cancellationToken).ConfigureAwait(false);
                        }

                        lock (_transportLock) {
                            ThrowIfUnavailable();
                            var lifetime = new CancellationTokenSource();
                            _client = client;
                            _stream = stream;
                            _lifetime = lifetime;
                            Volatile.Write(ref _faulted, 0);
                            Volatile.Write(ref _connectedAt, Stopwatch.GetTimestamp());
                            CancellationToken lifetimeToken = lifetime.Token;
                            _readerTask = Task.Run(() => ReadLoopAsync(stream, lifetimeToken));
                        }
                    } catch (OperationCanceledException) when (cancellationToken.IsCancellationRequested) {
                        stream?.Dispose();
                        client.Dispose();
                        throw;
                    } catch (Exception exception) {
                        stream?.Dispose();
                        client.Dispose();
                        throw ToConnectionException(exception, $"Connecting to {_key.Address}:{_key.Port} failed.");
                    }
                } finally {
                    _connectGate.Release();
                }
            }

            private async Task WriteQueryAsync(byte[] query, int timeoutMilliseconds,
                CancellationToken cancellationToken, PendingQuery pending) {
                await _writeGate.WaitAsync(cancellationToken).ConfigureAwait(false);
                try {
                    Stream stream = _stream ?? throw new DnsStreamConnectionException("The DNS stream is not connected.");
                    var frame = new byte[query.Length + 2];
                    frame[0] = (byte)(query.Length >> 8);
                    frame[1] = (byte)query.Length;
                    Buffer.BlockCopy(query, 0, frame, 2, query.Length);
                    pending.MarkWriteStarted();
                    if (_writeOverride == null) {
                        await WaitWithTimeoutAsync(
                            stream.WriteAsync(frame, 0, frame.Length, cancellationToken),
                            timeoutMilliseconds,
                            cancellationToken,
                            "Writing to the DNS stream").ConfigureAwait(false);
                        await WaitWithTimeoutAsync(stream.FlushAsync(cancellationToken), timeoutMilliseconds,
                            cancellationToken, "Flushing the DNS stream").ConfigureAwait(false);
                    } else {
                        await _writeOverride(stream, frame, cancellationToken).ConfigureAwait(false);
                    }
                } finally {
                    _writeGate.Release();
                }
            }

            private async Task ReadLoopAsync(Stream stream, CancellationToken cancellationToken) {
                try {
                    // One read can bring several replies.
                    var buffer = new byte[ReadBufferSize];
                    int start = 0;
                    int end = 0;
                    while (!cancellationToken.IsCancellationRequested) {
                        int required = 2;
                        if (end - start >= 2) {
                            int messageLength = (buffer[start] << 8) | buffer[start + 1];
                            if (messageLength < 2) {
                                throw new DnsStreamConnectionException("A DNS stream response is shorter than its transaction ID.");
                            }
                            required += messageLength;
                        }
                        if (required == 2 || end - start < required) {
                            if (buffer.Length - start < required) {
                                byte[] target = buffer.Length < required ? new byte[required] : buffer;
                                Buffer.BlockCopy(buffer, start, target, 0, end - start);
                                buffer = target;
                                end -= start;
                                start = 0;
                            }
                            int read = await stream.ReadAsync(buffer, end, buffer.Length - end, cancellationToken)
                                .ConfigureAwait(false);
                            if (read == 0) {
                                throw new EndOfStreamException("Stream ended before the declared DNS message length.");
                            }
                            end += read;
                            continue;
                        }
                        var response = new byte[required - 2];
                        Buffer.BlockCopy(buffer, start + 2, response, 0, response.Length);
                        start += required;
                        if (start == end) {
                            start = 0;
                            end = 0;
                        }
                        Volatile.Write(ref _lastReceivedAt, Stopwatch.GetTimestamp());
                        ushort transactionId = (ushort)((response[0] << 8) | response[1]);
                        if (_pending.TryRemove(transactionId, out PendingQuery? pending)) {
                            pending.Completion.TrySetResult(response);
                            pending.ReleaseReservation();
                            CloseIfIdle();
                        }
                        // An unmatched response can be a late response for a canceled/timed-out query.
                        // It is consumed but cannot complete another transaction.
                    }
                } catch (OperationCanceledException) when (cancellationToken.IsCancellationRequested) {
                    // Expected when the owning client or this connection is disposed.
                } catch (Exception exception) {
                    Fault(ToConnectionException(exception, "Reading a framed DNS response failed."));
                }
            }

            private void Fault(DnsStreamConnectionException exception) {
                lock (_reservationGate) {
                    Volatile.Write(ref _retired, 1);
                    if (Interlocked.Exchange(ref _faulted, 1) != 0) return;
                }
                CloseTransport();
                foreach (var item in _pending) {
                    if (TryRemovePending(item.Key, item.Value)) {
                        PendingQuery pending = item.Value;
                        pending.Completion.TrySetException(exception);
                        pending.ReleaseReservation();
                    }
                }
                _closed.TrySetResult(true);
            }

            private void CloseTransport() {
                CancellationTokenSource? lifetime;
                Stream? stream;
                TcpClient? client;
                lock (_transportLock) {
                    lifetime = Interlocked.Exchange(ref _lifetime, null);
                    stream = Interlocked.Exchange(ref _stream, null);
                    client = Interlocked.Exchange(ref _client, null);
                    _readerTask = null;
                }
                try { lifetime?.Cancel(); } catch (ObjectDisposedException) { }
                try { stream?.Dispose(); } catch { }
                try { client?.Dispose(); } catch { }
                lifetime?.Dispose();
            }

            private void ThrowIfDisposed() {
                if (Volatile.Read(ref _disposed) != 0) throw new ObjectDisposedException(nameof(DnsStreamConnection));
            }

            private void ThrowIfUnavailable() {
                ThrowIfDisposed();
                if (Volatile.Read(ref _retired) != 0) {
                    throw new DnsStreamConnectionException("The DNS stream connection has been retired after a transport failure.");
                }
            }

            internal void Retire(DnsStreamConnectionException exception) => Fault(exception);

            public void Dispose() {
                lock (_reservationGate) {
                    if (Interlocked.Exchange(ref _disposed, 1) != 0) return;
                }
                CloseTransport();
                var exception = new ObjectDisposedException(nameof(DnsStreamConnection));
                foreach (var item in _pending) {
                    if (TryRemovePending(item.Key, item.Value)) {
                        PendingQuery pending = item.Value;
                        pending.Completion.TrySetException(exception);
                        pending.ReleaseReservation();
                    }
                }
                _closed.TrySetResult(true);
                // Queries may still be unwinding and releasing these semaphores. Their managed
                // wait handles are never allocated unless requested, so leave final reclamation to GC.
            }

            private static async Task ConnectAsync(TcpClient client, IPAddress address, int port,
                int timeoutMilliseconds, CancellationToken cancellationToken) {
                using var deadline = CancellationTokenSource.CreateLinkedTokenSource(cancellationToken);
                deadline.CancelAfter(timeoutMilliseconds);
#if NET5_0_OR_GREATER
                try {
                    await client.ConnectAsync(address, port, deadline.Token).ConfigureAwait(false);
                } catch (OperationCanceledException) {
                    cancellationToken.ThrowIfCancellationRequested();
                    throw new TimeoutException($"Connection to {address}:{port} timed out after {timeoutMilliseconds} milliseconds.");
                }
#else
                Task connectTask = client.ConnectAsync(address, port);
                Task completed = await Task.WhenAny(connectTask, Task.Delay(Timeout.Infinite, deadline.Token))
                    .ConfigureAwait(false);
                if (completed != connectTask) {
                    cancellationToken.ThrowIfCancellationRequested();
                    throw new TimeoutException($"Connection to {address}:{port} timed out after {timeoutMilliseconds} milliseconds.");
                }
                await connectTask.ConfigureAwait(false);
#endif
            }

            private static async Task AuthenticateAsync(SslStream stream, string host, SslProtocols protocols,
                int timeoutMilliseconds, CancellationToken cancellationToken) {
#if NET8_0_OR_GREATER
                Task authentication = stream.AuthenticateAsClientAsync(new SslClientAuthenticationOptions {
                    TargetHost = host,
                    EnabledSslProtocols = protocols,
                    ApplicationProtocols = new List<SslApplicationProtocol> { new("dot") },
                    // Match the previous native check flag; the stream callback owns the captured trust policy.
                    CertificateRevocationCheckMode = System.Security.Cryptography.X509Certificates.X509RevocationMode.NoCheck
                }, cancellationToken);
#else
                Task authentication = stream.AuthenticateAsClientAsync(host, null, protocols, false);
#endif
                await WaitWithTimeoutAsync(
                    authentication,
                    timeoutMilliseconds,
                    cancellationToken,
                    $"TLS authentication with {host}").ConfigureAwait(false);
            }

            private static async Task WaitWithTimeoutAsync(Task task, int timeoutMilliseconds,
                CancellationToken cancellationToken, string operationName) {
                if (task.IsCompleted) {
                    await task.ConfigureAwait(false);
                    return;
                }
                using var deadline = CancellationTokenSource.CreateLinkedTokenSource(cancellationToken);
                deadline.CancelAfter(timeoutMilliseconds);
                Task completed = await Task.WhenAny(task, Task.Delay(Timeout.Infinite, deadline.Token))
                    .ConfigureAwait(false);
                if (completed != task) {
                    cancellationToken.ThrowIfCancellationRequested();
                    throw new TimeoutException($"{operationName} timed out after {timeoutMilliseconds} milliseconds.");
                }
                await task.ConfigureAwait(false);
            }

            private static async Task WaitWithCancellationAsync(Task task, CancellationToken cancellationToken) {
                if (task.IsCompleted) {
                    await task.ConfigureAwait(false);
                    return;
                }
                Task completed = await Task.WhenAny(task, Task.Delay(Timeout.Infinite, cancellationToken))
                    .ConfigureAwait(false);
                if (completed != task) throw new OperationCanceledException(cancellationToken);
                await task.ConfigureAwait(false);
            }

            private static DnsStreamConnectionException ToConnectionException(Exception exception, string message) =>
                exception as DnsStreamConnectionException ?? new DnsStreamConnectionException(message, exception);

            private bool TryRemovePending(ushort transactionId, PendingQuery pending) =>
                ((ICollection<KeyValuePair<ushort, PendingQuery>>)_pending).Remove(
                    new KeyValuePair<ushort, PendingQuery>(transactionId, pending));

            private sealed class PendingQuery {
                private readonly SemaphoreSlim _capacity;
                private int _reservationReleased;
                private int _capacityReleased;
                private int _writeStarted;
                internal PendingQuery(SemaphoreSlim capacity) =>
                    _capacity = capacity ?? throw new ArgumentNullException(nameof(capacity));
                internal TaskCompletionSource<byte[]> Completion { get; } =
                    new(TaskCreationOptions.RunContinuationsAsynchronously);
                internal TaskCompletionSource<bool> ReservationReleased { get; } =
                    new(TaskCreationOptions.RunContinuationsAsynchronously);
                internal bool WriteStarted => Volatile.Read(ref _writeStarted) != 0;
                internal void MarkWriteStarted() => Volatile.Write(ref _writeStarted, 1);
                internal void ReleaseReservation() {
                    if (Interlocked.Exchange(ref _reservationReleased, 1) != 0) return;
                    ReleaseCapacity();
                    ReservationReleased.TrySetResult(true);
                }
                internal void ReleaseCapacity() {
                    if (Interlocked.Exchange(ref _capacityReleased, 1) == 0) _capacity.Release();
                }
            }
        }
    }

    internal sealed class DnsStreamConnectionException : IOException {
        internal DnsStreamConnectionException(string message) : base(message) { }
        internal DnsStreamConnectionException(string message, Exception innerException) : base(message, innerException) { }
    }
}
