using System;
using System.Collections.Generic;
using System.Diagnostics;
using System.Linq;
using System.Net.Http;
using System.Threading;

namespace DnsClientX;

public partial class ClientX {
    private const int MaxRetainedHttpClients = 8;
    private readonly Dictionary<HttpClient, int> _httpClientUseCounts = new();
    // When each server last answered on a client. An entry without an answer means it was used and stayed silent.
    private readonly Dictionary<(HttpClient Client, string Host), long> _httpAnswerTimes = new();
    // Replaced clients whose last requests are still running.
    private readonly HashSet<HttpClient> _retiredHttpClients = new();

    private HttpClientLease AcquireHttpClient(Configuration configuration, bool certificatePolicy) {
        lock (_lock) {
            HttpClient client = GetClient(configuration, certificatePolicy);
            _httpClientUseCounts.TryGetValue(client, out int count);
            _httpClientUseCounts[client] = count + 1;
            string host = $"{configuration.Hostname}:{configuration.Port}";
            return new HttpClientLease(this, client, host, _httpAnswerTimes.ContainsKey((client, host)));
        }
    }

    private void ReleaseHttpClient(HttpClient client) {
        lock (_lock) {
            if (!_httpClientUseCounts.TryGetValue(client, out int count)) return;
            if (count == 1) _httpClientUseCounts.Remove(client);
            else _httpClientUseCounts[client] = count - 1;
            if (count == 1 && _retiredHttpClients.Remove(client)) {
                client.Dispose();
            }
            TrimManagedHttpClients(Client);
        }
    }

    // A pooled HTTP/2 or HTTP/3 connection can die without closing, for example after sleep or a network
    // change, and HttpClient keeps sending requests to it. When a server that was used before has sent nothing
    // since this lookup began, later lookups get a new client. A server that only stalls one name keeps its own.
    private void RecordHttpOutcome(HttpClient client, string host, bool usedBefore, long started, DnsResponse response) {
        lock (_lock) {
            if (response.ErrorCode is not (DnsQueryErrorCode.Timeout or DnsQueryErrorCode.Network)) {
                RecordHttpAnswer(client, host);
                return;
            }
            if (!_managedClients.Contains(client)) {
                return;
            }
            _httpAnswerTimes.TryGetValue((client, host), out long lastAnswer);
            _httpAnswerTimes[(client, host)] = lastAnswer;
            if (response.ErrorCode != DnsQueryErrorCode.Timeout || !usedBefore || lastAnswer >= started) {
                return;
            }
            ForgetHttpClient(client);
            if (ReferenceEquals(Client, client)) {
                Client = null;
            }
            // The caller's lease is still open, so releasing the last lease disposes the client.
            _retiredHttpClients.Add(client);
        }
    }

    private void RecordHttpAnswer(HttpClient client, string host) {
        lock (_lock) {
            if (_managedClients.Contains(client)) {
                _httpAnswerTimes[(client, host)] = Stopwatch.GetTimestamp();
            }
        }
    }

    private void ForgetHttpClient(HttpClient client) {
        _managedClients.Remove(client);
        _clientTlsPolicies.Remove(client);
        foreach (DnsSelectionStrategy strategy in _clients.Where(item => ReferenceEquals(item.Value, client)).Select(item => item.Key).ToArray()) {
            _clients.Remove(strategy);
        }
        foreach (var key in _httpAnswerTimes.Keys.Where(item => ReferenceEquals(item.Client, client)).ToArray()) {
            _httpAnswerTimes.Remove(key);
        }
    }

    // Call only under the ownership lock. Concurrent requests may temporarily exceed the idle
    // pool bound; releasing their leases reclaims superseded clients without aborting requests.
    private void TrimManagedHttpClients(HttpClient? selected) {
        if (_managedClients.Count <= MaxRetainedHttpClients) return;
        foreach (HttpClient candidate in _managedClients.ToArray()) {
            if (ReferenceEquals(candidate, selected) || _httpClientUseCounts.ContainsKey(candidate)) continue;
            ForgetHttpClient(candidate);
            candidate.Dispose();
            if (_managedClients.Count <= MaxRetainedHttpClients) break;
        }
    }

    private sealed class HttpClientLease : IDisposable {
        private ClientX? _owner;
        private readonly string _host;
        private readonly bool _usedBefore;
        private readonly long _started = Stopwatch.GetTimestamp();
        internal HttpClientLease(ClientX owner, HttpClient client, string host, bool usedBefore) {
            _owner = owner;
            Client = client;
            _host = host;
            _usedBefore = usedBefore;
        }
        internal HttpClient Client { get; }
        /// <summary>The server sent something, even if it was not a usable DNS response.</summary>
        internal void RecordAnswer(ClientX owner) => owner.RecordHttpAnswer(Client, _host);
        internal void RecordOutcome(DnsResponse response) =>
            _owner?.RecordHttpOutcome(Client, _host, _usedBefore, _started, response);
        public void Dispose() => Interlocked.Exchange(ref _owner, null)?.ReleaseHttpClient(Client);
    }
}
