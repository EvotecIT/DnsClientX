using System.Collections.Generic;
using System.Threading;
using System.Threading.Tasks;

namespace DnsClientX;

/// <summary>
/// Collects the stream queries that one lookup leaves unanswered, such as a repeated copy or a DNSSEC key query, so
/// that its endpoint slot stays taken until all of them have ended.
/// </summary>
internal sealed class AbandonedQueryScope {
    private static readonly AsyncLocal<AbandonedQueryScope?> CurrentScope = new();
    private readonly object _gate = new();
    private readonly List<Task> _queries = new();
    private bool _closed;

    /// <summary>Starts a scope for the calling async method and everything it calls.</summary>
    internal static AbandonedQueryScope Begin() {
        var scope = new AbandonedQueryScope();
        CurrentScope.Value = scope;
        return scope;
    }

    /// <summary>Adds a query to the scope of the current lookup, unless that lookup has already ended.</summary>
    internal static bool TryAdd(Task ending) => CurrentScope.Value?.Add(ending) == true;

    /// <summary>Ends the scope and returns a task that completes with its last query, or null when it has none.</summary>
    internal Task? Close() {
        lock (_gate) {
            _closed = true;
            return _queries.Count == 0 ? null : Task.WhenAll(_queries);
        }
    }

    private bool Add(Task ending) {
        lock (_gate) {
            if (!_closed) {
                _queries.Add(ending);
            }
            return !_closed;
        }
    }
}
