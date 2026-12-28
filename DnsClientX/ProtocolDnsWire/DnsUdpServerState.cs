using System;
using System.Collections.Generic;
using System.Diagnostics;
using System.Linq;
using System.Net;

namespace DnsClientX;

/// <summary>
/// What is known about one UDP server as seen from one local address: its DNS cookies (RFC 7873, RFC 9018) and which
/// protections it cannot handle. Shared by all clients in the process, because many of them live for a single lookup.
/// </summary>
internal sealed class DnsUdpServerState {
    /// <summary>How long a server is treated as unable to handle a protection before it is tried again.</summary>
    internal static readonly TimeSpan AdaptationLifetime = TimeSpan.FromMinutes(15);
    // RFC 7873 section 7.1 recommends replacing client cookies about once a day.
    private static readonly TimeSpan CookieLifetime = TimeSpan.FromHours(24);
    private const int MaximumServers = 4096;
    // One late or lost reply is ordinary packet loss. Two in a row suggest that queries with a cookie are dropped.
    private const int SilentQueriesBeforeAdapting = 2;

    // The local address is part of the key: reusing a client cookie from another address would let servers link the two.
    private static readonly Dictionary<(IPAddress Local, IPAddress Server, int Port), DnsUdpServerState> Servers = new();

    private readonly object _gate = new();
    private byte[] _clientCookie = Array.Empty<byte>();
    private byte[]? _serverCookie;
    private int _silentQueries;
    private double _cookieExpires;
    private double _cookiesOffUntil;
    private double _cookieOptionalUntil;
    private double _caseOffUntil;
    private double _lastUsed;

    internal static DnsUdpServerState Get(IPAddress local, IPAddress server, int port) {
        double now = Now;
        lock (Servers) {
            if (!Servers.TryGetValue((local, server, port), out DnsUdpServerState? state)) {
                if (Servers.Count >= MaximumServers) {
                    foreach (var key in Servers.OrderBy(entry => entry.Value._lastUsed).Take(MaximumServers / 4).Select(entry => entry.Key).ToArray()) {
                        Servers.Remove(key);
                    }
                }
                Servers[(local, server, port)] = state = new DnsUdpServerState();
            }
            state._lastUsed = now;
            return state;
        }
    }

    internal bool RandomizeCase { get { lock (_gate) return Now >= _caseOffUntil; } }

    /// <summary>Gets the cookie to send, or null when the server cannot handle cookies.</summary>
    internal DnsUdpCookie? GetCookie() {
        lock (_gate) {
            double now = Now;
            if (now < _cookiesOffUntil) {
                return null;
            }
            if (now >= _cookieExpires) {
                _clientCookie = DnsRandomBytes.Create(CookieOption.MinCookieLength);
                _serverCookie = null;
                _cookieExpires = now + CookieLifetime.TotalSeconds;
            }
            return new DnsUdpCookie(_clientCookie, _serverCookie, _serverCookie != null && now >= _cookieOptionalUntil);
        }
    }

    /// <summary>Remembers the server part of a cookie whose client part was already checked.</summary>
    internal void LearnCookie(DnsUdpCookie sent, byte[] received) {
        lock (_gate) {
            _silentQueries = 0;
            if (received.Length > CookieOption.MinCookieLength && ReferenceEquals(sent.Client, _clientCookie)) {
                _serverCookie = received.Skip(CookieOption.MinCookieLength).ToArray();
            }
        }
    }

    /// <summary>Drops a server cookie that got no reply, unless a newer one has arrived since.</summary>
    internal void ForgetServerCookie(DnsUdpCookie sent) {
        lock (_gate) {
            if (ReferenceEquals(sent.Server, _serverCookie)) {
                _serverCookie = null;
            }
        }
    }

    /// <summary>Counts a query with a cookie that got no reply until it was repeated without one.</summary>
    internal void CookieGotNoReply(DnsUdpCookie sent) {
        lock (_gate) {
            // A cookie that arrived after this query was sent shows that the server does answer them.
            if (_serverCookie != null || !ReferenceEquals(sent.Client, _clientCookie)) {
                return;
            }
            if (++_silentQueries >= SilentQueriesBeforeAdapting) {
                StopCookiesCore();
            }
        }
    }

    /// <summary>Leaves cookies out for a while, unless the client or server cookie has changed since this one was sent.</summary>
    internal void StopCookies(DnsUdpCookie sent) {
        lock (_gate) {
            if (ReferenceEquals(sent.Client, _clientCookie) && ReferenceEquals(sent.Server, _serverCookie)) {
                StopCookiesCore();
            }
        }
    }

    /// <summary>Accepts replies without a cookie from a server that used to send one, unless a newer one has arrived.</summary>
    internal void MakeCookieOptional(DnsUdpCookie sent) {
        lock (_gate) {
            if (ReferenceEquals(sent.Server, _serverCookie)) {
                _cookieOptionalUntil = Now + AdaptationLifetime.TotalSeconds;
            }
        }
    }

    internal void StopRandomizingCase() {
        lock (_gate) {
            _caseOffUntil = Now + AdaptationLifetime.TotalSeconds;
        }
    }

    private void StopCookiesCore() {
        _silentQueries = 0;
        _serverCookie = null;
        _cookiesOffUntil = Now + AdaptationLifetime.TotalSeconds;
    }

    // Monotonic, and never zero or below, so that unset times are always in the past.
    private static double Now => Stopwatch.GetTimestamp() / (double)Stopwatch.Frequency;
}

/// <summary>The cookie for one query. <paramref name="Expected"/> means that a reply without a cookie is suspicious.</summary>
internal sealed record DnsUdpCookie(byte[] Client, byte[]? Server, bool Expected);
