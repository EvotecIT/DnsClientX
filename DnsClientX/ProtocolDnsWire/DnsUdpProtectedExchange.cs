using System;
using System.Diagnostics;
using System.Linq;
using System.Net;
using System.Net.Sockets;
using System.Threading;
using System.Threading.Tasks;

namespace DnsClientX;

/// <summary>Builds the query. Repeated calls differ only in the transaction ID and the added EDNS options.</summary>
internal delegate DnsMessage DnsUdpQueryFactory(ushort? transactionId, EdnsOption[]? additionalOptions);

/// <summary>A reply matched to its query. With <paramref name="RetryOverTcp"/> the server has to be asked over TCP.</summary>
internal sealed record DnsUdpProtectedReply(DnsMessage Query, byte[] Message, bool RetryOverTcp);

/// <summary>
/// Sends the UDP lookups of <see cref="ClientX"/> with DNS cookies and random query-name case, and checks both on the
/// reply. Direct probes through <see cref="DnsWireQueryClient"/> do not come through here.
/// </summary>
internal static class DnsUdpProtectedExchange {
    private const int FormatError = 1;
    private const int NotImplemented = 4;
    // 65,535 octets less the IPv4 and UDP headers.
    private const int MaximumPayload = 65507;

    internal static async Task<DnsUdpProtectedReply> QueryAsync(DnsUdpQueryFactory build, IPAddress server, int port,
        Configuration configuration, bool debug, CancellationToken cancellationToken) {
        var clock = Stopwatch.StartNew();
        bool allowCookie = configuration.UseDnsCookies && AllowsAutomaticCookie(configuration.EdnsOptions);
        // What a reply suggested about the server. It counts for this lookup only, until a new query confirms it.
        bool caseOptional = false;
        bool cookieOptional = false;
        DnsUdpCookie? rejectedCookie = null;
        bool sawBadCookie = false;
        int timeout = configuration.TimeOut;
        // Each repetition gives something up for this lookup or uses the one retry after BADCOOKIE, so this ends.
        while (true) {
            using UdpClient client = SocketBinding.CreateUdpClient(server.AddressFamily, configuration.LocalEndPoint);
            SocketBinding.ConnectUdp(client, new IPEndPoint(server, port));
            DnsUdpServerState state = DnsUdpServerState.Get(((IPEndPoint)client.Client.LocalEndPoint!).Address, server, port);

            DnsMessage plain = build(null, null);
            byte[] plainBytes = plain.SerializeDnsWireFormat();
            DnsUdpCookie? cookie = allowCookie ? state.GetCookie() : null;
            byte[] sent = cookie == null
                ? (byte[])plainBytes.Clone()
                : build(plain.TransactionId, new EdnsOption[] { new CookieOption(cookie) }).SerializeDnsWireFormat();
            if (cookie != null && sent.Length > MaximumPayload) {
                cookie = null;
                sent = (byte[])plainBytes.Clone();
            }
            bool cookieExpected = cookie is { Expected: true } && !cookieOptional;
            byte[] repeated = sent;
            bool randomized = configuration.RandomizeQueryNameCase && state.RandomizeCase;
            if (randomized) {
                DnsQueryNameCase.Randomize(sent);
            }
            if (cookie is { Server: null }) {
                // Some servers and middleboxes drop queries with EDNS or with a cookie, so the repeated query has
                // only the EDNS settings of the caller, if there are any.
                repeated = (byte[])plainBytes.Clone();
                DnsQueryNameCase.Copy(sent, repeated);
            }
            if (debug) {
                Settings.Logger.WriteDebug($"Sending query: {BitConverter.ToString(sent)}");
            }

            DnsUdpExchangeResult result;
            try {
                result = await DnsWireResolveUdp.ExchangeAsync(client, sent, repeated, timeout, Judge, cancellationToken).ConfigureAwait(false);
            } catch (TimeoutException) when (cookie is { Server: not null }) {
                // The way to the server may drop cookies now. Repeating this query without one would give up the
                // protection after every lost packet, so the next query starts over as the first one to this server.
                state.ForgetServerCookie(cookie);
                throw;
            }
            byte[] reply = result.Message;
            byte[]? replyCookie = cookie == null ? null : ReadCookie(reply);

            if (result.Verdict == DnsUdpReplyVerdict.Doubtful) {
                // Only this reply came, so the server may work this way. It is asked again with a new ID and port
                // instead of trusting the reply, so a forged one gains nothing.
                if (ChangesCase(reply)) {
                    caseOptional = true;
                }
                if (cookieExpected && replyCookie == null) {
                    cookieOptional = true;
                }
            } else if (cookie != null && replyCookie == null && RejectsCookies(reply)) {
                rejectedCookie = cookie;
                allowCookie = false;
            } else {
                bool silent = cookie is { Server: null } && replyCookie == null && result.Repeated;
                // Later lookups leave a protection out only after a complete reply with our question. Any other is
                // returned, but proves nothing about the server.
                bool confirms = (silent || caseOptional || cookieOptional || rejectedCookie != null)
                    && await IsCompleteAsync(plain, reply).ConfigureAwait(false);
                if (cookie != null && replyCookie != null) {
                    state.LearnCookie(cookie, replyCookie);
                } else if (confirms && silent && cookie != null) {
                    state.CookieGotNoReply(cookie);
                }
                // Another lookup may have turned cookies off since the first BADCOOKIE, so the retry may have none.
                bool badCookie = (cookie != null || sawBadCookie) && IsBadCookie(reply);
                if (!badCookie || sawBadCookie) {
                    // A second reply, to a new ID and port, showed the same.
                    if (confirms && caseOptional && ChangesCase(reply)) {
                        state.StopRandomizingCase();
                    }
                    if (confirms && cookieOptional && cookie != null && replyCookie == null) {
                        state.MakeCookieOptional(cookie);
                    }
                    if (confirms && rejectedCookie != null && !RejectsCookies(reply)) {
                        state.StopCookies(rejectedCookie);
                    }
                    if (randomized) {
                        DnsQueryNameCase.Restore(sent, plainBytes, reply);
                    }
                    // RFC 7873 section 5.3: a second BADCOOKIE means that UDP will not work here.
                    return new DnsUdpProtectedReply(plain, reply, badCookie && configuration.UseTcpFallback);
                }
                sawBadCookie = true;
            }

            if (configuration.TimeOut > 0) {
                timeout = (int)Math.Max(0, configuration.TimeOut - clock.ElapsedMilliseconds);
                if (timeout == 0) {
                    throw new TimeoutException("The UDP query timed out.");
                }
            }

            bool ChangesCase(byte[] datagram) => randomized && (datagram[4] != 0 || datagram[5] != 0)
                && !DnsQueryNameCase.IsRepeated(sent, datagram);

            DnsUdpReplyVerdict Judge(byte[] datagram) {
                if (!DnsWireResolveUdp.IsReplyTo(plain, datagram)) {
                    return DnsUdpReplyVerdict.Ignore;
                }
                byte[]? received = cookie == null ? null : ReadCookie(datagram);
                if (received != null) {
                    // The client cookie is 64 random bits. A match proves more than the case of the name.
                    return CookieOption.IsValidResponseLength(received.Length)
                        && received.Take(CookieOption.MinCookieLength).SequenceEqual(cookie!.Client)
                        ? DnsUdpReplyVerdict.Accept : DnsUdpReplyVerdict.Ignore;
                }
                // Nothing from a truncated reply is used when TCP follows, and its OPT record may be cut off.
                if (configuration.UseTcpFallback && DnsWireResolveUdp.IsTruncated(datagram)) {
                    return DnsUdpReplyVerdict.Accept;
                }
                return cookieExpected || (!caseOptional && ChangesCase(datagram))
                    ? DnsUdpReplyVerdict.Doubtful : DnsUdpReplyVerdict.Accept;
            }
        }
    }

    // A cookie or EDNS setting from the caller is sent as given.
    internal static bool AllowsAutomaticCookie(EdnsOptions? options) => options == null
        || (options.EnableEdns && options.Cookie is not { Length: > 0 } && !options.Options.Exists(option => option.Code == CookieOption.OptionCode));

    private static async Task<bool> IsCompleteAsync(DnsMessage query, byte[] reply) {
        // The parser also accepts an error without a question.
        if (DnsWireResolveUdp.IsTruncated(reply) || !DnsWireMessageParser.TryParseQuestion(reply, 0, out _)) {
            return false;
        }
        try {
            await DnsWire.DeserializeDnsWireResponse(null, false, reply, query).ConfigureAwait(false);
            return true;
        } catch (DnsClientException) {
            return false;
        }
    }

    private static byte[]? ReadCookie(byte[] message) =>
        DnsWireMessageParser.TryReadEdnsOption(message, CookieOption.OptionCode, out byte[]? cookie) ? cookie : null;

    // Servers without EDNS answer FORMERR or NOTIMP (RFC 6891 section 7).
    private static bool RejectsCookies(byte[] reply) =>
        (reply[3] & 0x0F) is FormatError or NotImplemented || IsBadCookie(reply);

    private static bool IsBadCookie(byte[] reply) =>
        (reply[3] & 0x0F) == ((int)DnsResponseCode.BadCookie & 0x0F)
        && DnsWireMessageParser.TryReadExtendedResponseCode(reply, out int code) && code == (int)DnsResponseCode.BadCookie;
}
