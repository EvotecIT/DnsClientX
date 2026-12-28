using System;
using System.Buffers;
using System.Net.Sockets;
using System.Net;
using System.Threading.Tasks;
using System.Threading;

namespace DnsClientX {
    /// <summary>What to do with a received datagram.</summary>
    internal enum DnsUdpReplyVerdict { Ignore, Accept, Doubtful }

    /// <summary>The datagram that ended an exchange, and whether the query had been sent a second time by then.</summary>
    internal sealed record DnsUdpExchangeResult(byte[] Message, DnsUdpReplyVerdict Verdict, bool Repeated);

    /// <summary>
    /// Performs DNS resolution over UDP using the DNS wire protocol.
    /// </summary>
    internal class DnsWireResolveUdp {
        /// <summary>
        /// Sends a DNS query in wire format using DNS over UDP (53) and returns the response.
        /// </summary>
        /// <param name="dnsServer"></param>
        /// <param name="port"></param>
        /// <param name="name"></param>
        /// <param name="type"></param>
        /// <param name="requestDnsSec"></param>
        /// <param name="validateDnsSec"></param>
        /// <param name="debug"></param>
        /// <param name="endpointConfiguration">Provide configuration so it can be added to Question for display purposes</param>
        /// <param name="maxRetries">Maximum number of retry attempts.</param>
        /// <param name="cancellationToken">Token used to cancel the operation.</param>
        /// <param name="streamConnectionPool">Optional owner for persistent TCP fallback connections.</param>
        /// <returns>The DNS response.</returns>
        /// <exception cref="ArgumentNullException"></exception>
        internal static async Task<DnsResponse> ResolveWireFormatUdp(string dnsServer, int port, string name, DnsRecordType type, bool requestDnsSec, bool validateDnsSec, bool debug, Configuration endpointConfiguration, int maxRetries, CancellationToken cancellationToken, DnsStreamConnectionPool? streamConnectionPool = null) {
            if (string.IsNullOrEmpty(name)) throw new ArgumentNullException(nameof(name), "Name is null or empty.");

            DnsMessage Build(ushort? transactionId, EdnsOption[]? additionalOptions) => DnsWireQueryBuilder.BuildQuery(
                name, type, requestDnsSec, endpointConfiguration,
                checkingDisabled: endpointConfiguration.CheckingDisabled || validateDnsSec, transactionId, additionalOptions);
            // Reject invalid names and options before any network access.
            Build(null, null).SerializeDnsWireFormat();

            if (debug) {
                Settings.Logger.WriteDebug($"Query Name: {name} type: {type}");
            }

            var resolution = await DnsServerResolver.ResolveAsync(dnsServer, endpointConfiguration, cancellationToken)
                .ConfigureAwait(false);
            var (address, resolveError) = resolution;
            if (address == null) {
                DnsResponse invalidAddress = new DnsResponse {
                    Questions = [
                        new DnsQuestion {
                            Name = name,
                            RequestFormat = DnsRequestFormat.DnsOverUDP,        
                            Type = type,
                            OriginalName = name
                        }
                    ],
                    Status = DnsResponseCode.ServerFailure,
                    ErrorCode = resolution.ErrorCode,
                    Exception = resolution.Exception
                };
                invalidAddress.AddServerDetails(endpointConfiguration);
                invalidAddress.Error = resolveError ?? $"Invalid DNS server '{dnsServer}'.";
                return invalidAddress;
            }

            Exception? lastException = null;
            for (int attempt = 1; attempt <= Math.Max(1, maxRetries); attempt++) {
                try {
                    DnsUdpProtectedReply reply = await DnsUdpProtectedExchange.QueryAsync(
                        Build, address!, port, endpointConfiguration, debug, cancellationToken).ConfigureAwait(false);

                    bool truncated = endpointConfiguration.UseTcpFallback && IsTruncated(reply.Message);
                    bool usedTcpFallback = truncated || reply.RetryOverTcp;
                    DnsResponse response;
                    if (!usedTcpFallback) {
                        response = await DnsWire.DeserializeDnsWireResponse(null, debug, reply.Message, reply.Query).ConfigureAwait(false);
                    } else {
                        response = await DnsWireResolveTcp.ResolveWireFormatTcp(address.ToString(), port, name, type, requestDnsSec,
                            validateDnsSec, debug, endpointConfiguration, cancellationToken, streamConnectionPool).ConfigureAwait(false);
                        if (truncated) {
                            response.TruncatedUdpResponseBytes = reply.Message.Length;
                        }
                    }
                    response.AddServerDetails(endpointConfiguration, usedTcpFallback ? Transport.Tcp : Transport.Udp);
                    return response;
                } catch (OperationCanceledException) when (cancellationToken.IsCancellationRequested) {
                    throw;
                } catch (Exception ex) {
                    lastException = ex;
                    if (attempt == maxRetries) break;
                }
            }

            DnsResponseCode responseCode;
            if (lastException?.InnerException is WebException webEx && webEx.Status == WebExceptionStatus.ConnectFailure) {
                responseCode = DnsResponseCode.Refused;
            } else if (lastException is TimeoutException) {
                responseCode = DnsResponseCode.ServerFailure;
            } else {
                responseCode = DnsResponseCode.ServerFailure;
            }

            DnsResponse failure = new DnsResponse {
                Questions = [
                    new DnsQuestion() {
                        Name = name,
                        RequestFormat = DnsRequestFormat.DnsOverUDP,
                        Type = type,
                        OriginalName = name
                    }
                ],
                Status = responseCode,
                ErrorCode = lastException == null ? DnsQueryErrorCode.ServFail : DnsQueryDiagnostics.ClassifyFailure(lastException),
                Exception = lastException
            };
            failure.AddServerDetails(endpointConfiguration);
            failure.Error = $"Failed to query type {type} of \"{name}\" => {lastException?.Message + " " + lastException?.InnerException?.Message}";
            return failure;
        }


        /// <summary>
        /// Sends a DNS query over UDP and returns the response.
        /// </summary>
        /// <param name="socket">Socket used for sending the query.</param>
        /// <param name="query">Wire-format query bytes.</param>
        /// <param name="ipAddress"></param>
        /// <param name="port"></param>
        /// <param name="timeoutMilliseconds">Timeout in milliseconds.</param>
        /// <param name="cancellationToken">Token used to cancel the operation.</param>
        /// <param name="isReply">Recognizes the reply to this query. Other datagrams are ignored.</param>
        /// <returns>Raw DNS response bytes.</returns>
        internal static async Task<byte[]> SendQueryOverUdp(Socket socket, byte[] query, IPAddress ipAddress, int port, int timeoutMilliseconds, CancellationToken cancellationToken, Func<byte[], bool>? isReply = null) {
            // The caller owns socket disposal; keep lifetime management in one place.
            SocketBinding.ConnectUdp(socket, new IPEndPoint(ipAddress, port));
            DnsUdpExchangeResult result = await ExchangeAsync(socket, query, query, timeoutMilliseconds,
                datagram => isReply == null || isReply(datagram) ? DnsUdpReplyVerdict.Accept : DnsUdpReplyVerdict.Ignore,
                cancellationToken).ConfigureAwait(false);
            return result.Message;
        }

        /// <summary>
        /// Sends a query on a connected socket, once more halfway through the timeout, and waits for an accepted reply.
        /// A doubtful reply is returned only when no accepted one follows shortly after it.
        /// </summary>
        internal static async Task<DnsUdpExchangeResult> ExchangeAsync(Socket socket, byte[] query, byte[] repeatedQuery,
            int timeoutMilliseconds, Func<byte[], DnsUdpReplyVerdict> judge, CancellationToken cancellationToken) {
            using var cts = CancellationTokenSource.CreateLinkedTokenSource(cancellationToken);
            cts.CancelAfter(timeoutMilliseconds);
            byte[] buffer = ArrayPool<byte>.Shared.Rent(MaximumDatagram);
            Task<int>? receive = null;
            byte[]? doubtful = null;
            bool repeated = false;
            try {
                await SendAsync(query).ConfigureAwait(false);
                Task expired = Task.Delay(Timeout.Infinite, cts.Token);
                // UDP loses packets. The query is sent once more halfway, while a late first reply still counts. A short
                // timeout leaves no room for a plain repetition, but a different query may be the only one that is answered.
                bool resends = timeoutMilliseconds >= MinimumTimeoutForResend || !ReferenceEquals(query, repeatedQuery);
                Task? resend = resends ? Task.Delay(timeoutMilliseconds / 2, cts.Token) : null;
                Task? settled = null;
                receive = ReceiveAsync();
                while (!cts.IsCancellationRequested) {
                    Task completed = await Task.WhenAny(receive, settled ?? expired, resend ?? expired, expired).ConfigureAwait(false);
                    if (completed == receive) {
                        int length = await receive.ConfigureAwait(false);
                        receive = null;
                        byte[] datagram = new byte[length];
                        Buffer.BlockCopy(buffer, 0, datagram, 0, length);
                        // A duplicate, late or forged datagram must not replace the reply that is still on its way.
                        DnsUdpReplyVerdict verdict = judge(datagram);
                        if (verdict == DnsUdpReplyVerdict.Accept) {
                            return new DnsUdpExchangeResult(datagram, verdict, repeated);
                        }
                        if (verdict == DnsUdpReplyVerdict.Doubtful && doubtful == null) {
                            doubtful = datagram;
                            settled = Task.Delay(Math.Min(MaximumDoubtfulReplyDelay, timeoutMilliseconds / 8), cts.Token);
                        }
                        receive = ReceiveAsync();
                    } else if (completed == settled && !cts.IsCancellationRequested) {
                        break;
                    } else if (completed == resend && !cts.IsCancellationRequested) {
                        resend = null;
                        repeated = true;
                        await SendAsync(repeatedQuery).ConfigureAwait(false);
                    }
                }
            } catch (OperationCanceledException) when (!cancellationToken.IsCancellationRequested) {
                // Reported as a timeout below.
            } finally {
                cts.Cancel();
                if (receive == null) {
                    ArrayPool<byte>.Shared.Return(buffer);
                } else {
                    // The system can still write to the buffer, so nobody else may get it.
                    ObserveFault(receive);
                }
            }
            cancellationToken.ThrowIfCancellationRequested();
            if (doubtful != null) {
                return new DnsUdpExchangeResult(doubtful, DnsUdpReplyVerdict.Doubtful, repeated);
            }
            throw new TimeoutException("The UDP query timed out.");

#if NET5_0_OR_GREATER
            Task SendAsync(byte[] message) => socket.SendAsync(message, SocketFlags.None, cts.Token).AsTask();
            Task<int> ReceiveAsync() => socket.ReceiveAsync(buffer.AsMemory(), SocketFlags.None, cts.Token).AsTask();
#else
            Task SendAsync(byte[] message) => socket.SendAsync(new ArraySegment<byte>(message), SocketFlags.None);
            Task<int> ReceiveAsync() => socket.ReceiveAsync(new ArraySegment<byte>(buffer), SocketFlags.None);
#endif
        }

        private const int MaximumDatagram = 65535;
        private const int MinimumTimeoutForResend = 1000;
        // Long enough for the real reply when a forged one came first, short enough for the first query to a server.
        private const int MaximumDoubtfulReplyDelay = 250;

        /// <summary>Whether a datagram answers the query: same ID and, where the server repeats it, same question.</summary>
        internal static bool IsReplyTo(DnsMessage query, byte[] datagram) {
            // A response (QR) to a standard query (opcode 0).
            if (datagram.Length < 12 || (datagram[2] & 0xF8) != 0x80
                || ((datagram[0] << 8) | datagram[1]) != query.TransactionId) return false;
            bool hasQuestion = DnsWireMessageParser.TryParseQuestion(datagram, 0, out DnsWireQuestionInfo question);
            if (IsTruncated(datagram) && (!hasQuestion || datagram[4] != 0 || datagram[5] != 1)) {
                // The full parser never sees a cut-off reply, so a malformed one has to be left out here.
                return false;
            }
            // The full parser explains what is wrong with any other reply.
            if (!hasQuestion) return true;
            try {
                return question.Type == (ushort)query.Type && question.Class == query.QueryClass
                    && DnsWireNameCodec.Canonical(question.Name) == DnsWireNameCodec.Canonical(query.Name);
            } catch (ArgumentException) {
                return false;
            }
        }

        /// <summary>Whether the reply was cut off (TC). Its records may be incomplete, so this reads only the header.</summary>
        internal static bool IsTruncated(byte[] datagram) => datagram.Length > 2 && (datagram[2] & 0x02) != 0;

        private static void ObserveFault(Task task) {
            if (task == null) {
                return;
            }

            _ = task.ContinueWith(
                t => _ = t.Exception,
                TaskContinuationOptions.OnlyOnFaulted | TaskContinuationOptions.ExecuteSynchronously);
        }
    }
}
