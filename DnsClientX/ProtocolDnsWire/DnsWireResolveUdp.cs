using System;
using System.Net.Sockets;
using System.Net;
using System.Threading.Tasks;
using System.Threading;

namespace DnsClientX {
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
        /// <param name="clientPool">Optional pool that reuses connected UDP sockets owned by a high-level client.</param>
        /// <param name="streamConnectionPool">Optional owner for persistent TCP fallback connections.</param>
        /// <returns>The DNS response.</returns>
        /// <exception cref="ArgumentNullException"></exception>
        internal static async Task<DnsResponse> ResolveWireFormatUdp(string dnsServer, int port, string name, DnsRecordType type, bool requestDnsSec, bool validateDnsSec, bool debug, Configuration endpointConfiguration, int maxRetries, CancellationToken cancellationToken, DnsUdpClientPool? clientPool = null, DnsStreamConnectionPool? streamConnectionPool = null) {
            if (string.IsNullOrEmpty(name)) throw new ArgumentNullException(nameof(name), "Name is null or empty.");

            var query = DnsWireQueryBuilder.BuildQuery(name, type, requestDnsSec, endpointConfiguration,
                checkingDisabled: endpointConfiguration.CheckingDisabled || validateDnsSec);
            var queryBytes = query.SerializeDnsWireFormat();

            if (debug) {
                // Print the DNS query bytes to the logger
                Settings.Logger.WriteDebug($"Query Name: " + name + " type: " + type);
                Settings.Logger.WriteDebug($"Sending query: {BitConverter.ToString(queryBytes)}");

                Settings.Logger.WriteDebug($"Transaction ID: {BitConverter.ToString(queryBytes, 0, 2)}");
                Settings.Logger.WriteDebug($"Flags: {BitConverter.ToString(queryBytes, 2, 2)}");
                Settings.Logger.WriteDebug($"Question count: {BitConverter.ToString(queryBytes, 4, 2)}");
                Settings.Logger.WriteDebug($"Answer count: {BitConverter.ToString(queryBytes, 6, 2)}");
                Settings.Logger.WriteDebug($"Authority records count: {BitConverter.ToString(queryBytes, 8, 2)}");
                Settings.Logger.WriteDebug($"Additional records count: {BitConverter.ToString(queryBytes, 10, 2)}");
                Settings.Logger.WriteDebug($"Question name: {BitConverter.ToString(queryBytes, 12, queryBytes.Length - 12 - 4)}");
                Settings.Logger.WriteDebug($"Question type: {BitConverter.ToString(queryBytes, queryBytes.Length - 4, 2)}");
                Settings.Logger.WriteDebug($"Question class: {BitConverter.ToString(queryBytes, queryBytes.Length - 2, 2)}");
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
                UdpClient? udpClient = null;
                DnsUdpClientPool.PoolKey poolKey = default;
                bool reusable = false;
                try {
                    if (clientPool != null) {
                        udpClient = clientPool.Rent(address!, port, endpointConfiguration.LocalEndPoint, out poolKey);
                    } else {
                        udpClient = new UdpClient(address!.AddressFamily);
                        SocketBinding.Bind(udpClient.Client, endpointConfiguration.LocalEndPoint, address.AddressFamily);
                    }
                    var responseBuffer = await SendQueryOverUdp(udpClient, queryBytes, address!, port, endpointConfiguration.TimeOut, cancellationToken, connect: clientPool == null, isReply: datagram => IsReplyTo(query, datagram)).ConfigureAwait(false);

                    reusable = true;
                    bool usedTcpFallback = endpointConfiguration.UseTcpFallback && IsTruncated(responseBuffer);
                    DnsResponse response;
                    if (!usedTcpFallback) {
                        response = await DnsWire.DeserializeDnsWireResponse(null, debug, responseBuffer, query).ConfigureAwait(false);
                    } else {
                        response = await DnsWireResolveTcp.ResolveWireFormatTcp(address.ToString(), port, name, type, requestDnsSec,
                            validateDnsSec, debug, endpointConfiguration, cancellationToken, streamConnectionPool).ConfigureAwait(false);
                        response.TruncatedUdpResponseBytes = responseBuffer.Length;
                    }
                    response.AddServerDetails(endpointConfiguration, usedTcpFallback ? Transport.Tcp : Transport.Udp);
                    return response;
                } catch (OperationCanceledException) when (cancellationToken.IsCancellationRequested) {
                    throw;
                } catch (Exception ex) {
                    lastException = ex;
                    if (attempt == maxRetries) break;
                } finally {
                    if (udpClient != null) {
                        if (clientPool != null) clientPool.Return(poolKey, udpClient, reusable);
                        else udpClient.Dispose();
                    }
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
        /// <param name="udpClient">Client used for sending the query.</param>
        /// <param name="query">Wire-format query bytes.</param>
        /// <param name="ipAddress"></param>
        /// <param name="port"></param>
        /// <param name="timeoutMilliseconds">Timeout in milliseconds.</param>
        /// <param name="cancellationToken">Token used to cancel the operation.</param>
        /// <param name="connect">Whether this method must connect an unconnected UDP client.</param>
        /// <param name="isReply">Recognizes the reply to this query. Other datagrams are ignored.</param>
        /// <returns>Raw DNS response bytes.</returns>
        internal static async Task<byte[]> SendQueryOverUdp(UdpClient udpClient, byte[] query, IPAddress ipAddress, int port, int timeoutMilliseconds, CancellationToken cancellationToken, bool connect = true, Func<byte[], bool>? isReply = null) {
            // The caller owns udpClient disposal; keep lifetime management in one place.
            if (connect) {
                var serverEndpoint = new IPEndPoint(ipAddress, port);
                udpClient.Connect(serverEndpoint);
            }

            using var cts = CancellationTokenSource.CreateLinkedTokenSource(cancellationToken);
            cts.CancelAfter(timeoutMilliseconds);
            Task<UdpReceiveResult>? receive = null;
            try {
                await SendAsync().ConfigureAwait(false);
                Task expired = Task.Delay(Timeout.Infinite, cts.Token);
                // UDP loses packets. The same query is sent once more halfway, while a late first reply still counts.
                Task? resend = timeoutMilliseconds >= MinimumTimeoutForResend ? Task.Delay(timeoutMilliseconds / 2, cts.Token) : null;
                receive = ReceiveAsync();
                while (!cts.IsCancellationRequested) {
                    Task completed = await Task.WhenAny(receive, resend ?? expired, expired).ConfigureAwait(false);
                    if (completed == receive) {
                        byte[] datagram = (await receive.ConfigureAwait(false)).Buffer;
                        // A duplicate, late or forged datagram must not replace the reply that is still on its way.
                        if (isReply == null || isReply(datagram)) return datagram;
                        receive = ReceiveAsync();
                    } else if (completed == resend && !cts.IsCancellationRequested) {
                        resend = null;
                        await SendAsync().ConfigureAwait(false);
                    }
                }
            } catch (OperationCanceledException) when (!cancellationToken.IsCancellationRequested) {
                // Reported as a timeout below.
            } finally {
                cts.Cancel();
                if (receive != null) ObserveFault(receive);
            }
            cancellationToken.ThrowIfCancellationRequested();
            throw new TimeoutException("The UDP query timed out.");

#if NET5_0_OR_GREATER
            Task SendAsync() => udpClient.SendAsync(query, cts.Token).AsTask();
            Task<UdpReceiveResult> ReceiveAsync() => udpClient.ReceiveAsync(cts.Token).AsTask();
#else
            Task SendAsync() => udpClient.SendAsync(query, query.Length);
            Task<UdpReceiveResult> ReceiveAsync() => udpClient.ReceiveAsync();
#endif
        }

        private const int MinimumTimeoutForResend = 1000;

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
