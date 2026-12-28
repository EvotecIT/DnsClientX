using System;
using System.Threading;
using System.Threading.Tasks;

namespace DnsClientX {
    /// <summary>
    /// Sends DNS UPDATE messages using TCP transport.
    /// </summary>
    internal static class DnsWireUpdateTcp {
        internal static Task<DnsResponse> SendUpdateAsync(DnsUpdateBatch batch, bool debug,
            Configuration configuration, CancellationToken cancellationToken) =>
            SendAsync(key => DnsUpdateMessage.CreateBatchMessage(batch, key), configuration.Hostname!, configuration.Port,
                debug, configuration, cancellationToken);

        /// <summary>
        /// Sends a DNS UPDATE message to add or modify a record.
        /// </summary>
        /// <param name="dnsServer">Server address.</param>
        /// <param name="port">Server port.</param>
        /// <param name="zone">Zone to update.</param>
        /// <param name="name">Record name.</param>
        /// <param name="type">Record type.</param>
        /// <param name="data">Record data.</param>
        /// <param name="ttl">Record TTL.</param>
        /// <param name="debug">Whether debugging is enabled.</param>
        /// <param name="endpointConfiguration">Endpoint settings.</param>
        /// <param name="cancellationToken">Token used to cancel the request.</param>
        /// <returns>Response from the DNS server.</returns>
        internal static Task<DnsResponse> UpdateRecordAsync(string dnsServer, int port, string zone, string name, DnsRecordType type, string data, int ttl, bool debug, Configuration endpointConfiguration, CancellationToken cancellationToken) =>
            SendAsync(key => DnsUpdateMessage.CreateAddMessage(zone, name, type, data, ttl, key), dnsServer, port, debug, endpointConfiguration, cancellationToken);

        /// <summary>
        /// Sends a DNS UPDATE message to delete a record.
        /// </summary>
        /// <param name="dnsServer">Server address.</param>
        /// <param name="port">Server port.</param>
        /// <param name="zone">Zone containing the record.</param>
        /// <param name="name">Record name.</param>
        /// <param name="type">Record type.</param>
        /// <param name="debug">Whether debugging is enabled.</param>
        /// <param name="endpointConfiguration">Endpoint settings.</param>
        /// <param name="cancellationToken">Token used to cancel the request.</param>
        /// <returns>Response from the DNS server.</returns>
        internal static Task<DnsResponse> DeleteRecordAsync(string dnsServer, int port, string zone, string name, DnsRecordType type, bool debug, Configuration endpointConfiguration, CancellationToken cancellationToken) =>
            SendAsync(key => DnsUpdateMessage.CreateDeleteRrsetMessage(zone, name, type, key), dnsServer, port, debug, endpointConfiguration, cancellationToken);

        internal static Task<DnsResponse> DeleteRecordValueAsync(string dnsServer, int port, string zone,
            string name, DnsRecordType type, string data, bool debug, Configuration endpointConfiguration,
            CancellationToken cancellationToken) =>
            SendAsync(key => DnsUpdateMessage.CreateDeleteValueMessage(zone, name, type, data, key), dnsServer, port, debug, endpointConfiguration, cancellationToken);

        private static async Task<DnsResponse> SendAsync(Func<DnsTsigAuthenticator?, DnsUpdateRequestMessage> create,
            string dnsServer, int port, bool debug, Configuration configuration, CancellationToken cancellationToken) {
            if (configuration.GssTsig != null) {
                if (configuration.TsigKey != null) {
                    throw new InvalidOperationException("Use either TsigKey or GssTsig to sign updates, not both.");
                }
                // Finds a wrong server name or record before anything is sent.
                configuration.GssTsig.GetServerName(dnsServer);
                create(null);
            }
            DnsUpdateRequestMessage message = default;
            if (configuration.GssTsig == null) {
                message = create(configuration.TsigKey);
            }
            var resolution = await DnsServerResolver.ResolveAsync(dnsServer, configuration, cancellationToken).ConfigureAwait(false);
            if (resolution.Address == null) {
                throw resolution.CreateException();
            }
            // The login and the update go to the same address, because only that server knows the login.
            string address = resolution.Address.ToString();
            Task<byte[]> Send(byte[] data) => DnsWireResolveTcp.SendQueryOverTcp(data, address, port, configuration.TimeOut,
                cancellationToken, configuration.LocalEndPoint);

            using GssTsigSession? session = configuration.GssTsig == null ? null
                : await GssTsigSession.EstablishAsync(configuration.GssTsig, dnsServer, Send, cancellationToken).ConfigureAwait(false);
            if (session != null) {
                message = create(session);
            }
            byte[] reply = await Send(message.WireData).ConfigureAwait(false);
            DnsTsigAuthenticator? key = session ?? (DnsTsigAuthenticator?)configuration.TsigKey;
            if (key != null) {
                DnsTsig.VerifyResponse(reply, message.TransactionId, key, message.TsigMac);
            }
            DnsResponse response = await DnsWire.DeserializeDnsUpdateResponse(reply, debug, message.TransactionId, message.Zone).ConfigureAwait(false);
            response.AddServerDetails(configuration);
            response.UsedTransport = Transport.Tcp;
            return response;
        }
    }
}
