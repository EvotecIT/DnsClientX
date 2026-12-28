using System;
using System.Net.Http;
using System.Threading;
using System.Threading.Tasks;

namespace DnsClientX {
    /// <summary>
    /// Partial <see cref="ClientX"/> class providing DNS UPDATE operations.
    /// </summary>
    /// <remarks>
    /// DNS UPDATE is described in <see href="https://www.rfc-editor.org/rfc/rfc2136">RFC 2136</see> and allows dynamic modification of zone data.
    /// Wire updates require an explicit UDP/TCP endpoint for a server authoritative for the zone.
    /// Built-in resolver profiles are rejected; the caller is responsible for selecting an authoritative server.
    /// </remarks>
    public partial class ClientX {
        /// <summary>
        /// Sends a DNS UPDATE request to add or modify a record in a zone.
        /// </summary>
        /// <param name="zone">Zone to update.</param>
        /// <param name="name">Record name.</param>
        /// <param name="type">Type of record. NXNAME is a denial bitmap signal and cannot be updated.</param>
        /// <param name="data">Record data.</param>
        /// <param name="ttl">Time to live for the record.</param>
        /// <param name="cancellationToken">Token used to cancel the operation.</param>
        /// <returns>DNS response returned by the server.</returns>
        /// <exception cref="DnsClientException">Thrown when the server returns an error.</exception>
        /// <exception cref="NotSupportedException">Thrown when wire UPDATE is attempted without an explicit UDP/TCP endpoint.</exception>
        public async Task<DnsResponse> UpdateRecordAsync(string zone, string name, DnsRecordType type, string data, int ttl = 300, CancellationToken cancellationToken = default) {
            ThrowIfDisposed();
            DnsUpdateMessage.ValidateRecordType(type);
            bool certificatePolicy = IgnoreCertificateErrors;
            if (string.IsNullOrEmpty(zone)) throw new ArgumentNullException(nameof(zone));
            if (string.IsNullOrEmpty(name)) throw new ArgumentNullException(nameof(name));
            if (ttl < 0) throw new ArgumentOutOfRangeException(nameof(ttl));
            Configuration queryConfiguration = EndpointConfiguration.CreateQuerySnapshot();
            DnsResponse response;
            if (queryConfiguration.RequestFormat == DnsRequestFormat.DnsOverHttpsJSONPOST) {
                if (queryConfiguration.TsigKey != null || queryConfiguration.GssTsig != null) throw new NotSupportedException("TSIG authenticates DNS wire UPDATE messages and cannot be applied to the provider-specific JSON update API.");
                DnsResponse? bootstrapFailure = await PrepareHttpBootstrapAsync(queryConfiguration, name, type, cancellationToken).ConfigureAwait(false);
                if (bootstrapFailure != null) response = bootstrapFailure;
                else {
                    using HttpClientLease lease = AcquireHttpClient(queryConfiguration, certificatePolicy);
                    response = await lease.Client.UpdateJsonFormatPost(zone, name, type, data, ttl, Debug, queryConfiguration, cancellationToken).ConfigureAwait(false);
                    lease.RecordOutcome(response);
                }
            } else {
                EnsureWireUpdateTarget(queryConfiguration);
                response = await DnsWireUpdateTcp.UpdateRecordAsync(queryConfiguration.Hostname!, queryConfiguration.Port, zone, name, type, data, ttl, Debug, queryConfiguration, cancellationToken).ConfigureAwait(false);
            }
            if (response.Status != DnsResponseCode.NoError) {
                throw new DnsClientException($"DNS update failed with {response.Status}", response);
            }
            return response;
        }

        /// <summary>
        /// Sends a DNS UPDATE request to delete a record from a zone.
        /// </summary>
        /// <param name="zone">Zone containing the record.</param>
        /// <param name="name">Record name.</param>
        /// <param name="type">Type of record. NXNAME is a denial bitmap signal and cannot be updated.</param>
        /// <param name="cancellationToken">Token used to cancel the operation.</param>
        /// <returns>DNS response returned by the server.</returns>
        /// <exception cref="DnsClientException">Thrown when the server returns an error.</exception>
        /// <exception cref="NotSupportedException">Thrown when wire UPDATE is attempted without an explicit UDP/TCP endpoint.</exception>
        public async Task<DnsResponse> DeleteRecordAsync(string zone, string name, DnsRecordType type, CancellationToken cancellationToken = default) {
            ThrowIfDisposed();
            DnsUpdateMessage.ValidateRecordType(type);
            bool certificatePolicy = IgnoreCertificateErrors;
            if (string.IsNullOrEmpty(zone)) throw new ArgumentNullException(nameof(zone));
            if (string.IsNullOrEmpty(name)) throw new ArgumentNullException(nameof(name));
            Configuration queryConfiguration = EndpointConfiguration.CreateQuerySnapshot();
            DnsResponse response;
            if (queryConfiguration.RequestFormat == DnsRequestFormat.DnsOverHttpsJSONPOST) {
                if (queryConfiguration.TsigKey != null || queryConfiguration.GssTsig != null) throw new NotSupportedException("TSIG authenticates DNS wire UPDATE messages and cannot be applied to the provider-specific JSON update API.");
                DnsResponse? bootstrapFailure = await PrepareHttpBootstrapAsync(queryConfiguration, name, type, cancellationToken).ConfigureAwait(false);
                if (bootstrapFailure != null) response = bootstrapFailure;
                else {
                    using HttpClientLease lease = AcquireHttpClient(queryConfiguration, certificatePolicy);
                    response = await lease.Client.DeleteJsonFormatPost(zone, name, type, Debug, queryConfiguration, cancellationToken).ConfigureAwait(false);
                    lease.RecordOutcome(response);
                }
            } else {
                EnsureWireUpdateTarget(queryConfiguration);
                response = await DnsWireUpdateTcp.DeleteRecordAsync(queryConfiguration.Hostname!, queryConfiguration.Port, zone, name, type, Debug, queryConfiguration, cancellationToken).ConfigureAwait(false);
            }
            if (response.Status != DnsResponseCode.NoError) {
                throw new DnsClientException($"DNS update failed with {response.Status}", response);
            }
            return response;
        }

        /// <summary>
        /// Deletes one exact RDATA value while preserving other records in the RRset.
        /// </summary>
        /// <param name="zone">Zone containing the record.</param>
        /// <param name="name">Record name.</param>
        /// <param name="type">Type of record. NXNAME is a denial bitmap signal and cannot be updated.</param>
        /// <param name="data">Exact record data to delete.</param>
        /// <param name="cancellationToken">Token used to cancel the operation.</param>
        /// <returns>DNS response returned by the server.</returns>
        /// <exception cref="DnsClientException">Thrown when the server returns an error.</exception>
        /// <exception cref="NotSupportedException">Thrown when deleting an RDATA value without an explicit UDP/TCP wire endpoint.</exception>
        public async Task<DnsResponse> DeleteRecordValueAsync(string zone, string name, DnsRecordType type,
            string data, CancellationToken cancellationToken = default) {
            ThrowIfDisposed();
            DnsUpdateMessage.ValidateRecordType(type);
            if (string.IsNullOrEmpty(zone)) throw new ArgumentNullException(nameof(zone));
            if (string.IsNullOrEmpty(name)) throw new ArgumentNullException(nameof(name));
            if (data == null) throw new ArgumentNullException(nameof(data));
            Configuration queryConfiguration = EndpointConfiguration.CreateQuerySnapshot();
            if (queryConfiguration.RequestFormat == DnsRequestFormat.DnsOverHttpsJSONPOST) {
                throw new NotSupportedException("Deleting one RDATA value requires an RFC 2136 DNS wire UPDATE endpoint.");
            }
            EnsureWireUpdateTarget(queryConfiguration);
            DnsResponse response = await DnsWireUpdateTcp.DeleteRecordValueAsync(queryConfiguration.Hostname!,
                queryConfiguration.Port, zone, name, type, data, Debug, queryConfiguration, cancellationToken).ConfigureAwait(false);
            if (response.Status != DnsResponseCode.NoError) throw new DnsClientException($"DNS update failed with {response.Status}", response);
            return response;
        }

        private static void EnsureWireUpdateTarget(Configuration configuration) {
            DnsRequestFormat requestFormat = configuration.RequestFormat;
            if (requestFormat != DnsRequestFormat.DnsOverUDP
                && requestFormat != DnsRequestFormat.DnsOverTCP) {
                throw new NotSupportedException(
                    $"RFC 2136 DNS UPDATE is supported only for UDP/TCP-configured authoritative targets; {requestFormat} cannot be silently converted to plaintext TCP.");
            }
            if (configuration.BuiltInEndpoint.HasValue) {
                throw new NotSupportedException(
                    "RFC 2136 DNS UPDATE requires an explicit authoritative UDP/TCP endpoint. " +
                    "Create ClientX or Configuration with the authoritative server's hostname or IP address; built-in resolver profiles cannot be used for wire updates.");
            }
        }
    }
}
