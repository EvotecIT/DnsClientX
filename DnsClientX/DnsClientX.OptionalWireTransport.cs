using System;
using System.IO;
using System.Net.Http;
using System.Net.Sockets;
using System.Security.Authentication;
using System.Threading;
using System.Threading.Tasks;

namespace DnsClientX;

public partial class ClientX {
    private async Task<DnsResponse> ResolveOptionalWireTransportAsync(Configuration configuration,
        string name, DnsRecordType type, bool requestDnsSec, bool wireValidationQuery,
        CancellationToken cancellationToken) {
        IDnsWireTransport provider = configuration.WireTransport!;
        if (provider.RequestFormat != configuration.RequestFormat) {
            throw new ArgumentException("The optional wire transport does not match the configured request format.");
        }
        if (provider.RequestFormat != DnsRequestFormat.ObliviousDnsOverHttps
            && provider.RequestFormat != DnsRequestFormat.DnsCrypt
            && provider.RequestFormat != DnsRequestFormat.DnsCryptRelay) {
            throw new ArgumentException("Optional wire transports must implement ODoH or DNSCrypt.");
        }
        DnsMessage query = DnsWireQueryBuilder.BuildQuery(name, type, requestDnsSec, configuration,
            checkingDisabled: configuration.CheckingDisabled || wireValidationQuery);
        using var timeout = CancellationTokenSource.CreateLinkedTokenSource(cancellationToken);
        timeout.CancelAfter(configuration.TimeOut);
        DnsWireTransportResponse exchange;
        try {
            exchange = await provider.QueryAsync(query.SerializeDnsWireFormat(), timeout.Token).ConfigureAwait(false);
            timeout.Token.ThrowIfCancellationRequested();
        } catch (Exception exception) when (MaxStaleAge > TimeSpan.Zero && !cancellationToken.IsCancellationRequested
            && (IsConnectionFailure(exception) || (exception is OperationCanceledException && timeout.IsCancellationRequested))) {
            // An expired answer can replace a failed response, but not an exception of the provider.
            var failure = new DnsResponse {
                Questions = [new DnsQuestion { Name = name, OriginalName = name, Type = type, RequestFormat = configuration.RequestFormat }],
                Status = DnsResponseCode.ServerFailure,
                ErrorCode = DnsQueryDiagnostics.ClassifyFailure(exception),
                Exception = exception,
                Error = $"Failed to query type {type} of \"{name}\" => {exception.Message}"
            };
            failure.AddServerDetails(configuration);
            return failure;
        }
        DnsResponse response = await DnsWire.DeserializeDnsWireResponse(null, Debug, exchange.Message, query).ConfigureAwait(false);
        response.AddServerDetails(configuration);
        response.UsedTransport = exchange.Transport;
        return response;
    }

    /// <summary>Whether a provider got no reply. A server that failed authentication is not one of these.</summary>
    private static bool IsConnectionFailure(Exception exception) =>
        exception is TimeoutException or SocketException or IOException or HttpRequestException
        && exception.InnerException is not AuthenticationException;
}
