using System;
using System.Collections.Concurrent;
using System.Linq;
using System.Net;
using System.Net.Sockets;
using System.Threading;
using System.Threading.Tasks;

namespace DnsClientX.Tests;

/// <summary>
/// Checks unsigned answers through a loopback resolver that leaves some DS queries unanswered.
/// The root and example.com are signed, and unsigned.example.com is a delegation without DS records.
/// </summary>
public class DnsSecUnsignedDelegationTests {
    private const string Host = "host.mail.unsigned.example.com";

    /// <summary>A proven unsigned delegation ends the walk, so silent servers below it are never asked.</summary>
    [Theory]
    [InlineData(Host, DnsRecordType.A, DnsResponseCode.NoError)]
    [InlineData("_25._tcp." + Host, DnsRecordType.TLSA, DnsResponseCode.NXDomain)]
    public async Task UnsignedDelegationIsProvenWithoutAskingBelowIt(string name, DnsRecordType type, DnsResponseCode status) {
        using var fixture = new DnsSecSignedFixture();
        using var server = new LoopbackResolver(fixture, unanswered: owner => owner.EndsWith(".unsigned.example.com.", StringComparison.Ordinal)) {
            AnswerStatus = status
        };

        DnsResponse response = await server.ResolveAsync(name, type);

        Assert.True(response.DnsSecValidationStatus == DnsSecValidationStatus.Insecure, response.DnsSecValidationMessage);
        Assert.Equal(new[] { "com.", "example.com.", "unsigned.example.com." }, server.DsQueries);
    }

    /// <summary>Silence proves nothing: without an authenticated proof the answer never counts as unsigned.</summary>
    [Theory]
    [InlineData("www.example.com", "example.com.")]
    [InlineData(Host, "unsigned.example.com.")]
    public async Task UnansweredDsQueriesAreNotProofOfAnUnsignedZone(string name, string silentFrom) {
        using var fixture = new DnsSecSignedFixture();
        using var server = new LoopbackResolver(fixture, unanswered: owner => DnsWireNameCodec.IsSubdomainOrEqual(owner, silentFrom));

        DnsResponse response = await server.ResolveAsync(name, DnsRecordType.A);

        Assert.True(response.DnsSecValidationStatus == DnsSecValidationStatus.Indeterminate,
            $"{response.DnsSecValidationStatus}: {response.DnsSecValidationMessage}");
        Assert.Contains(silentFrom, server.DsQueries);
    }

    /// <summary>A broken signature anywhere in the chain above the host is bogus, also when the host is in an unsigned zone.</summary>
    [Theory]
    [InlineData("www.example.com", "example.com.", DnsRecordType.DNSKEY)]
    [InlineData(Host, "example.com.", DnsRecordType.DNSKEY)]
    [InlineData(Host, "example.com.", DnsRecordType.DS)]
    [InlineData(Host, "unsigned.example.com.", DnsRecordType.DS)]
    public async Task BrokenSignatureInTheChainIsBogus(string name, string brokenOwner, DnsRecordType brokenType) {
        using var fixture = new DnsSecSignedFixture();
        using var server = new LoopbackResolver(fixture, unanswered: owner => owner.EndsWith(".unsigned.example.com.", StringComparison.Ordinal)) {
            Broken = (brokenOwner, brokenType)
        };

        DnsResponse response = await server.ResolveAsync(name, DnsRecordType.A);

        Assert.True(response.DnsSecValidationStatus == DnsSecValidationStatus.Bogus,
            $"{response.DnsSecValidationStatus}: {response.DnsSecValidationMessage}");
    }

    private sealed class LoopbackResolver : IDisposable {
        private readonly DnsSecSignedFixture _fixture;
        private readonly Func<string, bool> _unanswered;
        private readonly UdpClient _udp = new(new IPEndPoint(IPAddress.Loopback, 0));
        private readonly ConcurrentQueue<string> _dsQueries = new();
        private readonly Task _serve;
        private volatile bool _stopped;

        internal LoopbackResolver(DnsSecSignedFixture fixture, Func<string, bool> unanswered) {
            _fixture = fixture;
            _unanswered = unanswered;
            _serve = ServeAsync();
        }

        internal DnsResponseCode AnswerStatus { get; set; }
        internal (string Owner, DnsRecordType Type)? Broken { get; set; }
        internal string[] DsQueries => _dsQueries.ToArray();

        internal async Task<DnsResponse> ResolveAsync(string name, DnsRecordType type) {
            using var client = new ClientX("127.0.0.1", DnsRequestFormat.DnsOverUDP, timeOutMilliseconds: 1000);
            client.EndpointConfiguration.Port = ((IPEndPoint)_udp.Client.LocalEndPoint!).Port;
            client.EndpointConfiguration.Rfc5011TrustAnchorStorePath = _fixture.AnchorPath;
            Task<DnsResponse> query = client.Resolve(name, type, requestDnsSec: true, validateDnsSec: true, retryOnTransient: false);
            // A failure in the server explains more than the timeout that it causes.
            if (await Task.WhenAny(query, _serve) == _serve) {
                await _serve;
            }
            return await query;
        }

        private async Task ServeAsync() {
            try {
                while (true) {
                    UdpReceiveResult query = await TestUtilities.ReceiveUdpAsync(_udp.Client);
                    var reader = new DnsWireReader(query.Buffer, 12);
                    string name = DnsWireNameCodec.Canonical(reader.ReadName());
                    var type = (DnsRecordType)reader.ReadUInt16();
                    reader.ReadUInt16();
                    if (type == DnsRecordType.DS) {
                        _dsQueries.Enqueue(name);
                        if (_unanswered(name)) {
                            continue;
                        }
                    }
                    DnsResponse response = await RespondAsync(name, type);
                    if (Broken == (name, type)) {
                        response.WireMessage[response.WireMessage.Length - 1] ^= 1;
                    }
                    byte[] bytes = DnsSecSignedFixture.SerializeResponse(query.Buffer, reader.Position, response);
                    await _udp.SendAsync(bytes, bytes.Length, query.RemoteEndPoint);
                }
            } catch (Exception exception) when (_stopped && exception is SocketException or ObjectDisposedException) { }
        }

        private async Task<DnsResponse> RespondAsync(string name, DnsRecordType type) {
            if (type == DnsRecordType.DNSKEY || type == DnsRecordType.DS && _fixture.Zone.Name.EndsWith(name, StringComparison.Ordinal)) {
                return await _fixture.LookupAsync(name, type, default);
            }
            if (type == DnsRecordType.DS) {
                return _fixture.Nsec(name, "z.example.com", DnsRecordType.NS);
            }
            if (AnswerStatus != DnsResponseCode.NoError) {
                return new DnsResponse {
                    Status = AnswerStatus, WireMessage = Array.Empty<byte>(),
                    WireAnswers = Array.Empty<DnsWireResourceRecord>(), WireAuthorities = Array.Empty<DnsWireResourceRecord>()
                };
            }
            DnsResponse answer = _fixture.Signed(name, type, new byte[] { 192, 0, 2, 1 });
            answer.WireAnswers = answer.WireAnswers.Where(record => record.Type != DnsRecordType.RRSIG).ToArray();
            return answer;
        }

        public void Dispose() {
            _stopped = true;
            _udp.Dispose();
        }
    }
}
