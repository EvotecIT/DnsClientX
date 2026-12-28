using System.Net;
using System.Net.Sockets;

namespace DnsClientX.Tests;

/// <summary>Exercises compact negotiation and alias settlement through actual iterative wire queries.</summary>
public class DnsSecCompactRootTests {
    private const string Missing = "missing.example.com";
    private const string Alias = "alias.example.com";

    /// <summary>The opt-out reaches both the answer query and every trust-material lookup.</summary>
    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public async Task IterativeQueriesCarryCompactNegotiation(bool compact) {
        using var fixture = new DnsSecSignedFixture();
        var denial = fixture.Nsec(Missing, "\\000." + Missing, DnsRecordType.NSEC, DnsRecordType.RRSIG, DnsRecordType.NXNAME);
        var observed = new List<(DnsRecordType Type, bool Compact)>();
        var response = await Resolve(fixture, Missing, compact, (_, _) => denial, observed);
        Assert.True(response.DnsSecValidationStatus == DnsSecValidationStatus.Secure,
            $"{response.DnsSecValidationStatus}: {response.DnsSecValidationMessage}; {response.Error}");
        Assert.Equal(DnsResponseCode.NXDomain, response.EffectiveStatus);
        Assert.Contains(observed, query => query.Type == DnsRecordType.DNSKEY);
        Assert.Contains(observed, query => query.Type == DnsRecordType.DS);
        Assert.All(observed, query => Assert.Equal(compact, query.Compact));
    }

    /// <summary>Both allowed compact header forms settle consistently across alias segments.</summary>
    [Theory]
    [InlineData(DnsResponseCode.NXDomain, DnsResponseCode.NoError)]
    [InlineData(DnsResponseCode.NoError, DnsResponseCode.NXDomain)]
    [InlineData(DnsResponseCode.NXDomain, DnsResponseCode.NXDomain)]
    [InlineData(DnsResponseCode.NoError, DnsResponseCode.NoError)]
    public async Task IterativeAliasesUseAuthenticatedDenialSemantics(DnsResponseCode aliasStatus, DnsResponseCode finalStatus) {
        using var fixture = new DnsSecSignedFixture();
        var denial = fixture.Nsec(Missing, "\\000." + Missing, DnsRecordType.NSEC, DnsRecordType.RRSIG, DnsRecordType.NXNAME);
        var alias = fixture.Signed(Alias, DnsRecordType.CNAME, DnsWireNameCodec.ToCanonicalWire(Missing));
        DnsSecSignedFixture.WithProofs(alias, denial);
        alias.Status = aliasStatus;
        denial.Status = finalStatus;
        var response = await Resolve(fixture, Alias, true, (name, _) => name == Alias ? alias : denial, new());
        Assert.True(response.DnsSecValidationStatus == DnsSecValidationStatus.Secure,
            $"{response.DnsSecValidationStatus}: {response.DnsSecValidationMessage}; {response.Error}");
        Assert.True(response.DnsSecCompactDenial);
        Assert.Equal(finalStatus, response.Status);
        Assert.Equal(DnsResponseCode.NXDomain, response.EffectiveStatus);
    }

    private static async Task<DnsResponse> Resolve(DnsSecSignedFixture fixture, string name, bool compact,
        Func<string, DnsRecordType, DnsResponse> answer, List<(DnsRecordType Type, bool Compact)> observed) {
        // Sign trust material before the query deadline starts. The loopback server
        // should answer prepared records, not compete with parallel RSA tests.
        string zone = DnsWireNameCodec.TrimTrailingRootDot(fixture.Zone.Name);
        var material = new Dictionary<(string Owner, DnsRecordType Type), DnsResponse> {
            [(".", DnsRecordType.DNSKEY)] = await fixture.LookupAsync(".", DnsRecordType.DNSKEY, CancellationToken.None),
            [(zone, DnsRecordType.DNSKEY)] = await fixture.LookupAsync(zone, DnsRecordType.DNSKEY, CancellationToken.None),
            [(zone, DnsRecordType.DS)] = await fixture.LookupAsync(zone, DnsRecordType.DS, CancellationToken.None)
        };
        using var udp = new UdpClient(new IPEndPoint(IPAddress.Loopback, 0));
        int port = ((IPEndPoint)udp.Client.LocalEndPoint!).Port;
        using var deadline = new CancellationTokenSource(TimeSpan.FromSeconds(10));
        using var stop = deadline.Token.Register(udp.Dispose);
        Task server = Serve();
        using var client = new ClientX("127.0.0.1", DnsRequestFormat.DnsOverUDP, timeOutMilliseconds: 1000);
        client.EndpointConfiguration.EnableQNameMinimization = false;
        client.EndpointConfiguration.Rfc5011TrustAnchorStorePath = fixture.AnchorPath;
        client.EndpointConfiguration.EdnsOptions = new EdnsOptions { CompactAnswersOk = compact };
        try {
            return await client.ResolveFromRoot(name, DnsRecordType.A, new[] { "127.0.0.1" },
                16, port, requestDnsSec: true, validateDnsSec: true, deadline.Token);
        } finally {
            deadline.Cancel();
            await server;
        }

        async Task Serve() {
            try {
                while (!deadline.IsCancellationRequested) {
                    var query = await TestUtilities.ReceiveUdpAsync(udp.Client);
                    var reader = new DnsWireReader(query.Buffer, 12);
                    string owner = DnsWireNameCodec.TrimTrailingRootDot(reader.ReadName()).ToLowerInvariant();
                    var type = (DnsRecordType)reader.ReadUInt16();
                    reader.ReadUInt16();
                    int questionEnd = reader.Position;
                    observed.Add((type, (TestUtilities.ReadOptFlags(query.Buffer) & 0x4000) != 0));
                    var response = type is DnsRecordType.DNSKEY or DnsRecordType.DS
                        ? material[(owner, type)] : answer(owner, type);
                    byte[] bytes = DnsSecSignedFixture.SerializeResponse(query.Buffer, questionEnd, response);
                    await udp.SendAsync(bytes, bytes.Length, query.RemoteEndPoint);
                }
            } catch (Exception ex) when (deadline.IsCancellationRequested
                && ex is ObjectDisposedException or SocketException or OperationCanceledException) { }
        }
    }

}
