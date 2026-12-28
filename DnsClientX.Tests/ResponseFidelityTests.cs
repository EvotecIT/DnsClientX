using System;
using System.Collections.Generic;
using System.Net;
using System.Net.Sockets;
using System.Threading;
using System.Threading.Tasks;
using Xunit;

namespace DnsClientX.Tests;

/// <summary>Unusual but valid replies must reach the caller as the server sent them.</summary>
public class ResponseFidelityTests {
    /// <summary>A LOC record of a later version, or with values outside RFC 1876, does not discard the other answers.</summary>
    [Theory]
    [InlineData(new byte[] { 1, 0x12, 0x16, 0x13, 128, 0, 0, 0, 128, 0, 0, 0, 0, 152, 150, 128 })]
    [InlineData(new byte[] { 0, 0xA0, 0x16, 0x13, 128, 0, 0, 0, 128, 0, 0, 0, 0, 152, 150, 128 })]
    [InlineData(new byte[] { 1, 2, 3 })]
    public async Task UnusualLocKeepsTheReply(byte[] loc) {
        var query = new DnsMessage("example.com", DnsRecordType.ANY, new DnsMessageOptions(TransactionId: 7));
        var bytes = new List<byte>(TestUtilities.CreateResponseFromQuery(query.SerializeDnsWireFormat()));
        bytes[7] = 2;
        bytes.AddRange(new byte[] { 0xC0, 0x0C, 0, 29, 0, 1, 0, 0, 0, 60, 0, (byte)loc.Length });
        bytes.AddRange(loc);
        bytes.AddRange(new byte[] { 0xC0, 0x0C, 0, 1, 0, 1, 0, 0, 0, 60, 0, 4, 192, 0, 2, 1 });

        DnsResponse response = await DnsWire.DeserializeDnsWireResponse(null, false, bytes.ToArray(), query);

        Assert.Equal(2, response.Answers.Length);
        Assert.StartsWith($"\\# {loc.Length} ", response.Answers[0].Data, StringComparison.Ordinal);
        Assert.IsType<UnknownRecord>(response.Answers[0].TypedRecord);
        Assert.Equal("192.0.2.1", response.Answers[1].Data);
    }

    /// <summary>Some servers send only a header with an error. Its code is reported without retries. FORMERR and NOTIMP can mean that the server has no EDNS, so the query is sent once more without it.</summary>
    [Theory]
    [InlineData(1, DnsResponseCode.FormatError, 2)]
    [InlineData(4, DnsResponseCode.NotImplemented, 2)]
    [InlineData(5, DnsResponseCode.Refused, 1)]
    public async Task ErrorWithoutQuestionKeepsItsCode(byte code, DnsResponseCode expected, int expectedQueries) {
        using var timeout = new CancellationTokenSource(TimeSpan.FromSeconds(10));
        using var server = new UdpClient(new IPEndPoint(IPAddress.Loopback, 0));
        int queries = 0;
        Task responder = Task.Run(async () => {
            while (true) {
                UdpReceiveResult received = await server.ReceiveAsync();
                Interlocked.Increment(ref queries);
                byte[] reply = { received.Buffer[0], received.Buffer[1], 0x81, code, 0, 0, 0, 0, 0, 0, 0, 0 };
                await server.SendAsync(reply, reply.Length, received.RemoteEndPoint);
            }
        });
        _ = responder.ContinueWith(task => task.Exception, TaskScheduler.Default);

        var configuration = new Configuration("127.0.0.1", DnsRequestFormat.DnsOverUDP) {
            Port = ((IPEndPoint)server.Client.LocalEndPoint!).Port,
            TimeOut = 2000
        };
        using var client = new ClientX(configuration);
        DnsResponse response = await client.Resolve("www.example.com", DnsRecordType.A, retryOnTransient: false,
            cancellationToken: timeout.Token);

        Assert.Equal(expected, response.Status);
        Assert.Equal(expected, response.ReceivedResponseCode);
        Assert.Equal("www.example.com", Assert.Single(response.Questions).Name);
        Assert.Equal(expectedQueries, Volatile.Read(ref queries));
    }

    /// <summary>Only an error may leave out the question. A success or a reply with records still needs it.</summary>
    [Theory]
    [InlineData(0, false)]
    [InlineData(3, false)]
    [InlineData(5, true)]
    public async Task OtherRepliesNeedTheirQuestion(byte code, bool answer) {
        var query = new DnsMessage("example.com", DnsRecordType.A, new DnsMessageOptions(TransactionId: 7));
        var reply = new List<byte> { 0, 7, 0x81, code, 0, 0, 0, (byte)(answer ? 1 : 0), 0, 0, 0, 0 };
        if (answer) {
            reply.AddRange(new byte[] { 0, 0, 1, 0, 1, 0, 0, 0, 60, 0, 4, 192, 0, 2, 1 });
        }
        await Assert.ThrowsAsync<DnsClientException>(() => DnsWire.DeserializeDnsWireResponse(null, false, reply.ToArray(), query));
    }

    /// <summary>EDNS data may come with an error that leaves out the question, but other records may not.</summary>
    [Theory]
    [InlineData(new byte[] { 0, 0, 41, 4, 208, 0, 0, 0, 0, 0, 0 }, true)]
    [InlineData(new byte[] { 0, 0, 1, 0, 1, 0, 0, 0, 60, 0, 4, 192, 0, 2, 1 }, false)]
    public async Task OnlyEdnsMayAccompanyAnErrorWithoutQuestion(byte[] additional, bool accepted) {
        var query = new DnsMessage("example.com", DnsRecordType.A, new DnsMessageOptions(TransactionId: 7));
        var reply = new List<byte> { 0, 7, 0x81, 5, 0, 0, 0, 0, 0, 0, 0, 1 };
        reply.AddRange(additional);
        Task<DnsResponse> ParseAsync() => DnsWire.DeserializeDnsWireResponse(null, false, reply.ToArray(), query);
        if (accepted) {
            Assert.Equal(DnsResponseCode.Refused, (await ParseAsync()).Status);
        } else {
            await Assert.ThrowsAsync<DnsClientException>(ParseAsync);
        }
    }

    /// <summary>
    /// A signed wildcard alias carries a proof from its own zone. That proof says nothing about the alias target in an
    /// unsigned zone, so the missing record there is unsigned and not forged.
    /// </summary>
    [Theory]
    [InlineData("host.unsigned", DnsResponseCode.NoError)]
    [InlineData("host.unsigned", DnsResponseCode.NXDomain)]
    [InlineData("host.unsigned.example.com", DnsResponseCode.NoError)]
    public async Task WildcardAliasIntoAnUnsignedZoneIsInsecure(string target, DnsResponseCode status) {
        using var fixture = new DnsSecSignedFixture();
        DnsSecValidationResult result = await fixture.Validate(fixture.WildcardAlias(target, status), signedTarget: false);
        Assert.Equal(DnsSecValidationStatus.Insecure, result.Status);
    }

    /// <summary>Without proof that the target zone is unsigned, the same reply is not accepted.</summary>
    [Fact]
    public async Task WildcardAliasNeedsProofOfTheUnsignedZone() {
        using var fixture = new DnsSecSignedFixture();
        DnsSecValidationResult result = await fixture.Validate(fixture.WildcardAlias("host.unsigned", DnsResponseCode.NoError), signedTarget: true);
        Assert.True(result.Status is DnsSecValidationStatus.Bogus or DnsSecValidationStatus.Indeterminate, result.Message);
    }

    /// <summary>Denial records over the hash-iteration limit prove nothing, so they do not replace the failure.</summary>
    [Fact]
    public async Task TooManyHashIterationsDoNotReplaceTheVerdict() {
        using var fixture = new DnsSecSignedFixture();
        var engine = new DnsSecValidationEngine((name, type, token) =>
            type == DnsRecordType.DS && DnsWireNameCodec.Canonical(name).EndsWith("unsigned.", StringComparison.Ordinal)
                ? Task.FromResult(fixture.RootNsec3OverIterationLimit("unsigned"))
                : fixture.LookupAsync(name, type, token), fixture.Now, fixture.AnchorPath);
        DnsSecValidationResult result = await engine.ValidateAsync(
            fixture.WildcardAlias("host.unsigned", DnsResponseCode.NoError), "www.example.com", DnsRecordType.A, default);
        Assert.True(result.Status is DnsSecValidationStatus.Bogus or DnsSecValidationStatus.Indeterminate, result.Message);
    }

    /// <summary>A failed lookup for that proof keeps the verdict, and only the caller's cancellation is thrown.</summary>
    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public async Task FailedLookupForTheUnsignedZoneKeepsTheVerdict(bool cancel) {
        using var fixture = new DnsSecSignedFixture();
        using var cancellation = new CancellationTokenSource();
        var engine = new DnsSecValidationEngine((name, type, token) => {
            if (type != DnsRecordType.DS || !DnsWireNameCodec.Canonical(name).EndsWith("unsigned.", StringComparison.Ordinal)) {
                return fixture.LookupAsync(name, type, token);
            }
            if (cancel) {
                cancellation.Cancel();
                token.ThrowIfCancellationRequested();
            }
            throw new DnsClientException("The server answered with HTTP status 503.");
        }, fixture.Now, fixture.AnchorPath);
        DnsResponse alias = fixture.WildcardAlias("host.unsigned", DnsResponseCode.NoError);
        Task<DnsSecValidationResult> ValidateAsync() => engine.ValidateAsync(alias, "www.example.com", DnsRecordType.A, cancellation.Token);
        if (cancel) {
            await Assert.ThrowsAnyAsync<OperationCanceledException>(ValidateAsync);
        } else {
            DnsSecValidationResult result = await ValidateAsync();
            Assert.True(result.Status is DnsSecValidationStatus.Bogus or DnsSecValidationStatus.Indeterminate, result.Message);
        }
    }
}

internal static class ResponseFidelityFixtureExtensions {
    internal static DnsResponse WildcardAlias(this DnsSecSignedFixture fixture, string target, DnsResponseCode status) {
        DnsResponse answer = fixture.Signed("www.example.com", DnsRecordType.CNAME, DnsWireNameCodec.ToCanonicalWire(target), labels: 2);
        DnsSecSignedFixture.WithProofs(answer, fixture.Nsec("example.com", "z.example.com", DnsRecordType.SOA, DnsRecordType.NS));
        answer.Status = status;
        return answer;
    }

    internal static Task<DnsSecValidationResult> Validate(this DnsSecSignedFixture fixture, DnsResponse answer, bool signedTarget) {
        var engine = new DnsSecValidationEngine((name, type, token) => {
            string canonical = DnsWireNameCodec.Canonical(name);
            if (type == DnsRecordType.DS && canonical.StartsWith("host.", StringComparison.Ordinal)) {
                return Task.FromResult(new DnsResponse { Status = DnsResponseCode.NoError, WireMessage = new byte[12] });
            }
            if (type == DnsRecordType.DS && canonical == "unsigned.") {
                return Task.FromResult(signedTarget
                    ? new DnsResponse { Status = DnsResponseCode.NoError, WireMessage = new byte[12] }
                    : fixture.RootNsec3("unsigned", "z", DnsRecordType.NS));
            }
            if (type == DnsRecordType.DS && canonical == "unsigned.example.com.") {
                return Task.FromResult(fixture.Nsec("unsigned.example.com", "z.example.com", DnsRecordType.NS));
            }
            return fixture.LookupAsync(name, type, token);
        }, fixture.Now, fixture.AnchorPath);
        return engine.ValidateAsync(answer, "www.example.com", DnsRecordType.A, default);
    }
}
