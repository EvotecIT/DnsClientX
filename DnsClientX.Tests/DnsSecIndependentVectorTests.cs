using System;
using System.Linq;
using System.Threading;
using System.Threading.Tasks;

namespace DnsClientX.Tests;

/// <summary>Validates messages signed by another DNSSEC implementation, so a shared mistake cannot hide.</summary>
public class DnsSecIndependentVectorTests {
    /// <summary>RRsets are ordered by RDATA alone, sent-twice records count once and NSEC names keep their case.</summary>
    [Theory]
    [InlineData(DnsSecIndependentVectors.Mx, "example.com", DnsRecordType.MX)]
    [InlineData(DnsSecIndependentVectors.Ns, "example.com", DnsRecordType.NS)]
    [InlineData(DnsSecIndependentVectors.Txt, "example.com", DnsRecordType.TXT)]
    [InlineData(DnsSecIndependentVectors.Caa, "example.com", DnsRecordType.CAA)]
    [InlineData(DnsSecIndependentVectors.RepeatedMx, "example.com", DnsRecordType.MX)]
    [InlineData(DnsSecIndependentVectors.MixedCaseNsecNoData, "upper.example.com", DnsRecordType.AAAA)]
    [InlineData(DnsSecIndependentVectors.NameErrorBelowEmptyNonTerminal, "foo.ent.example.com", DnsRecordType.A)]
    [InlineData(DnsSecIndependentVectors.NameError, "zzz.example.com", DnsRecordType.A)]
    public async Task ValidMessageIsSecure(string vector, string name, DnsRecordType type) {
        DnsSecValidationResult result = await ValidateAsync(await ParseAsync(vector), name, type);

        Assert.True(result.Status == DnsSecValidationStatus.Secure, result.Message);
    }

    /// <summary>The supplied-key check orders DNSKEY records of different lengths the same way.</summary>
    [Fact]
    public async Task ValidateChainAcceptsKeysOfDifferentLengths() {
        Assert.True(DnsSecValidator.ValidateChain(await ParseAsync(DnsSecIndependentVectors.DnsKey), out string message), message);
    }

    /// <summary>Genuine NSEC records cannot be replayed to deny a name whose existence they show.</summary>
    [Theory]
    [InlineData(DnsSecIndependentVectors.ReplayedNameError, "s1._domainkey.example.com", DnsRecordType.TXT)]
    [InlineData(DnsSecIndependentVectors.EmptyNonTerminalNameError, "_domainkey.example.com", DnsRecordType.TXT)]
    [InlineData(DnsSecIndependentVectors.WildcardNameError, "b.sub.example.com", DnsRecordType.A)]
    public async Task ReplayedDenialIsNotSecure(string vector, string name, DnsRecordType type) {
        DnsResponse response = await ParseAsync(vector);
        Assert.Equal(DnsResponseCode.NXDomain, response.Status);

        Assert.NotEqual(DnsSecValidationStatus.Secure, (await ValidateAsync(response, name, type)).Status);
    }

    /// <summary>A changed record still fails, so the tests above depend on the signatures.</summary>
    [Fact]
    public async Task ChangedRecordIsBogus() {
        DnsResponse response = await ParseAsync(DnsSecIndependentVectors.Mx);
        DnsWireResourceRecord record = response.WireAnswers.First(item => item.Type == DnsRecordType.MX);
        response.WireMessage[record.RdataOffset + 1] ^= 1;

        Assert.Equal(DnsSecValidationStatus.Bogus, (await ValidateAsync(response, "example.com", DnsRecordType.MX)).Status);
    }

    private static async Task<DnsSecValidationResult> ValidateAsync(DnsResponse response, string name, DnsRecordType type) {
        var anchor = new DnsSecZoneTrustAnchor("example.com", new DnsSecTrustAnchor(DnsSecIndependentVectors.KeyTag,
            DnsKeyAlgorithm.RSASHA256, 2, DnsSecIndependentVectors.Digest));
        Task<DnsResponse> LookupAsync(string owner, DnsRecordType material, CancellationToken token) =>
            material == DnsRecordType.DNSKEY && owner == "example.com."
                ? ParseAsync(DnsSecIndependentVectors.DnsKey)
                : throw new InvalidOperationException($"Unexpected lookup: {owner} {material}");
        var engine = new DnsSecValidationEngine(LookupAsync,
            DateTimeOffset.FromUnixTimeSeconds(DnsSecIndependentVectors.Now), zoneTrustAnchors: new[] { anchor });
        return await engine.ValidateAsync(response, name, type, CancellationToken.None);
    }

    private static Task<DnsResponse> ParseAsync(string vector) =>
        DnsWire.DeserializeDnsWireFormat(null, false, Convert.FromBase64String(vector));
}
