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
    [InlineData(DnsSecIndependentVectors.EmptyNonTerminalNoData, "ent.example.com", DnsRecordType.A)]
    [InlineData(DnsSecIndependentVectors.WildcardNoData, "x.wild.example.com", DnsRecordType.AAAA)]
    [InlineData(DnsSecIndependentVectors.Nsec3NameError, "missing.example.com", DnsRecordType.A)]
    [InlineData(DnsSecIndependentVectors.Nsec3FiftyIterations, "missing.example.com", DnsRecordType.A)]
    [InlineData(DnsSecIndependentVectors.Nsec3WildcardNoData, "missing.example.com", DnsRecordType.AAAA)]
    [InlineData(DnsSecIndependentVectors.Nsec3NoDataWithUnknownFlags, "www.example.com", DnsRecordType.AAAA)]
    public async Task ValidMessageIsSecure(string vector, string name, DnsRecordType type) {
        DnsSecValidationResult result = await ValidateAsync(await ParseAsync(vector), name, type);

        Assert.True(result.Status == DnsSecValidationStatus.Secure, result.Message);
    }

    /// <summary>With Opt-Out an unsigned delegation may exist, and RFC 9276 lets a zone with many iterations count as unsigned.</summary>
    [Theory]
    [InlineData(DnsSecIndependentVectors.Nsec3OptOutNameError, DnsRecordType.A)]
    [InlineData(DnsSecIndependentVectors.Nsec3OptOutWildcardNoData, DnsRecordType.AAAA)]
    [InlineData(DnsSecIndependentVectors.Nsec3TooManyIterations, DnsRecordType.A)]
    public async Task WeakDenialIsInsecure(string vector, DnsRecordType type) {
        DnsSecValidationResult result = await ValidateAsync(await ParseAsync(vector), "missing.example.com", type);

        Assert.True(result.Status == DnsSecValidationStatus.Insecure, $"{result.Status}: {result.Message}");
    }

    /// <summary>Genuine records that leave part of the proof out, or contradict it, are refused.</summary>
    [Theory]
    [InlineData(DnsSecIndependentVectors.NameErrorAsNoData, "zzz.example.com", DnsRecordType.A)]
    [InlineData(DnsSecIndependentVectors.WildcardNoDataForExistingType, "x.wild.example.com", DnsRecordType.A)]
    [InlineData(DnsSecIndependentVectors.Nsec3WildcardNoDataForExistingType, "missing.example.com", DnsRecordType.A)]
    [InlineData(DnsSecIndependentVectors.Nsec3MixedParameters, "missing.example.com", DnsRecordType.A)]
    [InlineData(DnsSecIndependentVectors.Nsec3MixedIterations, "missing.example.com", DnsRecordType.A)]
    public async Task IncompleteDenialIsNotAccepted(string vector, string name, DnsRecordType type) {
        DnsSecValidationStatus status = (await ValidateAsync(await ParseAsync(vector), name, type)).Status;

        Assert.True(status is DnsSecValidationStatus.Bogus or DnsSecValidationStatus.Indeterminate, status.ToString());
    }

    /// <summary>RFC 4035 section 5.2 and RFC 4509 section 3.</summary>
    [Theory]
    [InlineData(DnsSecIndependentVectors.DsSha1, DnsSecValidationStatus.Secure)]
    [InlineData(DnsSecIndependentVectors.DsWrongSha256, DnsSecValidationStatus.Bogus)]
    [InlineData(DnsSecIndependentVectors.DsUnknownAlgorithm, DnsSecValidationStatus.Insecure)]
    [InlineData(DnsSecIndependentVectors.DsUnknownDigest, DnsSecValidationStatus.Insecure)]
    [InlineData(DnsSecIndependentVectors.DsEd25519, DnsSecValidationStatus.Indeterminate)]
    public async Task DelegationIsJudgedByItsUsableDigests(string delegation, DnsSecValidationStatus expected) {
        DnsSecValidationResult result = await ValidateAsync(await ParseAsync(DnsSecIndependentVectors.ChildA), "www.child.example.com", DnsRecordType.A, delegation);

        Assert.True(result.Status == expected, $"{result.Status}: {result.Message}");
        if (expected == DnsSecValidationStatus.Insecure) Assert.Contains("no supported algorithm or digest", result.Message);
    }

    /// <summary>An answer without signatures is only accepted from a zone that nobody here can check.</summary>
    [Theory]
    [InlineData(DnsSecIndependentVectors.DsUnknownDigest, DnsSecValidationStatus.Insecure)]
    [InlineData(DnsSecIndependentVectors.DsSha1, DnsSecValidationStatus.Bogus)]
    public async Task UnsignedAnswerNeedsAReason(string delegation, DnsSecValidationStatus expected) {
        DnsSecValidationResult result = await ValidateAsync(await ParseAsync(DnsSecIndependentVectors.UnsignedChildA), "child.example.com", DnsRecordType.A, delegation);

        Assert.True(result.Status == expected, $"{result.Status}: {result.Message}");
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

    private static async Task<DnsSecValidationResult> ValidateAsync(DnsResponse response, string name, DnsRecordType type, string? delegation = null) {
        var anchor = new DnsSecZoneTrustAnchor("example.com", new DnsSecTrustAnchor(DnsSecIndependentVectors.KeyTag,
            DnsKeyAlgorithm.RSASHA256, 2, DnsSecIndependentVectors.Digest));
        Task<DnsResponse> LookupAsync(string owner, DnsRecordType material, CancellationToken token) =>
            (owner, material) switch {
                ("example.com.", DnsRecordType.DNSKEY) => ParseAsync(DnsSecIndependentVectors.DnsKey),
                ("child.example.com.", DnsRecordType.DNSKEY) => ParseAsync(DnsSecIndependentVectors.ChildDnsKey),
                ("child.example.com.", DnsRecordType.DS) when delegation != null => ParseAsync(delegation),
                _ => throw new InvalidOperationException($"Unexpected lookup: {owner} {material}")
            };
        var engine = new DnsSecValidationEngine(LookupAsync,
            DateTimeOffset.FromUnixTimeSeconds(DnsSecIndependentVectors.Now), zoneTrustAnchors: new[] { anchor });
        return await engine.ValidateAsync(response, name, type, CancellationToken.None);
    }

    private static Task<DnsResponse> ParseAsync(string vector) =>
        DnsWire.DeserializeDnsWireFormat(null, false, Convert.FromBase64String(vector));
}
