using System;
using System.Collections.Generic;
using System.IO;
using System.Linq;
using System.Threading;
using System.Threading.Tasks;

namespace DnsClientX.Tests;

/// <summary>Bounds the work one response can cause with colliding key tags (CVE-2023-50387).</summary>
public class DnsSecValidationBudgetTests {
    private const string Zone = "example.com";
    private static readonly DateTimeOffset Now = DateTimeOffset.FromUnixTimeSeconds(1798761600);

    /// <summary>Many false signatures over many colliding keys stop after the failure limit.</summary>
    [Fact]
    public async Task CollidingKeysAndSignaturesStopAtTheFailureLimit() {
        var verifier = new CountingVerifier();
        DnsSecValidationResult result = await ValidateAsync(verifier, collidingKeys: 60, falseSignatures: 200, genuine: false);

        Assert.Equal(DnsSecValidationStatus.Bogus, result.Status);
        Assert.Equal(DnsSecValidationEngine.LimitMessage, result.Message);
        // The DNSKEY RRset takes one successful check.
        Assert.InRange(verifier.Calls, 2, DnsSecValidationEngine.MaxFailedVerifications + 1);
    }

    /// <summary>An accidental key-tag collision and a stale signature do not reject a genuine answer.</summary>
    [Fact]
    public async Task OccasionalCollisionStillValidates() {
        DnsSecValidationResult result = await ValidateAsync(new CountingVerifier(), collidingKeys: 2, falseSignatures: 1, genuine: true);

        Assert.True(result.Status == DnsSecValidationStatus.Secure, result.Message);
    }

    /// <summary>Many false DS digests over many colliding keys stop after the same limit.</summary>
    [Fact]
    public async Task CollidingKeysAndDsDigestsStopAtTheFailureLimit() {
        const string child = "sub.example.com";
        var verifier = new CountingVerifier();
        List<byte[]> childKeys = CollidingKeys(verifier.GenuineKey, 60);
        var parentKey = new DnsSecKey(Zone, 257, 3, (byte)DnsKeyAlgorithm.ED25519, verifier.GenuineKey);
        DnsResponse parentKeys = KeyResponse(Zone, new[] { verifier.GenuineKey }, parentKey.KeyTag);
        byte[] dsHeader = { (byte)(parentKey.KeyTag >> 8), (byte)parentKey.KeyTag, 15, 2 };
        DnsResponse ds = Message(child, DnsRecordType.DS,
            Enumerable.Range(0, 200).Select(value => dsHeader.Concat(Enumerable.Repeat((byte)value, 32)).ToArray()),
            new[] { Signature(DnsRecordType.DS, 3, Zone, parentKey.KeyTag, true) });
        DnsResponse keys = KeyResponse(child, childKeys, parentKey.KeyTag);
        DnsResponse answer = Message(child, DnsRecordType.A, new[] { new byte[] { 192, 0, 2, 1 } },
            new[] { Signature(DnsRecordType.A, 3, child, parentKey.KeyTag, true) });
        var engine = new DnsSecValidationEngine((name, type, _) => Task.FromResult(
                type == DnsRecordType.DS ? ds : name == Zone + "." ? parentKeys : keys), Now,
            signatureVerifier: verifier, zoneTrustAnchors: new[] { Anchor(parentKey) });

        DnsSecValidationResult result = await engine.ValidateAsync(answer, child, DnsRecordType.A, CancellationToken.None);

        Assert.Equal(DnsSecValidationStatus.Bogus, result.Status);
        Assert.Equal(DnsSecValidationEngine.LimitMessage, result.Message);
    }

    /// <summary>Digest comparisons with a configured anchor count towards the limit too.</summary>
    [Fact]
    public async Task CollidingKeysForAConfiguredAnchorStopAtTheFailureLimit() {
        var verifier = new CountingVerifier();
        var key = new DnsSecKey(Zone, 257, 3, (byte)DnsKeyAlgorithm.ED25519, verifier.GenuineKey);
        DnsResponse keys = KeyResponse(Zone, CollidingKeys(verifier.GenuineKey, 60), key.KeyTag);
        DnsResponse answer = Message(Zone, DnsRecordType.A, new[] { new byte[] { 192, 0, 2, 1 } },
            new[] { Signature(DnsRecordType.A, 2, Zone, key.KeyTag, true) });
        var engine = new DnsSecValidationEngine((_, _, _) => Task.FromResult(keys), Now,
            signatureVerifier: verifier, zoneTrustAnchors: new[] { Anchor(key) });

        DnsSecValidationResult result = await engine.ValidateAsync(answer, Zone, DnsRecordType.A, CancellationToken.None);

        Assert.Equal(DnsSecValidationStatus.Bogus, result.Status);
        Assert.Equal(DnsSecValidationEngine.LimitMessage, result.Message);
        Assert.Equal(0, verifier.Calls);
    }

    /// <summary>A root observation whose revocation check was cut short is not saved as a completed refresh.</summary>
    [Theory]
    [InlineData(1, true)]
    [InlineData(200, false)]
    public async Task UnfinishedRevocationCheckLeavesTheTrustAnchorStoreUnchanged(int falseSignatures, bool saved) {
        using var fixture = new DnsSecSignedFixture();
        var verifier = new CountingVerifier();
        var active = new DnsSecKey(".", 257, 3, (byte)DnsKeyAlgorithm.ED25519, verifier.GenuineKey);
        var revoked = new DnsSecKey(".", 385, 3, active.Algorithm, Enumerable.Repeat((byte)9, 32).ToArray());
        File.WriteAllText(fixture.AnchorPath, DnsClientXJsonSerializer.Serialize(new Rfc5011StateFile {
            LastSuccessfulRefreshUtc = Now.AddDays(-1),
            Keys = new[] { active, revoked }.Select(key => new Rfc5011StateKey {
                Id = Rfc5011Store.KeyIdentity(key), KeyTag = key.KeyTag, Flags = 257, Protocol = 3, Algorithm = key.Algorithm,
                PublicKey = Convert.ToBase64String(key.PublicKey), State = DnsSecTrustAnchorState.Valid,
                FirstSeenUtc = Now.AddDays(-60), LastSeenUtc = Now.AddDays(-1)
            }).ToList()
        }));
        string before = File.ReadAllText(fixture.AnchorPath);
        DnsResponse keys = Message(".", DnsRecordType.DNSKEY,
            new[] { active, revoked }.Select(key => new byte[] { 1, (byte)key.Flags, 3, 15 }.Concat(key.PublicKey).ToArray()),
            new[] { Signature(DnsRecordType.DNSKEY, 0, ".", active.KeyTag, true) }
                .Concat(Enumerable.Repeat(Signature(DnsRecordType.DNSKEY, 0, ".", revoked.KeyTag, false), falseSignatures)));
        var engine = new DnsSecValidationEngine((_, _, _) => Task.FromResult(keys), Now,
            trustAnchorStorePath: fixture.AnchorPath, signatureVerifier: verifier);

        DnsSecValidationResult result = await engine.ValidateAsync(keys, ".", DnsRecordType.DNSKEY, CancellationToken.None);

        Assert.Equal(saved ? DnsSecValidationStatus.Secure : DnsSecValidationStatus.Bogus, result.Status);
        Assert.Equal(saved, before != File.ReadAllText(fixture.AnchorPath));
    }

    /// <summary>Records that share a public key but not their flags are different keys, in either order.</summary>
    [Theory]
    [InlineData(0, 1)]
    [InlineData(1, 0)]
    public async Task SamePublicKeyWithOtherFlagsIsKept(byte firstFlags, byte secondFlags) {
        var verifier = new CountingVerifier();
        var key = new DnsSecKey(Zone, 257, 3, (byte)DnsKeyAlgorithm.ED25519, verifier.GenuineKey);
        DnsResponse keys = Message(Zone, DnsRecordType.DNSKEY,
            new[] { firstFlags, secondFlags }.Select(flags => new byte[] { 1, flags, 3, 15 }.Concat(verifier.GenuineKey).ToArray()),
            new[] { Signature(DnsRecordType.DNSKEY, 2, Zone, key.KeyTag, true) });
        DnsResponse answer = Message(Zone, DnsRecordType.A, new[] { new byte[] { 192, 0, 2, 1 } },
            new[] { Signature(DnsRecordType.A, 2, Zone, key.KeyTag, true) });
        var engine = new DnsSecValidationEngine((_, _, _) => Task.FromResult(keys), Now,
            signatureVerifier: verifier, zoneTrustAnchors: new[] { Anchor(key) });

        DnsSecValidationResult result = await engine.ValidateAsync(answer, Zone, DnsRecordType.A, CancellationToken.None);

        Assert.True(result.Status == DnsSecValidationStatus.Secure, result.Message);
    }

    private static Task<DnsSecValidationResult> ValidateAsync(CountingVerifier verifier, int collidingKeys, int falseSignatures, bool genuine) {
        var zoneKey = new DnsSecKey(Zone, 257, 3, (byte)DnsKeyAlgorithm.ED25519, verifier.GenuineKey);
        List<byte[]> keys = CollidingKeys(verifier.GenuineKey, collidingKeys);
        keys.Insert(genuine ? keys.Count : 0, verifier.GenuineKey);
        DnsResponse keyResponse = KeyResponse(Zone, keys, zoneKey.KeyTag);
        IEnumerable<byte[]> signatures = Enumerable.Repeat(Signature(DnsRecordType.A, 2, Zone, zoneKey.KeyTag, false), falseSignatures);
        if (!genuine) {
            // A last signature without a matching key must not replace the reason for stopping.
            signatures = signatures.Concat(new[] { Signature(DnsRecordType.A, 2, Zone, (ushort)(zoneKey.KeyTag + 1), false) });
        } else {
            signatures = signatures.Concat(new[] { Signature(DnsRecordType.A, 2, Zone, zoneKey.KeyTag, true) });
        }
        DnsResponse answer = Message(Zone, DnsRecordType.A, new[] { new byte[] { 192, 0, 2, 1 } }, signatures);
        var engine = new DnsSecValidationEngine((_, _, _) => Task.FromResult(keyResponse), Now,
            signatureVerifier: verifier, zoneTrustAnchors: new[] { Anchor(zoneKey) });
        return engine.ValidateAsync(answer, Zone, DnsRecordType.A, CancellationToken.None);
    }

    private static DnsSecZoneTrustAnchor Anchor(DnsSecKey key) {
        Assert.True(DnsSecCrypto.TryComputeDsDigest(key.Name, key, 2, out byte[] digest));
        return new DnsSecZoneTrustAnchor(key.Name, new DnsSecTrustAnchor(key.KeyTag, DnsKeyAlgorithm.ED25519, 2,
            BitConverter.ToString(digest).Replace("-", string.Empty)));
    }

    // Swapping 16-bit words keeps the key tag, which is a sum of them.
    private static List<byte[]> CollidingKeys(byte[] original, int count) {
        var keys = new List<byte[]>();
        for (int first = 0; first < 16 && keys.Count < count; first++) {
            for (int second = first + 1; second < 16 && keys.Count < count; second++) {
                byte[] key = (byte[])original.Clone();
                (key[first * 2], key[second * 2]) = (key[second * 2], key[first * 2]);
                (key[first * 2 + 1], key[second * 2 + 1]) = (key[second * 2 + 1], key[first * 2 + 1]);
                keys.Add(key);
            }
        }
        Assert.Equal(count, keys.Count);
        Assert.Single(keys.Select(key => new DnsSecKey(Zone, 257, 3, 15, key).KeyTag).Distinct());
        return keys;
    }

    private static DnsResponse KeyResponse(string zone, IEnumerable<byte[]> keys, ushort keyTag) =>
        Message(zone, DnsRecordType.DNSKEY, keys.Select(key => new byte[] { 1, 1, 3, 15 }.Concat(key).ToArray()),
            new[] { Signature(DnsRecordType.DNSKEY, (byte)zone.Split('.').Length, zone, keyTag, true) });

    private static byte[] Signature(DnsRecordType covered, byte labels, string signer, ushort keyTag, bool genuine) {
        using var output = new MemoryStream();
        void Write(params byte[] value) => output.Write(value, 0, value.Length);
        void Write32(long value) => Write((byte)(value >> 24), (byte)(value >> 16), (byte)(value >> 8), (byte)value);
        Write((byte)((ushort)covered >> 8), (byte)covered, 15, labels);
        Write32(3600);
        Write32(Now.AddHours(1).ToUnixTimeSeconds());
        Write32(Now.AddHours(-1).ToUnixTimeSeconds());
        Write((byte)(keyTag >> 8), (byte)keyTag);
        Write(DnsWireNameCodec.ToCanonicalWire(signer));
        Write(Enumerable.Repeat((byte)(genuine ? 1 : 0), 64).ToArray());
        return output.ToArray();
    }

    private static DnsResponse Message(string owner, DnsRecordType type, IEnumerable<byte[]> records, IEnumerable<byte[]> signatures) {
        var wire = new List<byte>();
        DnsWireResourceRecord Add(DnsRecordType recordType, byte[] rdata) {
            int offset = wire.Count;
            wire.AddRange(rdata);
            return new DnsWireResourceRecord(owner, recordType, 1, 3600, 3600, offset, (ushort)rdata.Length, string.Empty);
        }
        DnsWireResourceRecord[] answers = records.Select(rdata => Add(type, rdata))
            .Concat(signatures.Select(rdata => Add(DnsRecordType.RRSIG, rdata))).ToArray();
        return new DnsResponse { Status = DnsResponseCode.NoError, WireMessage = wire.ToArray(), WireAnswers = answers };
    }

    private sealed class CountingVerifier : IDnsSecSignatureVerifier {
        internal byte[] GenuineKey { get; } = Enumerable.Range(1, 32).Select(value => (byte)value).ToArray();
        internal int Calls { get; private set; }
        public string Name => "counting";
        public bool SupportsAlgorithm(DnsKeyAlgorithm algorithm) => algorithm == DnsKeyAlgorithm.ED25519;
        public bool Verify(DnsKeyAlgorithm algorithm, byte[] publicKey, byte[] data, byte[] signature) {
            Calls++;
            return signature[0] == 1 && publicKey.SequenceEqual(GenuineKey);
        }
    }
}
