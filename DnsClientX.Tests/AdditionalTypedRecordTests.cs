using System;
using System.Linq;
using System.Text;
using Xunit;

namespace DnsClientX.Tests;

/// <summary>Covers typed records for certificates, host keys, services and DNSSEC delegation signalling.</summary>
public class AdditionalTypedRecordTests {
    private const string Hex = "ABCD0123";

    /// <summary>SMIMEA keeps its three selectors and joins split hexadecimal data.</summary>
    [Theory]
    [InlineData("3 0 1 abcd0123")]
    [InlineData("3 0 1 ( ABCD 0123 )")]
    [InlineData("\\# 7 030001ABCD0123")]
    public void Smimea(string raw) {
        var record = Parse<SmimeaRecord>(DnsRecordType.SMIMEA, raw);
        Assert.Equal((3, 0, 1, Hex), (record.CertificateUsage, record.Selector, record.MatchingType, record.AssociationData));
    }

    /// <summary>SSHFP keeps the algorithm, fingerprint type and fingerprint.</summary>
    [Theory]
    [InlineData("4 2 abcd0123")]
    [InlineData("4 2 ABCD 0123")]
    [InlineData("\\# 6 0402ABCD0123")]
    public void Sshfp(string raw) {
        var record = Parse<SshfpRecord>(DnsRecordType.SSHFP, raw);
        Assert.Equal((4, 2, Hex), (record.Algorithm, record.FingerprintType, record.Fingerprint));
    }

    /// <summary>URI targets lose only their presentation quotes and escapes.</summary>
    [Theory]
    [InlineData("10 1 \"https://example.com/a b?c=\\\"d\\\"\"", "https://example.com/a b?c=\"d\"")]
    [InlineData("10 1 ftp://example.com/", "ftp://example.com/")]
    public void Uri(string raw, string target) {
        var record = Parse<UriRecord>(DnsRecordType.URI, raw);
        Assert.Equal((10, 1, target), (record.Priority, record.Weight, record.Target));
    }

    /// <summary>HINFO strings may be quoted, contain spaces or be empty.</summary>
    [Theory]
    [InlineData("\"RFC8482\" \"\"", "RFC8482", "")]
    [InlineData("\"Intel x64\" Linux", "Intel x64", "Linux")]
    [InlineData("\\# 5 0241420143", "AB", "C")]
    public void Hinfo(string raw, string cpu, string operatingSystem) {
        var record = Parse<HinfoRecord>(DnsRecordType.HINFO, raw);
        Assert.Equal((cpu, operatingSystem), (record.Cpu, record.OperatingSystem));
    }

    /// <summary>OPENPGPKEY is read from the generic wire form and from Base64 text.</summary>
    [Theory]
    [InlineData("\\# 4 99010203")]
    [InlineData("mQECAw==")]
    [InlineData("mQEC Aw==")]
    public void OpenPgpKey(string raw) {
        Assert.Equal("mQECAw==", Parse<OpenPgpKeyRecord>(DnsRecordType.OPENPGPKEY, raw).PublicKey);
    }

    /// <summary>Zone files can wrap Base64 text over several lines in parentheses.</summary>
    [Fact]
    public void WrappedBase64IsRead() {
        Assert.Equal("mQECAw==", Parse<OpenPgpKeyRecord>(DnsRecordType.OPENPGPKEY, "( mQEC\n\tAw== )").PublicKey);
        Assert.Equal("mQECAw==", Parse<CertRecord>(DnsRecordType.CERT, "PKIX 12345 RSASHA256 (mQEC\n\tAw==)").Certificate);
    }

    /// <summary>CERT is read from the generic wire form and from text with names or numbers.</summary>
    [Theory]
    [InlineData("\\# 9 0001303908 99010203")]
    [InlineData("PKIX 12345 RSASHA256 mQECAw==")]
    [InlineData("1 12345 8 mQEC Aw==")]
    public void Cert(string raw) {
        var record = Parse<CertRecord>(DnsRecordType.CERT, raw);
        Assert.Equal((1, 12345, DnsKeyAlgorithm.RSASHA256, "mQECAw=="),
            (record.CertificateType, record.KeyTag, record.Algorithm, record.Certificate));
    }

    /// <summary>CDS carries a DS record, or asks the parent to remove it.</summary>
    [Theory]
    [InlineData("12345 13 2 abcd0123", 12345, 2, Hex, false)]
    [InlineData("0 0 0 00", 0, 0, "00", true)]
    [InlineData("\\# 5 0000000000", 0, 0, "00", true)]
    public void Cds(string raw, int keyTag, int digestType, string digest, bool isDelete) {
        var record = Parse<CdsRecord>(DnsRecordType.CDS, raw);
        Assert.Equal((keyTag, digestType, digest, isDelete), (record.KeyTag, record.DigestType, record.Digest, record.IsDeleteRequest));
        Assert.Equal(isDelete ? 0 : DnsKeyAlgorithm.ECDSAP256SHA256, record.Algorithm);
    }

    /// <summary>CDNSKEY carries a DNSKEY record, or asks the parent to remove its DS records.</summary>
    [Theory]
    [InlineData("257 3 13 mQECAw==", 257, "mQECAw==", false)]
    [InlineData("0 3 0 AA==", 0, "AA==", true)]
    [InlineData("\\# 5 0000030000", 0, "AA==", true)]
    public void Cdnskey(string raw, int flags, string publicKey, bool isDelete) {
        var record = Parse<CdnsKeyRecord>(DnsRecordType.CDNSKEY, raw);
        Assert.Equal((flags, 3, publicKey, isDelete), (record.Flags, record.Protocol, record.PublicKey, record.IsDeleteRequest));
    }

    /// <summary>Data that does not fit its type stays available as an unknown record.</summary>
    [Theory]
    [InlineData(DnsRecordType.SMIMEA, "3 0 abcd")]
    [InlineData(DnsRecordType.SSHFP, "4 300 abcd")]
    [InlineData(DnsRecordType.URI, "10 1 \"open")]
    [InlineData(DnsRecordType.HINFO, "one")]
    [InlineData(DnsRecordType.OPENPGPKEY, "")]
    [InlineData(DnsRecordType.OPENPGPKEY, "not base64!")]
    [InlineData(DnsRecordType.OPENPGPKEY, "\\# 5 9901")]
    [InlineData(DnsRecordType.CERT, "\\# 5 0001303908")]
    [InlineData(DnsRecordType.CERT, "PKIX 1 8")]
    [InlineData(DnsRecordType.CERT, "OTHER 1 8 mQECAw==")]
    [InlineData(DnsRecordType.CDS, "12345 13 2")]
    [InlineData(DnsRecordType.SMIMEA, "3 0 1 XYZ0")]
    [InlineData(DnsRecordType.SSHFP, "4 2 abc")]
    [InlineData(DnsRecordType.CDS, "12345 13 2 XYZ0")]
    [InlineData(DnsRecordType.CDS, "12345 256 2 abcd")]
    [InlineData(DnsRecordType.CDNSKEY, "257 3 -1 AA==")]
    [InlineData(DnsRecordType.CDNSKEY, "257 3 ECDSAP256SHA256 !")]
    [InlineData(DnsRecordType.CDNSKEY, "257 3 mQECAw==")]
    public void MalformedDataIsKept(DnsRecordType type, string raw) {
        Assert.Equal(raw, Parse<UnknownRecord>(type, raw).Data);
    }

    /// <summary>Records in a wire response give the same typed values, and Data keeps its form.</summary>
    [Fact]
    public async System.Threading.Tasks.Task WireResponse() {
        byte[] target = Encoding.ASCII.GetBytes("https://example.com/");
        var uri = await FromWire<UriRecord>(DnsRecordType.URI, new byte[] { 0, 10, 0, 1 }.Concat(target).ToArray());
        Assert.Equal((10, 1, "https://example.com/"), (uri.Value.Priority, uri.Value.Weight, uri.Value.Target));

        var key = await FromWire<OpenPgpKeyRecord>(DnsRecordType.OPENPGPKEY, new byte[] { 0x99, 1, 2, 3 });
        Assert.Equal("mQECAw==", key.Value.PublicKey);
        Assert.Equal("\\# 4 99010203", key.Data);

        var cert = await FromWire<CertRecord>(DnsRecordType.CERT, new byte[] { 0, 253, 0, 0, 0, 1, 2 });
        Assert.Equal((253, 0, 0, "AQI="), (cert.Value.CertificateType, cert.Value.KeyTag, (int)cert.Value.Algorithm, cert.Value.Certificate));
    }

    private static async System.Threading.Tasks.Task<(T Value, string Data)> FromWire<T>(DnsRecordType type, byte[] rdata) {
        byte[] message = new byte[] { 0, 1, 0x80, 0, 0, 1, 0, 1, 0, 0, 0, 0, 1, (byte)'x', 0, (byte)((int)type >> 8), (byte)type, 0, 1,
            0xC0, 12, (byte)((int)type >> 8), (byte)type, 0, 1, 0, 0, 0, 60, 0, (byte)rdata.Length }.Concat(rdata).ToArray();
        DnsResponse response = await DnsWire.DeserializeDnsWireResponse(null, false, message, null!);
        DnsAnswer answer = Assert.Single(response.Answers);
        return (Assert.IsType<T>(answer.TypedRecord), answer.Data);
    }

    private static T Parse<T>(DnsRecordType type, string raw) =>
        Assert.IsType<T>(new DnsAnswer { Type = type, DataRaw = raw }.TypedRecord);
}
