using System;
using System.Collections.Generic;
using System.Linq;
using System.Text;
using Xunit;

namespace DnsClientX.Tests;

/// <summary>Zone data keeps its owner names, strings and tags through parsing and dynamic updates.</summary>
public class ZoneDataPresentationTests {
    /// <summary>An owner that looks like a TTL, class or type is still the owner when the line starts with it.</summary>
    [Fact]
    public void OwnersThatLookLikeFieldsAreOwners() {
        const string zone = "$ORIGIN example.com.\n$TTL 60\nns A 192.0.2.1\nmx 300 IN A 192.0.2.2\n10 PTR host.example.com.\nin A 192.0.2.3\na A 192.0.2.4\n    TXT \"same owner\"\n";
        DnsZoneFileParseResult result = DnsZoneFileParser.Parse(zone);
        Assert.Equal(new[] { "ns", "mx", "10", "in", "a", "a" }, result.Records.Select(record => record.Name.Split('.')[0]));
        Assert.Equal(new[] { 60, 300, 60, 60, 60, 60 }, result.Records.Select(record => record.TTL));
        Assert.Equal(DnsRecordType.PTR, result.Records[2].Type);
    }

    /// <summary>Quoted strings are sent without quotes and escapes, one character-string each.</summary>
    [Theory]
    [InlineData("\"v=spf1 -all\"", "v=spf1 -all")]
    [InlineData("\"first\" \"second\"", "first|second")]
    [InlineData("\"say \\\"hi\\\" \\\\ \\065\"", "say \"hi\" \\ A")]
    [InlineData("plain text; no quotes", "plain text; no quotes")]
    [InlineData("\"\"", "")]
    [InlineData("za\u017c\u00f3\u0142\u0107", "za\u017c\u00f3\u0142\u0107")]
    public void TxtUpdateSendsTheMeaningOfTheText(string data, string expected) {
        byte[] rdata = Rdata(DnsRecordType.TXT, data);
        var strings = new List<string>();
        for (int offset = 0; offset < rdata.Length; offset += rdata[offset] + 1) strings.Add(Encoding.UTF8.GetString(rdata, offset + 1, rdata[offset]));
        Assert.Equal(expected, string.Join("|", strings));
    }

    /// <summary>An escaped octet above 127 is that octet, not its UTF-8 form.</summary>
    [Fact]
    public void TxtUpdateSendsEscapedOctets() => Assert.Equal(new byte[] { 2, 200, 255 }, Rdata(DnsRecordType.TXT, "\"\\200\\255\""));

    /// <summary>CAA values are sent without their quotes and escapes.</summary>
    [Fact]
    public void CaaUpdateSendsTheValue() {
        byte[] rdata = Rdata(DnsRecordType.CAA, "0 issue \"ca.example\\; policy=ev\"");
        Assert.Equal("ca.example; policy=ev", Encoding.ASCII.GetString(rdata, 2 + rdata[1], rdata.Length - 2 - rdata[1]));
    }

    /// <summary>The DKIM version tag is optional, but other tagged text is not a DKIM key.</summary>
    [Theory]
    [InlineData("k=rsa; p=AbCd==", true)]
    [InlineData("p=", true)]
    [InlineData("p=none; rua=mailto:a@example.com", false)]
    [InlineData("k=rsa", false)]
    [InlineData("v=DKIM2; p=AbCd", false)]
    public void DkimVersionIsOptional(string text, bool expected) => Assert.Equal(expected, DkimRecord.TryParse(text, out _));

    /// <summary>TLSA data in zone file parentheses is typed like any other TLSA record.</summary>
    [Fact]
    public void TlsaParenthesesAreSyntax() {
        var answer = new DnsAnswer { Type = DnsRecordType.TLSA, DataRaw = "3 1 1 ( 0a0b 0c0d )" };
        Assert.Equal("0A0B0C0D", Assert.IsType<TlsaRecord>(DnsRecordFactory.Create(answer)).AssociationData);
    }

    private static byte[] Rdata(DnsRecordType type, string data) {
        byte[] message = DnsUpdateMessage.CreateAddMessage("example.com", "x.example.com", type, data, 60).WireData;
        int offset = SkipName(message, 12) + 4;
        offset = SkipName(message, offset) + 8;
        int length = message[offset] << 8 | message[offset + 1];
        return message.Skip(offset + 2).Take(length).ToArray();
    }

    private static int SkipName(byte[] message, int offset) {
        while (message[offset] != 0) {
            if ((message[offset] & 0xC0) == 0xC0) return offset + 2;
            offset += message[offset] + 1;
        }
        return offset + 1;
    }
}
