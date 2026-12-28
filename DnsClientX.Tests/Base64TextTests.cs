namespace DnsClientX.Tests;

/// <summary>Base64 that .NET 11 reads more strictly than earlier versions.</summary>
public class Base64TextTests {
    /// <summary>Bits that the padding makes unused are cleared, and other text is left alone.</summary>
    [Theory]
    [InlineData("AQI=", "AQI=")]
    [InlineData("AQJ=", "AQI=")]
    [InlineData("AR==", "AQ==")]
    [InlineData("AR=\r\n= ", "AQ=\r\n= ")]
    [InlineData("AQID", "AQID")]
    [InlineData("A===", "A===")]
    [InlineData("==", "==")]
    [InlineData("", "")]
    public void UnusedBitsAreCleared(string text, string expected) {
        Assert.Equal(expected, Base64Text.ClearUnusedBits(text));
    }

    /// <summary>A key whose last symbol has unused bits set gives the same bytes on every runtime.</summary>
    [Fact]
    public void KeysWithUnusedBitsAreAccepted() {
        Assert.Equal(new byte[] { 1, 2 }, TsigKey.FromBase64("key.example.com", "AQJ=").GetSecret());
        Assert.Equal(new byte[] { 1 }, Base64Text.Decode("AR=="));
    }

    /// <summary>Text that is not base64 is still rejected.</summary>
    [Theory]
    [InlineData("A===")]
    [InlineData("A?J=")]
    [InlineData("AQ=J")]
    public void InvalidTextIsRejected(string text) {
        Assert.Throws<FormatException>(() => Base64Text.Decode(text));
    }
}
