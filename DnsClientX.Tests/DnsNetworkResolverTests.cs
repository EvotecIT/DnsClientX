using System;
using System.Linq;
using System.Net;
using Xunit;

namespace DnsClientX.Tests;

/// <summary>Covers encrypted resolvers that a network advertises through DHCP.</summary>
public class DnsNetworkResolverTests {
    private const string Dot = "0001 0004 03 646F74";
    private const string DohAndDot = "0001 0007 02 6832 03 646F74 0003 0002 20FB 0007 0010 2F646E732D71756572797B3F646E737D";

    /// <summary>One DHCPv4 option can hold several resolvers, and lower priorities come first.</summary>
    [Fact]
    public void DhcpV4OptionHoldsSeveralResolvers() {
        byte[] option = V4(2, "0A000001 0A000002", DohAndDot).Concat(V4(0, "0A000003", Dot)).Concat(NameOnly(3)).ToArray();

        DnsNetworkResolver[] resolvers = DnsNetworkResolver.ParseDhcpV4(option);

        Assert.Equal(new[] { 0, 2, 3 }, resolvers.Select(resolver => resolver.Priority));
        Assert.All(resolvers, resolver => Assert.Equal("dns.example", resolver.Name.TrimEnd('.')));
        Assert.Equal(new[] { "10.0.0.1", "10.0.0.2" }, resolvers[1].Addresses.Select(address => address.ToString()));
        Assert.Equal(new[] { ("h2", 8443), ("dot", 8443) }, resolvers[1].Bindings.Select(binding => (binding.Alpn, binding.Port)));
        Assert.Equal("dot", Assert.Single(resolvers[0].Bindings).Alpn);
        Assert.Empty(resolvers[2].Addresses);
        Assert.False(resolvers[2].IsSupported);
        Assert.Throws<InvalidOperationException>(() => resolvers[2].CreateConfiguration());
    }

    /// <summary>A DHCPv6 option holds one resolver and uses longer length fields.</summary>
    [Fact]
    public void DhcpV6OptionHoldsOneResolver() {
        DnsNetworkResolver? resolver = DnsNetworkResolver.ParseDhcpV6(Hex("0001 000D" + Name + "0010 20010DB8000000000000000000000001" + Dot));

        Assert.NotNull(resolver);
        Assert.Equal("2001:db8::1", Assert.Single(resolver!.Addresses).ToString());
        Assert.Equal(853, Assert.Single(resolver.Bindings).Port);
    }

    /// <summary>An invalid resolver is left out, and the ones after it are kept.</summary>
    [Theory]
    [InlineData("7F000001", Dot)]
    [InlineData("E0000001", Dot)]
    [InlineData("", Dot)]
    [InlineData("0A0000", Dot)]
    [InlineData("0A000001", "0001 0004 03 646F74 0004 0004 0A000001")]
    [InlineData("0A000001", "0001 0009 03 646F74")]
    [InlineData("0A000001", "0003 0002 0355 0001 0004 03 646F74")]
    [InlineData("0A000001", "0001 0003 02 6832")]
    [InlineData("0A000001", "0001 0003 02 6832 0007 0004 2F626164")]
    public void InvalidResolverIsLeftOut(string addresses, string parameters) {
        byte[] option = V4(1, addresses, parameters).Concat(V4(2, "0A000009", Dot)).Concat(new byte[] { 1, 0, 9 }).ToArray();

        Assert.Equal(2, Assert.Single(DnsNetworkResolver.ParseDhcpV4(option)).Priority);
    }

    /// <summary>A name that is not a host name is left out, because it could change the URL of the resolver.</summary>
    [Theory]
    [InlineData(':')]
    [InlineData('/')]
    [InlineData('@')]
    [InlineData('?')]
    [InlineData('#')]
    public void NameThatIsNotAHostNameIsLeftOut(char character) {
        byte[] option = V4(1, "0A000001", DohAndDot);
        option[7] = (byte)character;

        Assert.Empty(DnsNetworkResolver.ParseDhcpV4(option));
    }

    /// <summary>The name must fill its field exactly, without compression, and data can end at any point.</summary>
    [Fact]
    public void BrokenDataNeverThrows() {
        Assert.Empty(DnsNetworkResolver.ParseDhcpV4(Hex("0005 0001 02 C000")));
        Assert.Empty(DnsNetworkResolver.ParseDhcpV4(Hex("0004 0001 01 00")));
        Assert.Null(DnsNetworkResolver.ParseDhcpV6(Hex("0001 0010" + Name + "000000")));
        byte[] valid = V4(1, "0A000001", DohAndDot);
        for (int length = 0; length < valid.Length; length++) {
            Assert.Empty(DnsNetworkResolver.ParseDhcpV4(valid.Take(length).ToArray()));
        }

        byte[] nameOnly = Hex("0001 000D" + Name);
        byte[] withAddress = nameOnly.Concat(Hex("0010 20010DB8000000000000000000000001")).ToArray();
        valid = withAddress.Concat(Hex(Dot)).ToArray();
        Assert.NotNull(DnsNetworkResolver.ParseDhcpV6(valid));
        for (int length = 0; length < valid.Length; length++) {
            // The parameters, or everything after the name, may be missing.
            bool complete = length == nameOnly.Length || length == withAddress.Length;
            Assert.Equal(complete, DnsNetworkResolver.ParseDhcpV6(valid.Take(length).ToArray()) != null);
        }
    }

    /// <summary>An IPv4 address written as IPv6 follows the IPv4 rules.</summary>
    [Theory]
    [InlineData("E0000001", false)]
    [InlineData("7F000001", false)]
    [InlineData("0A000001", true)]
    public void MappedAddressFollowsTheIpv4Rules(string address, bool usable) {
        byte[] option = Hex("0001 000D" + Name + "0010 00000000000000000000FFFF" + address + Dot);

        Assert.Equal(usable, DnsNetworkResolver.ParseDhcpV6(option) != null);
    }

    /// <summary>The connection goes to the advertised address and needs a certificate for the advertised name.</summary>
    [Fact]
    public void ConfigurationKeepsTheNameForTheCertificate() {
        DnsNetworkResolver resolver = Assert.Single(DnsNetworkResolver.ParseDhcpV4(V4(1, "0A000001 0A000002", DohAndDot)));
        DnsServiceBinding dot = resolver.Bindings.Single(binding => binding.Alpn == "dot");
        DnsServiceBinding doh = resolver.Bindings.Single(binding => binding.Alpn == "h2");

        Configuration configuration = resolver.CreateConfiguration(dot, resolver.Addresses[1]);
        Assert.Equal((DnsRequestFormat.DnsOverTLS, "10.0.0.2", 8443, "dns.example"),
            (configuration.RequestFormat, configuration.Hostname, configuration.Port, configuration.TlsServerName));
#if NET
        configuration = resolver.CreateConfiguration();
        Assert.Equal((DnsRequestFormat.DnsOverHttps, "https://dns.example:8443/dns-query", "10.0.0.1"),
            (configuration.RequestFormat, configuration.BaseUri!.AbsoluteUri, configuration.ConnectionAddress!.ToString()));
        // HTTP/3 would ignore the address, so the version must not go up.
        Assert.Equal(System.Net.Http.HttpVersionPolicy.RequestVersionExact, DnsHttpRequestSettings.VersionPolicy(configuration));
#else
        Assert.Throws<NotSupportedException>(() => resolver.CreateConfiguration(doh));
        Assert.Equal(DnsRequestFormat.DnsOverTLS, resolver.CreateConfiguration().RequestFormat);
#endif
        Assert.Throws<ArgumentException>(() => resolver.CreateConfiguration(doh, IPAddress.Parse("192.0.2.1")));
    }

    /// <summary>Transports that this system can't use are reported when the configuration is created.</summary>
    [Fact]
    public void UnsupportedTransportIsReported() {
        DnsNetworkResolver http3 = Assert.Single(DnsNetworkResolver.ParseDhcpV4(V4(1, "0A000001", "0001 0003 02 6833 0007 0010 2F646E732D71756572797B3F646E737D")));
        Assert.False(http3.IsSupported);
        Assert.Throws<NotSupportedException>(() => http3.CreateConfiguration(http3.Bindings[0]));

        DnsNetworkResolver quic = Assert.Single(DnsNetworkResolver.ParseDhcpV4(V4(1, "0A000001", "0001 0004 03 646F71")));
        Assert.Equal(DnsTransportCapabilities.SupportsDnsOverQuic, quic.IsSupported);
    }

    /// <summary>A link-local address works only with the scope of its interface.</summary>
    [Fact]
    public void LinkLocalAddressNeedsItsInterface() {
        DnsNetworkResolver resolver = DnsNetworkResolver.ParseDhcpV6(Hex("0001 000D" + Name + "0010 FE800000000000000000000000000001" + Dot))!;

        Assert.False(resolver.IsSupported);
        Assert.Throws<InvalidOperationException>(() => resolver.CreateConfiguration());
        Assert.Equal("fe80::1%7", resolver.CreateConfiguration(address: new IPAddress(resolver.Addresses[0].GetAddressBytes(), 7)).Hostname);
    }

    private const string Name = "03646E73 076578616D706C65 00";

    private static byte[] V4(byte priority, string addresses, string parameters) {
        byte[] address = Hex(addresses);
        return Instance(new byte[] { 0, priority, 13 }.Concat(Hex(Name)).Concat(new[] { (byte)address.Length }).Concat(address).Concat(Hex(parameters)).ToArray());
    }

    private static byte[] NameOnly(byte priority) => Instance(new byte[] { 0, priority, 13 }.Concat(Hex(Name)).ToArray());
    private static byte[] Instance(byte[] data) => new byte[] { 0, (byte)data.Length }.Concat(data).ToArray();

    private static byte[] Hex(string text) {
        text = text.Replace(" ", string.Empty);
        return Enumerable.Range(0, text.Length / 2).Select(index => Convert.ToByte(text.Substring(index * 2, 2), 16)).ToArray();
    }
}
