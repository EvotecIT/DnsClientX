using System;
using System.Linq;
using Xunit;

namespace DnsClientX.Tests {
    /// <summary>
    /// Tests for <see cref="DnsEndpointExtensions"/> helper methods.
    /// </summary>
    public class DnsEndpointExtensionsTests {
        /// <summary>
        /// Verifies that all endpoints have descriptions.
        /// </summary>
        [Fact]
        public void GetAllWithDescriptions_ReturnsAllEndpoints() {
            var all = DnsEndpointExtensions.GetAllWithDescriptions().ToList();
            int expectedCount = EndpointTestHelpers.AllEndpoints().Length;
            Assert.Equal(expectedCount, all.Count);
            Assert.All(all, pair => Assert.False(string.IsNullOrWhiteSpace(pair.Description)));
        }

        /// <summary>
        /// Verifies that configured endpoints are recognised as the public provider that publishes them.
        /// </summary>
        [Theory]
        [InlineData("udp@9.9.9.9:53", DnsEndpoint.Quad9)]
        [InlineData("1.1.1.1", DnsEndpoint.Cloudflare)]
        [InlineData("https://dns.google/dns-query", DnsEndpoint.Google)]
        [InlineData("tls@family.adguard-dns.com:853", DnsEndpoint.AdGuardFamily)]
        public void TryGetKnownProvider_PublishedAddressOrHost_ReturnsProvider(string configured, DnsEndpoint expected) {
            DnsResolverEndpoint endpoint = Assert.Single(EndpointParser.TryParseMany(new[] { configured }, out _));
            Assert.True(endpoint.TryGetKnownProvider(out DnsEndpoint provider));
            Assert.Equal(expected, provider);
        }

        /// <summary>
        /// Verifies that a private resolver is not mistaken for a public provider.
        /// </summary>
        [Fact]
        public void TryGetKnownProvider_UnpublishedAddress_ReturnsFalse() {
            DnsResolverEndpoint endpoint = Assert.Single(EndpointParser.TryParseMany(new[] { "udp@192.0.2.10:53" }, out _));
            Assert.False(endpoint.TryGetKnownProvider(out _));
        }
    }
}
