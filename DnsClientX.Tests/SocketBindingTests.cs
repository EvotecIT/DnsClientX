using System.Net.Sockets;

namespace DnsClientX.Tests;

/// <summary>Tests how UDP sockets get their source port.</summary>
public class SocketBindingTests {
    /// <summary>Windows sometimes reports WSAENOBUFS for a random port, and the next attempt works.</summary>
    [Fact]
    public void PortSelectionIsRepeatedWhenWindowsReportsNoBufferSpace() {
        int attempts = 0;
        SocketBinding.RetryPortSelection(() => {
            if (++attempts < 3) {
                throw new SocketException((int)SocketError.NoBufferSpaceAvailable);
            }
        });
        Assert.Equal(3, attempts);
    }

    /// <summary>A lasting shortage and other errors are still reported.</summary>
    [Theory]
    [InlineData(SocketError.NoBufferSpaceAvailable, 5)]
    [InlineData(SocketError.AddressAlreadyInUse, 1)]
    public void PortSelectionReportsLastingErrors(SocketError error, int expectedAttempts) {
        int attempts = 0;
        var exception = Assert.Throws<SocketException>(() => SocketBinding.RetryPortSelection(() => {
            attempts++;
            throw new SocketException((int)error);
        }));
        Assert.Equal(error, exception.SocketErrorCode);
        Assert.Equal(expectedAttempts, attempts);
    }
}
