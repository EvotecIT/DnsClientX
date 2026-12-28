using System;
using System.Net;
using System.Net.Sockets;
using System.Runtime.InteropServices;

namespace DnsClientX {
    internal static class SocketBinding {
        // SO_RANDOMIZE_PORT from ws2def.h, which SocketOptionName does not list.
        private const SocketOptionName RandomizePort = (SocketOptionName)0x3005;

        /// <summary>
        /// Opens a socket for one UDP query. Each query needs its own unpredictable source port, because a forged
        /// reply has to guess the port as well as the transaction ID (RFC 5452).
        /// </summary>
        internal static UdpClient CreateUdpClient(AddressFamily family, IPEndPoint? localEndPoint = null,
            Action<Socket, IPEndPoint?, AddressFamily>? bind = null) {
            // Without an explicit bind the port is only picked on connect, after the attempts below.
            localEndPoint ??= new IPEndPoint(family == AddressFamily.InterNetworkV6 ? IPAddress.IPv6Any : IPAddress.Any, 0);
            for (int attempt = 1; ; attempt++) {
                try {
                    return OpenUdpClient(family, localEndPoint, bind ?? Bind);
                } catch (SocketException exception) when (attempt < MaximumBindAttempts
                    && exception.SocketErrorCode == SocketError.NoBufferSpaceAvailable) {
                    // Windows now and then fails to pick a random port. A new socket gets another one.
                }
            }
        }

        private const int MaximumBindAttempts = 4;

        private static UdpClient OpenUdpClient(AddressFamily family, IPEndPoint? localEndPoint,
            Action<Socket, IPEndPoint?, AddressFamily> bind) {
            var client = new UdpClient(family);
            try {
                if (RuntimeInformation.IsOSPlatform(OSPlatform.Windows)) {
                    // Windows otherwise hands out the next port in sequence. Other systems pick a random one.
                    try {
                        client.Client.SetSocketOption(SocketOptionLevel.Socket, RandomizePort, 1);
                    } catch (SocketException) {
                        // A Windows version without the option still gives every query its own port.
                    }
                }
                bind(client.Client, localEndPoint, family);
                return client;
            } catch {
                client.Dispose();
                throw;
            }
        }

        internal static void Bind(Socket socket, IPEndPoint? localEndPoint, AddressFamily remoteFamily) {
            if (localEndPoint == null) {
                return;
            }
            if (localEndPoint.AddressFamily != remoteFamily) {
                throw new ArgumentException(
                    $"Local endpoint family {localEndPoint.AddressFamily} does not match remote family {remoteFamily}.",
                    nameof(localEndPoint));
            }

            socket.Bind(new IPEndPoint(localEndPoint.Address, localEndPoint.Port));
        }
    }
}
