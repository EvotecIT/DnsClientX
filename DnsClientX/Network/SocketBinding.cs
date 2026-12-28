using System;
using System.Net;
using System.Net.Sockets;
using System.Runtime.InteropServices;

namespace DnsClientX {
    internal static class SocketBinding {
        // SO_RANDOMIZE_PORT from ws2def.h, which SocketOptionName does not list.
        private const SocketOptionName RandomizePort = (SocketOptionName)0x3005;
        private const int MaximumPortAttempts = 5;

        /// <summary>
        /// Opens a socket for one UDP query. Each query needs its own unpredictable source port, because a forged
        /// reply has to guess the port as well as the transaction ID (RFC 5452).
        /// </summary>
        internal static UdpClient CreateUdpClient(AddressFamily family, IPEndPoint? localEndPoint = null) {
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
                RetryPortSelection(() => Bind(client.Client, localEndPoint, family));
                return client;
            } catch {
                client.Dispose();
                throw;
            }
        }

        /// <summary>Connects a UDP socket. The system picks its source port here, unless it is already bound.</summary>
        internal static void ConnectUdp(UdpClient client, IPEndPoint server) => RetryPortSelection(() => client.Connect(server));

        /// <summary>
        /// Repeats a step that picks a random port. On Windows it sometimes fails with WSAENOBUFS although ports are
        /// free, and works when it is repeated at once.
        /// </summary>
        internal static void RetryPortSelection(Action pickPort) {
            for (int attempt = 1; ; attempt++) {
                try {
                    pickPort();
                    return;
                } catch (SocketException ex) when (ex.SocketErrorCode == SocketError.NoBufferSpaceAvailable && attempt < MaximumPortAttempts) {
                    // Try again with the next random port.
                }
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
