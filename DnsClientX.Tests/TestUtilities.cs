using System.IO;
using System.Net;
using System.Net.Http;
using System.Net.Sockets;
using System;
using System.Threading;
using System.Threading.Tasks;
using System.Collections.Generic;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using System.Runtime.InteropServices;

namespace DnsClientX.Tests {
    internal static class TestUtilities {
        /// <summary>
        /// Lets a UDP server go on after a reply to a client that has already closed its socket. Windows otherwise reports
        /// that at the next receive.
        /// </summary>
        internal static UdpClient KeepReceiving(UdpClient server) {
            if (RuntimeInformation.IsOSPlatform(OSPlatform.Windows)) {
                const int udpConnectionReset = unchecked((int)0x9800000C); // SIO_UDP_CONNRESET
                server.Client.IOControl((IOControlCode)udpConnectionReset, new byte[4], null);
            }
            return server;
        }

        /// <summary>Receives from the captured socket so legacy UdpClient disposal cannot clear the async completion target.</summary>
        internal static async Task<UdpReceiveResult> ReceiveUdpAsync(Socket? socket) {
            if (socket == null) {
                throw new ObjectDisposedException(nameof(UdpClient));
            }
            byte[] buffer = new byte[ushort.MaxValue];
            EndPoint remote = new IPEndPoint(socket.AddressFamily == AddressFamily.InterNetworkV6
                ? IPAddress.IPv6Any : IPAddress.Any, 0);
            SocketReceiveFromResult received = await socket.ReceiveFromAsync(
                new ArraySegment<byte>(buffer), SocketFlags.None, remote);
            byte[] packet = new byte[received.ReceivedBytes];
            Buffer.BlockCopy(buffer, 0, packet, 0, packet.Length);
            return new UdpReceiveResult(packet, (IPEndPoint)received.RemoteEndPoint);
        }

        /// <summary>Creates an untrusted TLS fixture certificate with a private key usable by Windows SChannel.</summary>
        internal static X509Certificate2 CreateTlsCertificate(CertificateRequest request) {
            using X509Certificate2 temporary = request.CreateSelfSigned(
                DateTimeOffset.UtcNow.AddMinutes(-1), DateTimeOffset.UtcNow.AddHours(1));
            return ImportForServer(temporary);
        }

        /// <summary>Imports a generated, exportable software fixture key for a native TLS server.</summary>
        /// <remarks>This helper accepts only test-created certificates, never user/store certificates or hardware keys.
        /// It writes no certificate store and omits PersistKeySet. The caller must dispose the returned certificate
        /// to release its temporary Windows software-key container or macOS keychain. Linux imports stay in memory.</remarks>
        internal static X509Certificate2 ImportForServer(X509Certificate2 certificate) {
            byte[] pfx = certificate.Export(X509ContentType.Pfx);
            try {
                // SChannel needs a temporary named software key; macOS requires a temporary keychain for PFX.
                // Omit PersistKeySet so disposal releases the key file/keychain. Use memory-only imports elsewhere.
                X509KeyStorageFlags keyStorage = RuntimeInformation.IsOSPlatform(OSPlatform.Windows) || RuntimeInformation.IsOSPlatform(OSPlatform.OSX)
                    ? X509KeyStorageFlags.DefaultKeySet : X509KeyStorageFlags.EphemeralKeySet;
                // The OpenSSL QUIC backend exports this generated software key to PKCS#12.
                // A macOS temporary-keychain import otherwise makes the fixture non-exportable.
                if (RuntimeInformation.IsOSPlatform(OSPlatform.OSX)) keyStorage |= X509KeyStorageFlags.Exportable;
#if NET9_0_OR_GREATER
                return X509CertificateLoader.LoadPkcs12(pfx, null, keyStorage,
                    Pkcs12LoaderLimits.Defaults);
#else
                return new X509Certificate2(pfx, (string?)null, keyStorage);
#endif
            } finally {
#if NET8_0_OR_GREATER
                CryptographicOperations.ZeroMemory(pfx);
#else
                Array.Clear(pfx, 0, pfx.Length);
#endif
            }
        }

        /// <summary>Repeats the question name with the letter case of the query in a reply for the same name, as DNS servers do.</summary>
        public static byte[] RepeatQueryName(byte[] query, byte[] response) {
            int offset = 12;
            while (query[offset] != 0) {
                offset += query[offset] + 1;
            }
            System.Buffer.BlockCopy(query, 12, response, 12, offset - 12);
            return response;
        }

        /// <summary>Reads the DO and CO flags from the OPT record behind the question, or zero without one.</summary>
        public static uint ReadOptFlags(byte[] query) {
            if (query[11] == 0) {
                return 0;
            }
            int offset = 12;
            while (query[offset] != 0) {
                offset += query[offset] + 1;
            }
            offset += 5 + 7;
            return (uint)((query[offset] << 8) | query[offset + 1]);
        }

        public static byte[] CreateResponseFromQuery(byte[] query, ushort flags = 0x8180) {
            if (query == null || query.Length < 17) throw new System.ArgumentException("A complete one-question DNS query is required.", nameof(query));
            int offset = 12;
            while (true) {
                if (offset >= query.Length) throw new System.ArgumentException("Query name is truncated.", nameof(query));
                int length = query[offset++];
                if (length == 0) break;
                if (length > 63 || offset + length > query.Length) throw new System.ArgumentException("Query name is malformed.", nameof(query));
                offset += length;
            }
            int questionEnd = checked(offset + 4);
            if (questionEnd > query.Length) throw new System.ArgumentException("Query question is truncated.", nameof(query));
            var response = new byte[questionEnd];
            response[0] = query[0];
            response[1] = query[1];
            response[2] = (byte)(flags >> 8);
            response[3] = (byte)flags;
            response[4] = 0;
            response[5] = 1;
            System.Buffer.BlockCopy(query, 12, response, 12, questionEnd - 12);
            return response;
        }

        public static async Task<byte[]> ReadDnsQueryAsync(HttpRequestMessage request) {
            if (request.Method == HttpMethod.Post) {
                if (request.Content == null) throw new ArgumentException("DNS POST request is missing content.", nameof(request));
                return await request.Content.ReadAsByteArrayAsync().ConfigureAwait(false);
            }

            string query = request.RequestUri?.Query ?? string.Empty;
            foreach (string item in query.TrimStart('?').Split('&')) {
                int separator = item.IndexOf('=');
                if (separator <= 0 || !string.Equals(item.Substring(0, separator), "dns", StringComparison.Ordinal)) continue;
                string encoded = Uri.UnescapeDataString(item.Substring(separator + 1)).Replace('-', '+').Replace('_', '/');
                switch (encoded.Length % 4) {
                    case 2: encoded += "=="; break;
                    case 3: encoded += "="; break;
                }
                return Convert.FromBase64String(encoded);
            }

            throw new ArgumentException("DNS GET request is missing the dns query parameter.", nameof(request));
        }

        public static byte[] CreateGrpcResponseFromRequest(byte[] request) {
            if (request == null || request.Length < 6 || request[0] != 0) {
                throw new ArgumentException("A complete uncompressed gRPC DNS request is required.", nameof(request));
            }

            int length = (request[1] << 24) | (request[2] << 16) | (request[3] << 8) | request[4];
            if (length < 1 || length != request.Length - 5) {
                throw new ArgumentException("The gRPC DNS request length prefix is invalid.", nameof(request));
            }

            var query = new byte[length];
            Buffer.BlockCopy(request, 5, query, 0, length);
            byte[] dnsResponse = CreateResponseFromQuery(query);
            var response = new byte[dnsResponse.Length + 5];
            response[0] = 0;
            response[1] = (byte)(dnsResponse.Length >> 24);
            response[2] = (byte)(dnsResponse.Length >> 16);
            response[3] = (byte)(dnsResponse.Length >> 8);
            response[4] = (byte)dnsResponse.Length;
            Buffer.BlockCopy(dnsResponse, 0, response, 5, dnsResponse.Length);
            return response;
        }

        public static int GetFreePort() {
            return GetFreeTcpPort();
        }

        public static int GetFreeTcpPort() {
            TcpListener listener = new TcpListener(IPAddress.Loopback, 0);
            listener.Start();
            int port = ((IPEndPoint)listener.LocalEndpoint).Port;
            listener.Stop();
            return port;
        }

        public static int GetFreeUdpPort() {
            using var socket = new Socket(AddressFamily.InterNetwork, SocketType.Dgram, ProtocolType.Udp);
            socket.Bind(new IPEndPoint(IPAddress.Loopback, 0));
            return ((IPEndPoint)socket.LocalEndPoint!).Port;
        }

        /// <summary>Reserves a loopback DNS port for both protocols; callers own both bound sockets.</summary>
        internal static (UdpClient Udp, TcpListener Tcp) BindUdpAndTcp() {
            // TCP and UDP exclusions differ, and ephemeral allocators can walk a whole
            // excluded range. Spread candidates across the private-port range instead.
            var candidates = new Random(Guid.NewGuid().GetHashCode());
            SocketException? lastFailure = null;
            for (int attempt = 0; attempt < 64; attempt++) {
                var tcp = new TcpListener(IPAddress.Loopback, candidates.Next(49152, 65536));
                UdpClient? udp = null;
                try {
                    tcp.Start();
                    int port = ((IPEndPoint)tcp.LocalEndpoint).Port;
                    udp = new UdpClient();
                    udp.Client.Bind(new IPEndPoint(IPAddress.Loopback, port));
                    return (udp, tcp);
                } catch (SocketException exception) when (exception.SocketErrorCode is SocketError.AddressAlreadyInUse or SocketError.AccessDenied) {
                    udp?.Dispose();
                    tcp.Stop();
                    lastFailure = exception;
                } catch {
                    udp?.Dispose();
                    tcp.Stop();
                    throw;
                }
            }
            throw new IOException("Could not reserve a local DNS port for both UDP and TCP.", lastFailure);
        }

        public static async Task ReadExactlyAsync(Stream stream, byte[] buffer, int length, CancellationToken token) {
#if NET6_0_OR_GREATER
            await stream.ReadExactlyAsync(buffer.AsMemory(0, length), token);
#else
            int offset = 0;
            while (offset < length) {
                int bytesRead = await stream.ReadAsync(buffer, offset, length - offset, token);
                if (bytesRead == 0) {
                    throw new EndOfStreamException();
                }

                offset += bytesRead;
            }
#endif
        }
    }
}
