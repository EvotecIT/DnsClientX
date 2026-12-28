#if NET8_0_OR_GREATER
using System;
using System.Collections.Concurrent;
using System.IO;
using System.Linq;
using System.Net;
using System.Net.Sockets;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using System.Threading;
using System.Threading.Tasks;
using Microsoft.AspNetCore.Builder;
using Microsoft.AspNetCore.Hosting;
using Microsoft.AspNetCore.Hosting.Server;
using Microsoft.AspNetCore.Hosting.Server.Features;
using Microsoft.AspNetCore.Http;
using Microsoft.AspNetCore.Server.Kestrel.Core;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Logging;
using Xunit;

namespace DnsClientX.Tests;

/// <summary>DoH lookups recover when an HTTP/2 connection dies without closing.</summary>
[Collection("NoParallel")]
public sealed class HttpConnectionRecoveryTests {
    /// <summary>After one timed-out lookup, or within one lookup that may retry, a new connection is used.</summary>
    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public Task DeadHttp2ConnectionIsReplaced(bool retry) => WithServerAsync(async (client, proxy) => {
        Assert.Equal(DnsResponseCode.NoError, (await client.Resolve("one.example", DnsRecordType.A, retryOnTransient: false)).Status);
        int before = proxy.Connections;
        proxy.FreezeOpenConnections();

        if (!retry) {
            DnsResponse timedOut = await client.Resolve("two.example", DnsRecordType.A, retryOnTransient: false);
            Assert.Equal(DnsQueryErrorCode.Timeout, timedOut.ErrorCode);
        }
        DnsResponse recovered = await client.Resolve("three.example", DnsRecordType.A, retryOnTransient: retry, retryDelayMs: 1);
        Assert.Equal(DnsResponseCode.NoError, recovered.Status);
        Assert.Equal(before + 1, proxy.Connections);
    });

    /// <summary>An HTTP error for another name shows that the connection works, so one stalled name does not replace it.</summary>
    [Fact]
    public Task HttpErrorKeepsTheConnection() => WithServerAsync(async (client, proxy) => {
        Assert.Equal(DnsResponseCode.NoError, (await client.Resolve("one.example", DnsRecordType.A, retryOnTransient: false)).Status);
        int before = proxy.Connections;
        Task<DnsResponse> stalled = client.Resolve("stall.example", DnsRecordType.A, retryOnTransient: false);
        await Task.Delay(200);
        await Assert.ThrowsAsync<DnsClientException>(() => client.Resolve("error.example", DnsRecordType.A, retryOnTransient: false));
        Assert.Equal(DnsQueryErrorCode.Timeout, (await stalled).ErrorCode);
        Assert.Equal(DnsResponseCode.NoError, (await client.Resolve("two.example", DnsRecordType.A, retryOnTransient: false)).Status);
        Assert.Equal(before, proxy.Connections);
    });

    private static async Task WithServerAsync(Func<ClientX, Proxy, Task> test) {
        using RSA key = RSA.Create(2048);
        using X509Certificate2 certificate = TestUtilities.CreateTlsCertificate(
            new CertificateRequest("CN=localhost", key, HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1));
        WebApplicationBuilder builder = WebApplication.CreateSlimBuilder();
        builder.Logging.ClearProviders();
        builder.WebHost.ConfigureKestrel(options => options.Listen(IPAddress.Loopback, 0, endpoint => {
            endpoint.Protocols = HttpProtocols.Http2;
            endpoint.UseHttps(certificate);
        }));
        await using WebApplication application = builder.Build();
        application.Map("/dns-query", async context => {
            string encoded = context.Request.Query["dns"].ToString().Replace('-', '+').Replace('_', '/');
            byte[] query = Convert.FromBase64String(encoded.PadRight((encoded.Length + 3) / 4 * 4, '='));
            string text = System.Text.Encoding.ASCII.GetString(query);
            if (text.Contains("stall", StringComparison.Ordinal)) {
                await Task.Delay(Timeout.Infinite, context.RequestAborted);
            }
            if (text.Contains("error", StringComparison.Ordinal)) {
                context.Response.StatusCode = StatusCodes.Status503ServiceUnavailable;
                return;
            }
            context.Response.ContentType = "application/dns-message";
            await context.Response.Body.WriteAsync(TestUtilities.CreateResponseFromQuery(query), context.RequestAborted);
        });
        await application.StartAsync();
        int backend = new Uri(application.Services.GetRequiredService<IServer>().Features
            .Get<IServerAddressesFeature>()!.Addresses.Single()).Port;

        using var proxy = new Proxy(backend);
        var configuration = new Configuration(new Uri($"https://127.0.0.1:{proxy.Port}/dns-query"), DnsRequestFormat.DnsOverHttp2) {
            TimeOut = 3000
        };
        using var client = new ClientX(configuration, ignoreCertificateErrors: true);
        await test(client, proxy);
    }

    /// <summary>Forwards TCP, and can swallow everything on the open connections as a lost network path does.</summary>
    private sealed class Proxy : IDisposable {
        private readonly TcpListener _listener = new(IPAddress.Loopback, 0);
        private readonly ConcurrentBag<Socket> _sockets = new();
        private int _connections;
        private int _frozenUpTo;

        internal Proxy(int backend) {
            _listener.Start();
            _ = Task.Run(async () => {
                try {
                    while (true) {
                        Socket client = await _listener.AcceptSocketAsync();
                        int number = Interlocked.Increment(ref _connections);
                        var server = new Socket(SocketType.Stream, ProtocolType.Tcp);
                        _sockets.Add(client);
                        _sockets.Add(server);
                        await server.ConnectAsync(IPAddress.Loopback, backend);
                        _ = PumpAsync(client, server, number);
                        _ = PumpAsync(server, client, number);
                    }
                } catch (Exception exception) when (exception is ObjectDisposedException or SocketException or InvalidOperationException) {
                    // The test ended.
                }
            });
        }

        internal int Port => ((IPEndPoint)_listener.LocalEndpoint).Port;
        internal int Connections => Volatile.Read(ref _connections);
        internal void FreezeOpenConnections() => Volatile.Write(ref _frozenUpTo, Connections);

        private async Task PumpAsync(Socket from, Socket to, int number) {
            var buffer = new byte[8192];
            try {
                int count;
                while ((count = await from.ReceiveAsync(buffer, SocketFlags.None)) > 0) {
                    if (number > Volatile.Read(ref _frozenUpTo)) {
                        await to.SendAsync(buffer.AsMemory(0, count), SocketFlags.None);
                    }
                }
            } catch (Exception exception) when (exception is ObjectDisposedException or SocketException) {
                // One side closed.
            }
        }

        public void Dispose() {
            _listener.Stop();
            foreach (Socket socket in _sockets) {
                socket.Dispose();
            }
        }
    }
}
#endif
