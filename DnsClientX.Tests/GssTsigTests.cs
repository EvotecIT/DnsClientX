using System;
using System.Collections.Generic;
using System.IO;
using System.Linq;
using System.Net;
using System.Net.Sockets;
using System.Security.Cryptography;
using System.Threading;
using System.Threading.Tasks;
using Xunit;

namespace DnsClientX.Tests;

/// <summary>Covers updates signed with a Kerberos login against a loopback server with a stand-in for Kerberos.</summary>
[Collection("NoParallel")]
public class GssTsigTests {
    /// <summary>What the server does wrong, if anything.</summary>
    public enum Fault {
        /// <summary>Nothing.</summary>
        None,
        /// <summary>The last reply of the login is not signed.</summary>
        UnsignedLogin,
        /// <summary>The last reply of the login was changed on the way.</summary>
        ChangedLogin,
        /// <summary>The login is refused with a response code.</summary>
        RefusedLogin,
        /// <summary>The login is refused with an error in the TKEY record.</summary>
        LoginError,
        /// <summary>The reply has no TKEY record.</summary>
        NoTkey,
        /// <summary>The login never ends.</summary>
        EndlessLogin,
        /// <summary>The reply to the update is not signed.</summary>
        UnsignedUpdate,
        /// <summary>The reply to the update was changed on the way.</summary>
        ChangedUpdate,
        /// <summary>The server no longer knows the login.</summary>
        ForgottenLogin
    }

    /// <summary>The login uses the host name of the server, and the update and its reply are signed.</summary>
    [Theory]
    [InlineData(1)]
    [InlineData(3)]
    public async Task UpdateIsSignedWithTheLogin(int rounds) {
        using var server = new Server(rounds, Fault.None);
        using ClientX client = server.CreateClient(out List<StandInContext> contexts);

        DnsResponse response = await client.UpdateRecordAsync("example.com", "www.example.com", DnsRecordType.A, "192.0.2.10");
        await client.UpdateRecordsAsync(new DnsUpdateBatch("example.com", new[] {
            DnsUpdateOperation.DeleteRrset("www.example.com", DnsRecordType.A)
        }));

        Assert.Equal(DnsResponseCode.NoError, response.Status);
        Assert.Equal(2, server.Updates);
        Assert.Equal(2 * rounds, server.Logins);
        Assert.Equal(2, server.KeyNames.Distinct().Count());
        Assert.All(contexts, context => Assert.Equal(("dc01.example.com", true), (context.ServerName, context.Disposed)));
    }

    /// <summary>A reply that proves nothing never counts as success, and an update is only sent after a complete login.</summary>
    [Theory]
    [InlineData(Fault.UnsignedLogin, 0, "missing TSIG")]
    [InlineData(Fault.ChangedLogin, 0, "MAC is invalid")]
    [InlineData(Fault.RefusedLogin, 0, "Refused")]
    [InlineData(Fault.LoginError, 0, "BADKEY")]
    [InlineData(Fault.NoTkey, 0, "does not support GSS-TSIG")]
    [InlineData(Fault.EndlessLogin, 0, "did not finish")]
    [InlineData(Fault.UnsignedUpdate, 1, "missing TSIG")]
    [InlineData(Fault.ChangedUpdate, 1, "MAC is invalid")]
    [InlineData(Fault.ForgottenLogin, 1, "BADKEY")]
    public async Task UnprovenRepliesAreRejected(Fault fault, int updates, string message) {
        using var server = new Server(1, fault);
        using ClientX client = server.CreateClient(out List<StandInContext> contexts);

        var exception = await Assert.ThrowsAsync<DnsClientException>(() =>
            client.UpdateRecordAsync("example.com", "www.example.com", DnsRecordType.A, "192.0.2.10"));

        Assert.Contains(message, exception.Message);
        Assert.Equal(updates, server.Updates);
        Assert.True(Assert.Single(contexts).Disposed);
    }

    /// <summary>A login that waits for a domain controller can be canceled, and is closed only when the wait ends.</summary>
    [Fact]
    public async Task WaitingLoginCanBeCanceled() {
        using var server = new Server(1, Fault.None);
        using ClientX client = server.CreateClient(out List<StandInContext> contexts);
        Func<string, NetworkCredential?, IGssSecurityContext> create = client.EndpointConfiguration.GssTsig!.ContextFactory!;
        using var started = new ManualResetEventSlim();
        using var release = new ManualResetEventSlim();
        client.EndpointConfiguration.GssTsig = new GssTsigOptions {
            ServerName = "dc01.example.com",
            ContextFactory = (name, credential) => {
                IGssSecurityContext context = create(name, credential);
                contexts[0].BeforeStep = () => {
                    started.Set();
                    release.Wait();
                };
                return context;
            }
        };
        using var cancellation = new CancellationTokenSource();
        try {
            Task<DnsResponse> update = client.UpdateRecordAsync("example.com", "www.example.com", DnsRecordType.A, "192.0.2.10",
                cancellationToken: cancellation.Token);
            Assert.True(await Task.Run(() => started.Wait(10000)));
            cancellation.Cancel();

            Assert.Same(update, await Task.WhenAny(update, Task.Delay(10000)));
            await Assert.ThrowsAnyAsync<OperationCanceledException>(() => update);
            Assert.False(contexts[0].Disposed);
        } finally {
            release.Set();
        }

        Assert.True(await Task.Run(() => SpinWait.SpinUntil(() => contexts[0].Disposed, 10000)));
        Assert.Equal(0, server.Logins);
    }

    /// <summary>Settings that can't work are reported before anything is sent.</summary>
    [Fact]
    public async Task WrongSettingsAreReportedBeforeTheLogin() {
        using var server = new Server(1, Fault.None);
        using ClientX client = server.CreateClient(out List<StandInContext> contexts);
        GssTsigOptions options = client.EndpointConfiguration.GssTsig!;
        Task<DnsResponse> Update(string data) => client.UpdateRecordAsync("example.com", "www.example.com", DnsRecordType.A, data);

        await Assert.ThrowsAsync<ArgumentException>(() => Update("not an address"));
        client.EndpointConfiguration.GssTsig = new GssTsigOptions { ContextFactory = options.ContextFactory };
        Assert.Contains("ServerName", (await Assert.ThrowsAsync<InvalidOperationException>(() => Update("192.0.2.10"))).Message);
        client.EndpointConfiguration.GssTsig = options;
        client.EndpointConfiguration.TsigKey = new TsigKey("key.example.com", new byte[16]);
        await Assert.ThrowsAsync<InvalidOperationException>(() => Update("192.0.2.10"));

        Assert.Empty(contexts);
        Assert.Equal(0, server.Logins);
        Assert.Equal("dc01.example.com", new GssTsigOptions().GetServerName("dc01.example.com."));
    }

#if NET
    /// <summary>The system login produces signatures that the other side accepts, and rejects changed messages.</summary>
    [Fact]
    public void SystemLoginSignsMessages() {
        if (!OperatingSystem.IsWindows()) {
            return;
        }
        // Kerberos needs a domain. NTLM uses the same calls and works on one computer. Updates never use it.
        using IGssSecurityContext client = GssSecurityContext.Create("DNS/localhost", null, "NTLM", requireMutualAuthentication: false);
        using var server = new System.Net.Security.NegotiateAuthentication(new System.Net.Security.NegotiateAuthenticationServerOptions {
            Package = "NTLM", RequiredProtectionLevel = System.Net.Security.ProtectionLevel.Sign
        });
        byte[]? token = null;
        bool complete = false;
        while (!complete || token != null) {
            token = client.Step(token, out complete);
            if (token != null) {
                token = server.GetOutgoingBlob(token, out _);
            }
        }
        byte[] message = { 1, 2, 3 };

        Assert.True(server.VerifyIntegrityCheck(message, client.Sign(message)));
        for (int index = 0; index < 2; index++) {
            var signature = new System.Buffers.ArrayBufferWriter<byte>();
            server.ComputeIntegrityCheck(message, signature);
            Assert.Equal(index == 0, client.Verify(index == 0 ? message : new byte[] { 1, 2, 4 }, signature.WrittenSpan.ToArray()));
        }
    }
#endif

    /// <summary>Stands in for Kerberos: numbered HMAC signatures, separate for each direction, as Kerberos has.</summary>
    private sealed class StandInContext : IGssSecurityContext {
        private readonly int _rounds;
        private readonly bool _isServer;
        private int _step;
        private int _sent;
        private int _received;

        internal StandInContext(string serverName, int rounds, bool isServer) {
            ServerName = serverName;
            _rounds = rounds;
            _isServer = isServer;
        }

        internal string ServerName { get; }
        internal bool Disposed { get; private set; }
        internal Action? BeforeStep { get; set; }

        public byte[]? Step(byte[]? incoming, out bool complete) {
            BeforeStep?.Invoke();
            Assert.Equal(_step == 0 ? null : new[] { (byte)(100 + _step) }, incoming);
            complete = _step == _rounds;
            return complete ? null : new[] { (byte)++_step };
        }

        public byte[] Sign(byte[] message) => Compute(message, _isServer, _sent++);
        public bool Verify(byte[] message, byte[] signature) => Compute(message, !_isServer, _received++).SequenceEqual(signature);
        public void Dispose() => Disposed = true;

        private static byte[] Compute(byte[] message, bool fromServer, int number) {
            using var hmac = new HMACSHA256(new byte[] { (byte)(fromServer ? 1 : 2), (byte)number });
            return hmac.ComputeHash(message);
        }
    }

    private sealed class ServerSignature : DnsTsigAuthenticator {
        private readonly StandInContext _context;
        internal ServerSignature(string name, StandInContext context) {
            Name = name;
            _context = context;
        }
        internal override string Name { get; }
        internal override string AlgorithmName => "gss-tsig.";
        internal override byte[] Sign(byte[] value) => _context.Sign(value);
        internal override bool Verify(byte[] value, byte[] mac, int priorMacLength) => _context.Verify(value, mac);
    }

    private sealed class Server : IDisposable {
        private readonly TcpListener _listener = new(IPAddress.Loopback, 0);
        private readonly Dictionary<string, ServerSignature> _logins = new();
        private readonly int _rounds;
        private readonly Fault _fault;
        private Exception? _failure;

        internal Server(int rounds, Fault fault) {
            _rounds = rounds;
            _fault = fault;
            _listener.Start();
            _ = Task.Run(async () => {
                try {
                    while (true) {
                        using TcpClient client = await _listener.AcceptTcpClientAsync();
                        NetworkStream stream = client.GetStream();
                        var length = new byte[2];
                        await DnsWire.ReadExactAsync(stream, length, 0, 2, CancellationToken.None);
                        var query = new byte[(length[0] << 8) | length[1]];
                        await DnsWire.ReadExactAsync(stream, query, 0, query.Length, CancellationToken.None);
                        byte[] reply = Reply(query);
                        await stream.WriteAsync(new[] { (byte)(reply.Length >> 8), (byte)reply.Length }.Concat(reply).ToArray(), 0, reply.Length + 2);
                    }
                } catch (Exception exception) when (exception is SocketException or ObjectDisposedException or InvalidOperationException) {
                    // The test ended.
                } catch (Exception exception) {
                    _failure = exception;
                    _listener.Stop();
                }
            });
        }

        internal int Logins { get; private set; }
        internal int Updates { get; private set; }
        internal List<string> KeyNames { get; } = new();

        internal ClientX CreateClient(out List<StandInContext> contexts) {
            var created = contexts = new List<StandInContext>();
            var client = new ClientX("127.0.0.1", DnsRequestFormat.DnsOverTCP, timeOutMilliseconds: 5000);
            client.EndpointConfiguration.Port = ((IPEndPoint)_listener.LocalEndpoint).Port;
            client.EndpointConfiguration.GssTsig = new GssTsigOptions {
                ServerName = "dc01.example.com.",
                ContextFactory = (name, _) => {
                    var context = new StandInContext(name, _fault == Fault.EndlessLogin ? 200 : _rounds, isServer: false);
                    created.Add(context);
                    return context;
                }
            };
            return client;
        }

        private byte[] Reply(byte[] query) {
            var reader = new DnsWireReader(query);
            reader.Skip(4);
            Assert.Equal(1, reader.ReadUInt16());
            reader.Skip(6);
            string name = reader.ReadName();
            bool login = reader.ReadUInt16() == (ushort)DnsRecordType.TKEY;
            reader.Skip(2);
            return login ? ReplyToLogin(query, name, reader) : ReplyToUpdate(query);
        }

        private byte[] ReplyToLogin(byte[] query, string name, DnsWireReader reader) {
            Logins++;
            Assert.Equal(1, query[11]);
            Assert.Equal(name, reader.ReadName());
            Assert.Equal((249, 255, 0u), (reader.ReadUInt16(), reader.ReadUInt16(), reader.ReadUInt32()));
            int recordEnd = reader.ReadUInt16() + reader.Position;
            Assert.Equal(query.Length, recordEnd);
            Assert.Equal("gss-tsig.", reader.ReadName());
            Assert.Equal(86400u, unchecked(0 - reader.ReadUInt32() + reader.ReadUInt32()));
            Assert.Equal((3, 0), (reader.ReadUInt16(), reader.ReadUInt16()));
            byte step = Assert.Single(reader.ReadBytes(reader.ReadUInt16()));
            Assert.Equal(0, reader.ReadUInt16());
            Assert.True(reader.IsAtEnd);
            if (step == 1) {
                KeyNames.Add(name);
                _logins[name] = new ServerSignature(name, new StandInContext(string.Empty, _rounds, isServer: true));
            }

            byte[] reply = TestUtilities.CreateResponseFromQuery(query, (ushort)(_fault == Fault.RefusedLogin ? 0x8005 : 0x8000));
            if (_fault is Fault.RefusedLogin or Fault.NoTkey) {
                return reply;
            }
            reply[7] = 1;
            byte[] algorithm = DnsWireNameCodec.ToCanonicalWire("gss-tsig.");
            byte[] data = algorithm.Concat(new byte[] { 0, 0, 0, 0, 0, 0, 0, 0, 0, 3, 0, (byte)(_fault == Fault.LoginError ? 17 : 0), 0, 1, (byte)(100 + step), 0, 0 }).ToArray();
            reply = reply.Concat(new byte[] { 0xC0, 12, 0, 249, 0, 255, 0, 0, 0, 0, 0, (byte)data.Length }).Concat(data).ToArray();
            if (step != _rounds || _fault is Fault.UnsignedLogin or Fault.EndlessLogin) {
                return reply;
            }
            byte[] signed = DnsTsig.Sign(reply, Id(query), _logins[name]).WireData;
            if (_fault == Fault.ChangedLogin) {
                signed[2] ^= 4;
            }
            return signed;
        }

        private byte[] ReplyToUpdate(byte[] query) {
            Updates++;
            ServerSignature login = _logins[KeyNames.Last()];
            // The signature of a request covers no earlier one, as in the last reply of the login.
            DnsTsig.VerifyResponse(query, Id(query), login, Array.Empty<byte>());
            byte[] reply = TestUtilities.CreateResponseFromQuery(query, 0xA800);
            if (_fault == Fault.UnsignedUpdate) {
                return reply;
            }
            byte[] requestMac = RequestMac(query);
            if (_fault == Fault.ForgottenLogin) {
                return Forgotten(reply, login.Name, Id(query));
            }
            byte[] signed = DnsTsig.SignResponse(reply, Id(query), login, requestMac).WireData;
            if (_fault == Fault.ChangedUpdate) {
                signed[2] ^= 4;
            }
            return signed;
        }

        private static byte[] RequestMac(byte[] query) => query.Skip(query.Length - 6 - 32).Take(32).ToArray();

        private static byte[] Forgotten(byte[] reply, string name, ushort id) {
            ulong time = (ulong)DateTimeOffset.UtcNow.ToUnixTimeSeconds();
            byte[] data = DnsWireNameCodec.ToCanonicalWire("gss-tsig.")
                .Concat(new[] { 40, 32, 24, 16, 8, 0 }.Select(shift => (byte)(time >> shift)))
                .Concat(new byte[] { 1, 44, 0, 0, (byte)(id >> 8), (byte)id, 0, 17, 0, 0 }).ToArray();
            reply[3] = 9;
            reply[11] = 1;
            return reply.Concat(DnsWireNameCodec.ToCanonicalWire(name)).Concat(new byte[] { 0, 250, 0, 255, 0, 0, 0, 0, 0, (byte)data.Length })
                .Concat(data).ToArray();
        }

        private static ushort Id(byte[] message) => (ushort)((message[0] << 8) | message[1]);

        public void Dispose() {
            _listener.Stop();
            Assert.Null(_failure);
        }
    }
}
