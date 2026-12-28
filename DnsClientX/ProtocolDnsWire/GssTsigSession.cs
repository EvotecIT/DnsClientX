using System;
using System.IO;
using System.Security.Cryptography;
using System.Threading;
using System.Threading.Tasks;

namespace DnsClientX;

/// <summary>A Kerberos login to a DNS server through TKEY messages (RFC 3645), which then signs messages.</summary>
internal sealed class GssTsigSession : DnsTsigAuthenticator, IDisposable {
    private const string GssAlgorithm = "gss-tsig.";
    private const ushort GssMode = 3;
    private const ushort AnyClass = 255;
    private const int MaximumRounds = 10;
    private readonly IGssSecurityContext _context;

    private GssTsigSession(string name, IGssSecurityContext context) {
        Name = name;
        _context = context;
    }

    internal override string Name { get; }
    internal override string AlgorithmName => GssAlgorithm;
    internal override byte[] Sign(byte[] value) => _context.Sign(value);
    internal override bool Verify(byte[] value, byte[] mac, int priorMacLength) => mac.Length > 0 && _context.Verify(value, mac);
    public void Dispose() => _context.Dispose();

    /// <summary>Logs in. <paramref name="send"/> sends one message to the server and returns the reply.</summary>
    internal static async Task<GssTsigSession> EstablishAsync(GssTsigOptions options, string? endpointHost,
        Func<byte[], Task<byte[]>> send, CancellationToken cancellationToken) {
        string serverName = options.GetServerName(endpointHost);
        // The server keeps the login under this name, so it must be unique.
        var session = new GssTsigSession(DnsWireNameCodec.Normalize(Guid.NewGuid().ToString("N") + ".sig"),
            options.CreateContext(serverName));
        Task step = Task.CompletedTask;
        try {
            byte[]? incoming = null;
            byte[]? response = null;
            ushort id = 0;
            bool complete = false;
            for (int round = 0; ; round++) {
                byte[]? outgoing = null;
                if (!complete) {
                    byte[]? token = incoming;
                    // Asking for a ticket can wait for a domain controller.
                    Task<(byte[]?, bool)> login = Task.Run(() => {
                        byte[]? next = session._context.Step(token, out bool done);
                        return (next, done);
                    }, cancellationToken);
                    step = login;
                    var canceled = new TaskCompletionSource<bool>(TaskCreationOptions.RunContinuationsAsynchronously);
                    using (cancellationToken.Register(() => canceled.TrySetResult(true))) {
                        await Task.WhenAny(login, canceled.Task).ConfigureAwait(false);
                    }
                    cancellationToken.ThrowIfCancellationRequested();
                    (outgoing, complete) = await login.ConfigureAwait(false);
                }
                if (outgoing == null || outgoing.Length == 0) {
                    break;
                }
                if (round == MaximumRounds) {
                    throw new DnsClientException("The DNS server did not finish the GSS-TSIG login.");
                }
                byte[] query = session.CreateQuery(outgoing, out id);
                response = await send(query).ConfigureAwait(false);
                incoming = session.ReadToken(response, id);
            }
            if (!complete || response == null) {
                throw new DnsClientException("The GSS-TSIG login ended before it was complete.");
            }
            // The last reply is signed with the new login. The request was not, so only the reply itself is covered.
            DnsTsig.VerifyResponse(response, id, session, Array.Empty<byte>());
            return session;
        } catch {
            if (step.IsCompleted) {
                session.Dispose();
            } else {
                // The system call can't be interrupted, so after a cancellation the login is closed when the call returns.
                _ = step.ContinueWith(finished => {
                    _ = finished.Exception;
                    session.Dispose();
                }, CancellationToken.None, TaskContinuationOptions.ExecuteSynchronously, TaskScheduler.Default);
            }
            throw;
        }
    }

    private byte[] CreateQuery(byte[] token, out ushort id) {
        var random = new byte[2];
        using (RandomNumberGenerator generator = RandomNumberGenerator.Create()) {
            generator.GetBytes(random);
        }
        id = (ushort)((random[0] << 8) | random[1]);
        byte[] owner = DnsWireNameCodec.ToCanonicalWire(Name);
        byte[] algorithm = DnsWireNameCodec.ToCanonicalWire(GssAlgorithm);
        uint now = unchecked((uint)DnsTsig.UtcNow().ToUnixTimeSeconds());
        int length = algorithm.Length + 16 + token.Length;
        if (length > ushort.MaxValue - 100 - owner.Length * 2) {
            throw new DnsClientException("The Kerberos ticket is too large for a DNS message.");
        }
        using var stream = new MemoryStream();
        foreach (ushort value in new ushort[] { id, 0, 1, 0, 0, 1 }) {
            WriteUInt16(stream, value);
        }
        stream.Write(owner, 0, owner.Length);
        WriteUInt16(stream, (ushort)DnsRecordType.TKEY);
        WriteUInt16(stream, AnyClass);
        stream.Write(owner, 0, owner.Length);
        WriteUInt16(stream, (ushort)DnsRecordType.TKEY);
        WriteUInt16(stream, AnyClass);
        WriteUInt32(stream, 0);
        WriteUInt16(stream, (ushort)length);
        stream.Write(algorithm, 0, algorithm.Length);
        WriteUInt32(stream, now);
        WriteUInt32(stream, unchecked(now + 86400));
        WriteUInt16(stream, GssMode);
        WriteUInt16(stream, 0);
        WriteUInt16(stream, (ushort)token.Length);
        stream.Write(token, 0, token.Length);
        WriteUInt16(stream, 0);
        return stream.ToArray();
    }

    private byte[] ReadToken(byte[] response, ushort id) {
        var reader = new DnsWireReader(response);
        ushort responseId = reader.ReadUInt16();
        ushort flags = reader.ReadUInt16();
        ushort questions = reader.ReadUInt16();
        ushort answers = reader.ReadUInt16();
        reader.Skip(4);
        if (responseId != id || (flags & 0x8000) == 0) {
            throw new DnsClientException("The reply does not belong to the GSS-TSIG login.");
        }
        if ((flags & 0xF) != 0) {
            throw new DnsClientException($"The DNS server refused the GSS-TSIG login with {(DnsResponseCode)(flags & 0xF)}.");
        }
        for (int index = 0; index < questions; index++) {
            reader.ReadName();
            reader.Skip(4);
        }
        for (int index = 0; index < answers; index++) {
            string owner = reader.ReadName();
            ushort type = reader.ReadUInt16();
            reader.Skip(6);
            ushort length = reader.ReadUInt16();
            int start = reader.Position;
            reader.Skip(length);
            if (type != (ushort)DnsRecordType.TKEY || !SameName(owner, Name)) {
                continue;
            }
            var data = new DnsWireReader(response, start, start + length);
            string algorithm = data.ReadName();
            data.Skip(8);
            ushort mode = data.ReadUInt16();
            ushort error = data.ReadUInt16();
            byte[] token = data.ReadBytes(data.ReadUInt16());
            if (error != 0) {
                throw new DnsClientException($"The DNS server refused the GSS-TSIG login with {DnsTsig.ErrorName(error)}.");
            }
            if (mode != GssMode || !SameName(algorithm, GssAlgorithm)) {
                throw new DnsClientException("The DNS server answered the GSS-TSIG login with another method.");
            }
            return token;
        }
        throw new DnsClientException("The DNS server does not support GSS-TSIG: its reply has no TKEY record.");
    }

    private static bool SameName(string left, string right) =>
        string.Equals(DnsWireNameCodec.Canonical(left), DnsWireNameCodec.Canonical(right), StringComparison.Ordinal);

    private static void WriteUInt16(Stream stream, ushort value) {
        stream.WriteByte((byte)(value >> 8));
        stream.WriteByte((byte)value);
    }

    private static void WriteUInt32(Stream stream, uint value) {
        WriteUInt16(stream, (ushort)(value >> 16));
        WriteUInt16(stream, (ushort)value);
    }
}
