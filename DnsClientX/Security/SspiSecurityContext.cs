#if !NET
using System;
using System.ComponentModel;
using System.Net;
using System.Runtime.InteropServices;

namespace DnsClientX;

/// <summary>A login through the Windows security support provider, for frameworks without a public API for it.</summary>
internal sealed class SspiSecurityContext : IGssSecurityContext {
    private const int OutboundCredential = 2;
    private const int NativeDataRepresentation = 0x10;
    private const int MutualAuthentication = 0x2;
    private const int ReplayDetection = 0x4;
    private const int SequenceDetection = 0x8;
    private const int AllocateMemory = 0x100;
    private const int Integrity = 0x10000;
    private const int UnicodeIdentity = 2;
    private const int Completed = 0;
    private const int ContinueNeeded = 0x00090312;
    private const int DataBuffer = 1;
    private const int TokenBuffer = 2;
    private const int SizesAttribute = 0;

    private readonly string _target;
    private readonly bool _requireMutualAuthentication;
    private SecurityHandle _credentials;
    private SecurityHandle _context;
    private bool _hasContext;
    private bool _disposed;

    internal SspiSecurityContext(string target, NetworkCredential? credential, string package, bool requireMutualAuthentication) {
        _target = target;
        _requireMutualAuthentication = requireMutualAuthentication;
        IntPtr identity = IntPtr.Zero;
        try {
            if (credential != null) {
                // Allocated before it is filled, so that a failure can't leave a copy of the password behind.
                identity = Marshal.AllocHGlobal(Marshal.SizeOf<AuthenticationIdentity>());
                Marshal.StructureToPtr(new AuthenticationIdentity {
                    User = credential.UserName, UserLength = credential.UserName.Length,
                    Domain = credential.Domain, DomainLength = credential.Domain.Length,
                    Password = credential.Password, PasswordLength = credential.Password.Length,
                    Flags = UnicodeIdentity
                }, identity, false);
            }
            Check(AcquireCredentialsHandle(null, package, OutboundCredential, IntPtr.Zero, identity,
                IntPtr.Zero, IntPtr.Zero, out _credentials, out _));
        } catch {
            GC.SuppressFinalize(this);
            throw;
        } finally {
            if (identity != IntPtr.Zero) {
                Marshal.DestroyStructure<AuthenticationIdentity>(identity);
                Marshal.FreeHGlobal(identity);
            }
        }
    }

    ~SspiSecurityContext() => Release();

    public byte[]? Step(byte[]? incoming, out bool complete) {
        ThrowIfDisposed();
        int requested = ReplayDetection | SequenceDetection | Integrity | AllocateMemory
            | (_requireMutualAuthentication ? MutualAuthentication : 0);
        IntPtr contextPointer = IntPtr.Zero;
        var input = new BufferList(incoming == null ? Array.Empty<BufferEntry>() : new[] { new BufferEntry(TokenBuffer, incoming) });
        var output = new BufferList(new BufferEntry(TokenBuffer, null));
        try {
            if (_hasContext) {
                contextPointer = Marshal.AllocHGlobal(Marshal.SizeOf<SecurityHandle>());
                Marshal.StructureToPtr(_context, contextPointer, false);
            }
            int status = InitializeSecurityContext(ref _credentials, contextPointer, _target, requested, 0, NativeDataRepresentation,
                incoming == null ? IntPtr.Zero : input.Description, 0, out SecurityHandle context, output.Description, out int granted, out _);
            // A failed first call returns no context. A later one keeps the context it was given.
            if (status == Completed || status == ContinueNeeded) {
                _context = context;
                _hasContext = true;
            }
            byte[]? token = output.TakeAllocated();
            if (status != ContinueNeeded) {
                Check(status);
            }
            complete = status == Completed;
            if (complete && ((granted & Integrity) == 0
                || (_requireMutualAuthentication && (granted & MutualAuthentication) == 0))) {
                throw new DnsClientException($"The login to {_target} did not prove the identity of the server or cannot sign messages.");
            }
            return token;
        } finally {
            input.Dispose();
            output.Dispose();
            if (contextPointer != IntPtr.Zero) {
                Marshal.FreeHGlobal(contextPointer);
            }
            GC.KeepAlive(this);
        }
    }

    public byte[] Sign(byte[] message) {
        ThrowIfDisposed();
        Check(QueryContextAttributes(ref _context, SizesAttribute, out ContextSizes sizes));
        using var buffers = new BufferList(new BufferEntry(DataBuffer, message), new BufferEntry(TokenBuffer, new byte[sizes.MaximumSignature]));
        Check(MakeSignature(ref _context, 0, buffers.Description, 0));
        GC.KeepAlive(this);
        return buffers.Read(1);
    }

    public bool Verify(byte[] message, byte[] signature) {
        ThrowIfDisposed();
        using var buffers = new BufferList(new BufferEntry(DataBuffer, message), new BufferEntry(TokenBuffer, signature));
        int status = VerifySignature(ref _context, buffers.Description, 0, out _);
        GC.KeepAlive(this);
        return status == Completed;
    }

    public void Dispose() {
        Release();
        GC.SuppressFinalize(this);
    }

    private void Release() {
        if (_disposed) {
            return;
        }
        _disposed = true;
        if (_hasContext) {
            DeleteSecurityContext(ref _context);
        }
        FreeCredentialsHandle(ref _credentials);
    }

    private void ThrowIfDisposed() {
        if (_disposed) {
            throw new ObjectDisposedException(nameof(SspiSecurityContext));
        }
    }

    private void Check(int status) {
        if (status != Completed) {
            throw new DnsClientException($"The Kerberos login to {_target} failed: {new Win32Exception(status).Message} (0x{status:X8})");
        }
    }

    private readonly struct BufferEntry {
        internal BufferEntry(int type, byte[]? data) {
            Type = type;
            Data = data;
        }
        internal int Type { get; }
        internal byte[]? Data { get; }
    }

    /// <summary>A native SecBufferDesc with its buffers.</summary>
    private sealed class BufferList : IDisposable {
        private static readonly int EntrySize = Marshal.SizeOf<SecurityBuffer>();
        private readonly IntPtr[] _data;
        private readonly IntPtr _entries;

        internal BufferList(params BufferEntry[] entries) {
            _data = new IntPtr[entries.Length];
            _entries = Marshal.AllocHGlobal(Math.Max(1, entries.Length) * EntrySize);
            for (int index = 0; index < entries.Length; index++) {
                byte[]? data = entries[index].Data;
                if (data != null) {
                    _data[index] = Marshal.AllocHGlobal(Math.Max(1, data.Length));
                    Marshal.Copy(data, 0, _data[index], data.Length);
                }
                Marshal.StructureToPtr(new SecurityBuffer { Size = data?.Length ?? 0, Type = entries[index].Type, Data = _data[index] },
                    _entries + index * EntrySize, false);
            }
            Description = Marshal.AllocHGlobal(Marshal.SizeOf<SecurityBufferDescription>());
            Marshal.StructureToPtr(new SecurityBufferDescription { Count = entries.Length, Buffers = _entries }, Description, false);
        }

        internal IntPtr Description { get; }

        internal byte[] Read(int index) {
            var buffer = Marshal.PtrToStructure<SecurityBuffer>(_entries + index * EntrySize);
            var data = new byte[buffer.Size];
            if (data.Length > 0) {
                Marshal.Copy(buffer.Data, data, 0, data.Length);
            }
            return data;
        }

        /// <summary>Reads the first buffer, which the system allocated, and frees it.</summary>
        internal byte[]? TakeAllocated() {
            IntPtr allocated = Marshal.PtrToStructure<SecurityBuffer>(_entries).Data;
            if (allocated == IntPtr.Zero) {
                return null;
            }
            byte[] data = Read(0);
            FreeContextBuffer(allocated);
            return data.Length == 0 ? null : data;
        }

        public void Dispose() {
            foreach (IntPtr data in _data) {
                if (data != IntPtr.Zero) {
                    Marshal.FreeHGlobal(data);
                }
            }
            Marshal.FreeHGlobal(_entries);
            Marshal.FreeHGlobal(Description);
        }
    }

    [StructLayout(LayoutKind.Sequential)]
    private struct SecurityHandle {
        internal IntPtr Lower;
        internal IntPtr Upper;
    }

    [StructLayout(LayoutKind.Sequential)]
    private struct SecurityBuffer {
        internal int Size;
        internal int Type;
        internal IntPtr Data;
    }

    [StructLayout(LayoutKind.Sequential)]
    private struct SecurityBufferDescription {
        internal int Version;
        internal int Count;
        internal IntPtr Buffers;
    }

    [StructLayout(LayoutKind.Sequential)]
    private struct ContextSizes {
        internal int MaximumToken;
        internal int MaximumSignature;
        internal int BlockSize;
        internal int SecurityTrailer;
    }

    [StructLayout(LayoutKind.Sequential, CharSet = CharSet.Unicode)]
    private struct AuthenticationIdentity {
        internal string User;
        internal int UserLength;
        internal string Domain;
        internal int DomainLength;
        internal string Password;
        internal int PasswordLength;
        internal int Flags;
    }

    [DllImport("secur32.dll", CharSet = CharSet.Unicode, EntryPoint = "AcquireCredentialsHandleW")]
    private static extern int AcquireCredentialsHandle(string? principal, string package, int use, IntPtr logonId,
        IntPtr identity, IntPtr keyCallback, IntPtr keyArgument, out SecurityHandle credentials, out long expiry);

    [DllImport("secur32.dll", CharSet = CharSet.Unicode, EntryPoint = "InitializeSecurityContextW")]
    private static extern int InitializeSecurityContext(ref SecurityHandle credentials, IntPtr context, string target,
        int requested, int reserved, int dataRepresentation, IntPtr input, int reserved2, out SecurityHandle newContext,
        IntPtr output, out int granted, out long expiry);

    [DllImport("secur32.dll", EntryPoint = "QueryContextAttributesW")]
    private static extern int QueryContextAttributes(ref SecurityHandle context, int attribute, out ContextSizes sizes);

    [DllImport("secur32.dll")]
    private static extern int MakeSignature(ref SecurityHandle context, int quality, IntPtr message, int sequence);

    [DllImport("secur32.dll")]
    private static extern int VerifySignature(ref SecurityHandle context, IntPtr message, int sequence, out int quality);

    [DllImport("secur32.dll")]
    private static extern int DeleteSecurityContext(ref SecurityHandle context);

    [DllImport("secur32.dll")]
    private static extern int FreeCredentialsHandle(ref SecurityHandle credentials);

    [DllImport("secur32.dll")]
    private static extern int FreeContextBuffer(IntPtr buffer);
}
#endif
