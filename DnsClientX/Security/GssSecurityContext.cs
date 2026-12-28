using System;
using System.Net;
#if NET
using System.Buffers;
using System.Net.Security;
#endif

namespace DnsClientX;

/// <summary>The client side of a GSS-API login, and the message signatures it allows afterwards.</summary>
internal interface IGssSecurityContext : IDisposable {
    /// <summary>Takes the token of the server, none at first, and returns the next one for it, if any.</summary>
    byte[]? Step(byte[]? incoming, out bool complete);

    /// <summary>Signs a message (GSS_GetMIC).</summary>
    byte[] Sign(byte[] message);

    /// <summary>Checks a signature of the server (GSS_VerifyMIC).</summary>
    bool Verify(byte[] message, byte[] signature);
}

internal static class GssSecurityContext {
    internal const string Kerberos = "Kerberos";

    /// <param name="target">The Kerberos name of the service.</param>
    /// <param name="credential">The account, or <c>null</c> for the one that runs the process.</param>
    /// <param name="package">The login method. Tests use one that works without a domain.</param>
    /// <param name="requireMutualAuthentication">Whether the server has to prove who it is.</param>
    internal static IGssSecurityContext Create(string target, NetworkCredential? credential,
        string package = Kerberos, bool requireMutualAuthentication = true) {
#if NET
        return new PlatformSecurityContext(target, credential, package, requireMutualAuthentication);
#else
        if (!System.Runtime.InteropServices.RuntimeInformation.IsOSPlatform(System.Runtime.InteropServices.OSPlatform.Windows)) {
            throw new PlatformNotSupportedException("GSS-TSIG on this system needs .NET 10 or later.");
        }
        return new SspiSecurityContext(target, credential, package, requireMutualAuthentication);
#endif
    }

#if NET
    private sealed class PlatformSecurityContext : IGssSecurityContext {
        private readonly NegotiateAuthentication _authentication;
        private readonly string _target;
        private readonly bool _requireMutualAuthentication;

        internal PlatformSecurityContext(string target, NetworkCredential? credential, string package, bool requireMutualAuthentication) {
            _target = target;
            _requireMutualAuthentication = requireMutualAuthentication;
            _authentication = new NegotiateAuthentication(new NegotiateAuthenticationClientOptions {
                Package = package,
                TargetName = target,
                Credential = credential ?? CredentialCache.DefaultNetworkCredentials,
                RequiredProtectionLevel = ProtectionLevel.Sign,
                RequireMutualAuthentication = requireMutualAuthentication
            });
        }

        public byte[]? Step(byte[]? incoming, out bool complete) {
            byte[]? outgoing = _authentication.GetOutgoingBlob(incoming ?? ReadOnlySpan<byte>.Empty, out NegotiateAuthenticationStatusCode status);
            if (status != NegotiateAuthenticationStatusCode.Completed && status != NegotiateAuthenticationStatusCode.ContinueNeeded) {
                throw new DnsClientException($"The Kerberos login to {_target} failed: {status}.");
            }
            complete = status == NegotiateAuthenticationStatusCode.Completed;
            if (complete && (!_authentication.IsSigned || (_requireMutualAuthentication && !_authentication.IsMutuallyAuthenticated))) {
                throw new DnsClientException($"The login to {_target} did not prove the identity of the server or cannot sign messages.");
            }
            return outgoing;
        }

        public byte[] Sign(byte[] message) {
            var signature = new ArrayBufferWriter<byte>();
            try {
                _authentication.ComputeIntegrityCheck(message, signature);
            } catch (Exception exception) when (exception is not ObjectDisposedException) {
                throw new DnsClientException($"The message to {_target} could not be signed: {exception.Message}");
            }
            return signature.WrittenSpan.ToArray();
        }

        public bool Verify(byte[] message, byte[] signature) {
            try {
                return _authentication.VerifyIntegrityCheck(message, signature);
            } catch (Exception exception) when (exception is not ObjectDisposedException) {
                // A wrong signature is reported with an exception that differs between systems.
                return false;
            }
        }

        public void Dispose() => _authentication.Dispose();
    }
#endif
}
