namespace DnsClientX;

/// <summary>
/// Represents an SSHFP record with the fingerprint of an SSH host key.
/// </summary>
/// <remarks>
/// See <a href="https://www.rfc-editor.org/rfc/rfc4255">RFC 4255</a> for the specification.
/// </remarks>
public sealed class SshfpRecord {
    /// <summary>Gets the public key algorithm: 1 for RSA, 2 for DSA, 3 for ECDSA, 4 for Ed25519 and 6 for Ed448.</summary>
    public byte Algorithm { get; }
    /// <summary>Gets the fingerprint type: 1 for SHA-1 and 2 for SHA-256.</summary>
    public byte FingerprintType { get; }
    /// <summary>Gets the fingerprint in hexadecimal form.</summary>
    public string Fingerprint { get; }

    /// <summary>
    /// Initializes a new instance of the <see cref="SshfpRecord"/> class.
    /// </summary>
    /// <param name="algorithm">The public key algorithm: 1 for RSA, 2 for DSA, 3 for ECDSA, 4 for Ed25519 and 6 for Ed448.</param>
    /// <param name="fingerprintType">The fingerprint type: 1 for SHA-1 and 2 for SHA-256.</param>
    /// <param name="fingerprint">The fingerprint in hexadecimal form.</param>
    public SshfpRecord(byte algorithm, byte fingerprintType, string fingerprint) {
        Algorithm = algorithm;
        FingerprintType = fingerprintType;
        Fingerprint = fingerprint;
    }
}
