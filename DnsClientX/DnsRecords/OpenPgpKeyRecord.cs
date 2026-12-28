namespace DnsClientX;

/// <summary>
/// Represents an OPENPGPKEY record with the public key of an email address.
/// </summary>
/// <remarks>
/// See <a href="https://www.rfc-editor.org/rfc/rfc7929">RFC 7929</a> for the specification.
/// </remarks>
public sealed class OpenPgpKeyRecord {
    /// <summary>Gets the transferable OpenPGP public key in Base64 form.</summary>
    public string PublicKey { get; }

    /// <summary>
    /// Initializes a new instance of the <see cref="OpenPgpKeyRecord"/> class.
    /// </summary>
    /// <param name="publicKey">The transferable OpenPGP public key in Base64 form.</param>
    public OpenPgpKeyRecord(string publicKey) {
        PublicKey = publicKey;
    }
}
