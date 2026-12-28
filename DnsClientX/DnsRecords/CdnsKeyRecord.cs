namespace DnsClientX;

/// <summary>
/// Represents a CDNSKEY record, with which a zone tells its parent which key to publish a DS record for.
/// </summary>
/// <remarks>
/// See <a href="https://www.rfc-editor.org/rfc/rfc7344">RFC 7344</a> for the specification.
/// </remarks>
public sealed class CdnsKeyRecord {
    /// <summary>Gets the DNSKEY flags.</summary>
    public ushort Flags { get; }
    /// <summary>Gets the protocol field.</summary>
    public byte Protocol { get; }
    /// <summary>Gets the algorithm used for the key.</summary>
    public DnsKeyAlgorithm Algorithm { get; }
    /// <summary>Gets the public key in Base64 form.</summary>
    public string PublicKey { get; }

    /// <summary>
    /// Gets whether the child asks its parent to remove the DS records, which turns DNSSEC off for the zone (RFC 8078).
    /// </summary>
    public bool IsDeleteRequest => Algorithm == 0;

    /// <summary>
    /// Initializes a new instance of the <see cref="CdnsKeyRecord"/> class.
    /// </summary>
    /// <param name="flags">The DNSKEY flags.</param>
    /// <param name="protocol">The protocol field.</param>
    /// <param name="algorithm">The algorithm used for the key.</param>
    /// <param name="publicKey">The public key in Base64 form.</param>
    public CdnsKeyRecord(ushort flags, byte protocol, DnsKeyAlgorithm algorithm, string publicKey) {
        Flags = flags;
        Protocol = protocol;
        Algorithm = algorithm;
        PublicKey = publicKey;
    }
}
