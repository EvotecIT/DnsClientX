namespace DnsClientX;

/// <summary>
/// Represents a CDS record, with which a zone tells its parent which DS record to publish.
/// </summary>
/// <remarks>
/// See <a href="https://www.rfc-editor.org/rfc/rfc7344">RFC 7344</a> for the specification.
/// </remarks>
public sealed class CdsRecord {
    /// <summary>Gets the key tag identifying the DNSKEY record.</summary>
    public ushort KeyTag { get; }
    /// <summary>Gets the algorithm used by the referenced DNSKEY.</summary>
    public DnsKeyAlgorithm Algorithm { get; }
    /// <summary>Gets the digest type.</summary>
    public byte DigestType { get; }
    /// <summary>Gets the digest in hexadecimal form.</summary>
    public string Digest { get; }

    /// <summary>
    /// Gets whether the child asks its parent to remove the DS records, which turns DNSSEC off for the zone (RFC 8078).
    /// </summary>
    public bool IsDeleteRequest => Algorithm == 0;

    /// <summary>
    /// Initializes a new instance of the <see cref="CdsRecord"/> class.
    /// </summary>
    /// <param name="keyTag">The key tag identifying the DNSKEY record.</param>
    /// <param name="algorithm">The algorithm used by the referenced DNSKEY.</param>
    /// <param name="digestType">The digest type.</param>
    /// <param name="digest">The digest in hexadecimal form.</param>
    public CdsRecord(ushort keyTag, DnsKeyAlgorithm algorithm, byte digestType, string digest) {
        KeyTag = keyTag;
        Algorithm = algorithm;
        DigestType = digestType;
        Digest = digest;
    }
}
