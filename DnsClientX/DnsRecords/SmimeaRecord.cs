namespace DnsClientX;

/// <summary>
/// Represents an SMIMEA record, which ties an S/MIME certificate to an email address.
/// </summary>
/// <remarks>
/// See <a href="https://www.rfc-editor.org/rfc/rfc8162">RFC 8162</a> for the specification.
/// </remarks>
public sealed class SmimeaRecord {
    /// <summary>Gets the certificate usage.</summary>
    public byte CertificateUsage { get; }
    /// <summary>Gets the selector for the part of the certificate that is matched.</summary>
    public byte Selector { get; }
    /// <summary>Gets the matching type: 0 for the full data, 1 for SHA-256 and 2 for SHA-512.</summary>
    public byte MatchingType { get; }
    /// <summary>Gets the certificate association data in hexadecimal form.</summary>
    public string AssociationData { get; }

    /// <summary>
    /// Initializes a new instance of the <see cref="SmimeaRecord"/> class.
    /// </summary>
    /// <param name="certificateUsage">The certificate usage.</param>
    /// <param name="selector">The selector for the part of the certificate that is matched.</param>
    /// <param name="matchingType">The matching type: 0 for the full data, 1 for SHA-256 and 2 for SHA-512.</param>
    /// <param name="associationData">The certificate association data in hexadecimal form.</param>
    public SmimeaRecord(byte certificateUsage, byte selector, byte matchingType, string associationData) {
        CertificateUsage = certificateUsage;
        Selector = selector;
        MatchingType = matchingType;
        AssociationData = associationData;
    }
}
