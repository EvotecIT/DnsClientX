namespace DnsClientX;

/// <summary>
/// Represents a CERT record, which stores a certificate or a reference to one.
/// </summary>
/// <remarks>
/// See <a href="https://www.rfc-editor.org/rfc/rfc4398">RFC 4398</a> for the specification.
/// </remarks>
public sealed class CertRecord {
    /// <summary>Gets the certificate type, such as 1 for PKIX, 3 for PGP and 4 for the URL of a PKIX certificate.</summary>
    public ushort CertificateType { get; }
    /// <summary>Gets the key tag of the certified key, or 0.</summary>
    public ushort KeyTag { get; }
    /// <summary>Gets the algorithm of the certified key, or 0.</summary>
    public DnsKeyAlgorithm Algorithm { get; }
    /// <summary>Gets the certificate or reference in Base64 form.</summary>
    public string Certificate { get; }

    /// <summary>
    /// Initializes a new instance of the <see cref="CertRecord"/> class.
    /// </summary>
    /// <param name="certificateType">The certificate type, such as 1 for PKIX, 3 for PGP and 4 for the URL of a PKIX certificate.</param>
    /// <param name="keyTag">The key tag of the certified key, or 0.</param>
    /// <param name="algorithm">The algorithm of the certified key, or 0.</param>
    /// <param name="certificate">The certificate or reference in Base64 form.</param>
    public CertRecord(ushort certificateType, ushort keyTag, DnsKeyAlgorithm algorithm, string certificate) {
        CertificateType = certificateType;
        KeyTag = keyTag;
        Algorithm = algorithm;
        Certificate = certificate;
    }
}
