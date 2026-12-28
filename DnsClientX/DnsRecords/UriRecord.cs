namespace DnsClientX;

/// <summary>
/// Represents a URI record, which maps a service name to a URI.
/// </summary>
/// <remarks>
/// See <a href="https://www.rfc-editor.org/rfc/rfc7553">RFC 7553</a> for the specification.
/// </remarks>
public sealed class UriRecord {
    /// <summary>Gets the priority. Lower values are tried first.</summary>
    public ushort Priority { get; }
    /// <summary>Gets the weight among records with the same priority.</summary>
    public ushort Weight { get; }
    /// <summary>Gets the target URI.</summary>
    public string Target { get; }

    /// <summary>
    /// Initializes a new instance of the <see cref="UriRecord"/> class.
    /// </summary>
    /// <param name="priority">The priority.</param>
    /// <param name="weight">The weight among records with the same priority.</param>
    /// <param name="target">The target URI.</param>
    public UriRecord(ushort priority, ushort weight, string target) {
        Priority = priority;
        Weight = weight;
        Target = target;
    }
}
