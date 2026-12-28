namespace DnsClientX;

/// <summary>
/// Represents an HINFO record with a host's hardware and operating system.
/// </summary>
/// <remarks>
/// Many servers answer ANY queries with an HINFO record whose CPU is "RFC8482".
/// </remarks>
public sealed class HinfoRecord {
    /// <summary>Gets the CPU or hardware type.</summary>
    public string Cpu { get; }
    /// <summary>Gets the operating system.</summary>
    public string OperatingSystem { get; }

    /// <summary>
    /// Initializes a new instance of the <see cref="HinfoRecord"/> class.
    /// </summary>
    /// <param name="cpu">The CPU or hardware type.</param>
    /// <param name="operatingSystem">The operating system.</param>
    public HinfoRecord(string cpu, string operatingSystem) {
        Cpu = cpu;
        OperatingSystem = operatingSystem;
    }
}
