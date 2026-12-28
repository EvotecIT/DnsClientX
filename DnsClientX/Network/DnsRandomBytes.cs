using System.Security.Cryptography;

namespace DnsClientX;

/// <summary>Unpredictable bytes for values that a forged reply would have to guess.</summary>
internal static class DnsRandomBytes {
    internal static byte[] Create(int length) {
        var bytes = new byte[length];
#if NET6_0_OR_GREATER
        RandomNumberGenerator.Fill(bytes);
#else
        using RandomNumberGenerator generator = RandomNumberGenerator.Create();
        generator.GetBytes(bytes);
#endif
        return bytes;
    }
}
