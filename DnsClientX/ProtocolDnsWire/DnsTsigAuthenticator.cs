using System;
using System.Security.Cryptography;

namespace DnsClientX;

/// <summary>Computes and checks the signatures of TSIG records, with a shared secret or a Kerberos login.</summary>
internal abstract class DnsTsigAuthenticator {
    /// <summary>Gets the owner name of the TSIG record.</summary>
    internal abstract string Name { get; }
    internal abstract string AlgorithmName { get; }
    internal abstract byte[] Sign(byte[] value);
    internal abstract bool Verify(byte[] value, byte[] mac, int priorMacLength);

    [return: System.Diagnostics.CodeAnalysis.NotNullIfNotNull(nameof(key))]
    public static implicit operator DnsTsigAuthenticator?(TsigKey? key) => key == null ? null : new SharedSecret(key);

    private sealed class SharedSecret : DnsTsigAuthenticator {
        private readonly TsigKey _key;

        internal SharedSecret(TsigKey key) => _key = key;

        internal override string Name => _key.Name;

        internal override string AlgorithmName => _key.Algorithm switch {
            TsigAlgorithm.HmacSha1 => "hmac-sha1.",
            TsigAlgorithm.HmacSha384 => "hmac-sha384.",
            TsigAlgorithm.HmacSha512 => "hmac-sha512.",
            _ => "hmac-sha256."
        };

        internal override byte[] Sign(byte[] value) {
            byte[] secret = _key.GetSecret();
            try {
                using HMAC hmac = _key.Algorithm switch {
                    TsigAlgorithm.HmacSha1 => new HMACSHA1(secret),
                    TsigAlgorithm.HmacSha384 => new HMACSHA384(secret),
                    TsigAlgorithm.HmacSha512 => new HMACSHA512(secret),
                    _ => new HMACSHA256(secret)
                };
                return hmac.ComputeHash(value);
            } finally {
                Array.Clear(secret, 0, secret.Length);
            }
        }

        internal override bool Verify(byte[] value, byte[] mac, int priorMacLength) =>
            mac.Length >= priorMacLength && FixedTimeEquals(Sign(value), mac);

        private static bool FixedTimeEquals(byte[] left, byte[] right) {
            int minimum = Math.Max(10, left.Length / 2);
            if (right.Length < minimum || right.Length > left.Length) {
                return false;
            }
            int difference = 0;
            for (int i = 0; i < right.Length; i++) {
                difference |= left[i] ^ right[i];
            }
            return difference == 0;
        }
    }
}
