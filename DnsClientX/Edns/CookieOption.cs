namespace DnsClientX;

using System;

/// <summary>
/// Implements the EDNS cookie option defined in RFC 7873.
/// </summary>
public sealed class CookieOption : EdnsOption {
    /// <summary>
    /// Minimum valid cookie length.
    /// </summary>
    public const int MinCookieLength = 8;

    /// <summary>
    /// Maximum valid cookie length.
    /// </summary>
    public const int MaxCookieLength = 40;

    internal const ushort OptionCode = 10;

    /// <summary>
    /// Initializes a new instance of the <see cref="CookieOption"/> class.
    /// </summary>
    /// <param name="data">Cookie bytes to include in the option.</param>
    public CookieOption(byte[] data) : base(OptionCode) {
        if (data == null) {
            throw new ArgumentNullException(nameof(data));
        }

        if (!IsValidClientLength(data.Length)) {
            throw new ArgumentException("A DNS request Cookie must contain exactly the 8-byte client cookie.", nameof(data));
        }

        Data = new byte[data.Length];
        Array.Copy(data, Data, data.Length);
    }

    /// <summary>Combines the client cookie with the server cookie from an earlier reply, when there is one.</summary>
    internal CookieOption(DnsUdpCookie cookie) : base(OptionCode) {
        Data = new byte[cookie.Client.Length + (cookie.Server?.Length ?? 0)];
        cookie.Client.CopyTo(Data, 0);
        cookie.Server?.CopyTo(Data, cookie.Client.Length);
    }

    /// <summary>
    /// Gets the cookie bytes contained in the option.
    /// </summary>
    public byte[] Data { get; }

    internal static bool IsValidLength(int length) => IsValidClientLength(length);

    internal static bool IsValidClientLength(int length) => length == MinCookieLength;

    internal static bool IsValidResponseLength(int length) => length == MinCookieLength || (length >= 16 && length <= MaxCookieLength);

    /// <inheritdoc/>
    protected override byte[] GetData() => Data;
}
