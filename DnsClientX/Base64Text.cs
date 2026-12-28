using System;

namespace DnsClientX;

/// <summary>Decodes base64 from users, files and servers with the same result on every runtime.</summary>
internal static class Base64Text {
    private const string Alphabet = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";

    /// <summary>
    /// Decodes like <see cref="Convert.FromBase64String(string)"/>, and ignores set bits that the padding makes unused.
    /// Convert ignores them up to .NET 10 and rejects the text from .NET 11.
    /// </summary>
    internal static byte[] Decode(string text) {
        try {
            return Convert.FromBase64String(text);
        } catch (FormatException) when (ClearUnusedBits(text) is string cleared && cleared != text) {
            return Convert.FromBase64String(ClearUnusedBits(text));
        }
    }

    /// <summary>Returns the text with the unused bits of its last symbol cleared, or unchanged when there are none.</summary>
    internal static string ClearUnusedBits(string text) {
        int padding = 0;
        int position = text.Length - 1;
        for (; position >= 0 && (text[position] == '=' || char.IsWhiteSpace(text[position])); position--) {
            if (text[position] == '=') {
                padding++;
            }
        }
        int value = position < 0 ? -1 : Alphabet.IndexOf(text[position]);
        if (value < 0 || padding is not (1 or 2)) {
            return text;
        }
        int unused = padding == 1 ? 0b11 : 0b1111;
        return text.Substring(0, position) + Alphabet[value & ~unused] + text.Substring(position + 1);
    }
}
