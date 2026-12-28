using System;

namespace DnsClientX;

/// <summary>
/// Random upper and lower case in the question name of a serialized query (DNS 0x20). A forged reply has to repeat it.
/// Works on message bytes, so a <see cref="DnsMessage"/> always serializes the name it was given.
/// </summary>
internal static class DnsQueryNameCase {
    private const int NameOffset = 12;

    /// <summary>Gives every letter of the question name a random case.</summary>
    internal static void Randomize(byte[] query) {
        int length = NameLength(query);
        byte[] random = DnsRandomBytes.Create((length + 7) / 8);
        // Every label starts with its length, which must stay as it is.
        for (int label = NameOffset; query[label] != 0; label += query[label] + 1) {
            for (int index = label + 1; index <= label + query[label]; index++) {
                int bit = index - NameOffset;
                if (IsLetter(query[index]) && (random[bit / 8] >> (bit % 8) & 1) != 0) {
                    query[index] ^= 0x20;
                }
            }
        }
    }

    /// <summary>Copies the question name of one query into another query for the same name.</summary>
    internal static void Copy(byte[] source, byte[] target) =>
        Buffer.BlockCopy(source, NameOffset, target, NameOffset, NameLength(source));

    /// <summary>Whether the reply repeats the question name byte for byte.</summary>
    internal static bool IsRepeated(byte[] query, byte[] reply) {
        int length = NameLength(query);
        return reply.Length >= NameOffset + length && Matches(query, NameOffset, reply, NameOffset, length);
    }

    /// <summary>
    /// Puts the caller's spelling back into a reply that was already matched to the query. Compressed names point to the
    /// question, so they follow it. Labels of record owners that the server wrote out are restored one by one.
    /// </summary>
    internal static void Restore(byte[] sent, byte[] original, byte[] reply) {
        if (!DnsWireMessageParser.TryParseHeader(reply, out DnsWireHeaderInfo header) || header.QuestionCount != 1) {
            return;
        }
        int length = NameLength(sent);
        if (reply.Length < NameOffset + length + 4 || !Matches(sent, NameOffset, reply, NameOffset, length, ignoreCase: true)) {
            return;
        }
        Buffer.BlockCopy(original, NameOffset, reply, NameOffset, length);

        int offset = NameOffset + length + 4;
        int records = header.AnswerCount + header.AuthorityCount + header.AdditionalCount;
        for (int record = 0; record < records; record++) {
            int owner = offset;
            if (!DnsWireMessageParser.TrySkipName(reply, ref offset)) {
                return;
            }
            // The written labels end at the root label, or at a pointer to the rest of the name in the question.
            int end = owner;
            while (reply[end] is > 0 and < 0xC0) {
                end += reply[end] + 1;
            }
            int rest = reply[end] == 0 ? NameOffset + length - 1 : (reply[end] & 0x3F) << 8 | reply[end + 1];
            int written = end - owner;
            if (written > 0 && rest < NameOffset + length && IsLabelStart(sent, rest) && IsLabelStart(sent, rest - written)
                && Matches(sent, rest - written, reply, owner, written)) {
                Buffer.BlockCopy(original, rest - written, reply, owner, written);
            }
            if (offset + 10 > reply.Length) {
                return;
            }
            offset += 10 + (reply[offset + 8] << 8 | reply[offset + 9]);
        }
    }

    // Includes the length octets and the closing root label. Our own queries never compress the name.
    private static int NameLength(byte[] query) {
        int end = NameOffset;
        while (query[end] != 0) {
            end += query[end] + 1;
        }
        return end + 1 - NameOffset;
    }

    private static bool IsLabelStart(byte[] query, int offset) {
        int label = NameOffset;
        while (label < offset && query[label] != 0) {
            label += query[label] + 1;
        }
        return label == offset;
    }

    private static bool Matches(byte[] left, int leftOffset, byte[] right, int rightOffset, int length, bool ignoreCase = false) {
        for (int index = 0; index < length; index++) {
            byte one = left[leftOffset + index], other = right[rightOffset + index];
            if (one != other && !(ignoreCase && IsLetter(one) && (one ^ other) == 0x20)) {
                return false;
            }
        }
        return true;
    }

    private static bool IsLetter(byte value) => (value | 0x20) is >= (byte)'a' and <= (byte)'z';
}
