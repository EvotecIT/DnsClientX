using System;
using System.Collections.Generic;
using System.Globalization;
using System.Linq;
using System.Text;

namespace DnsClientX {
    internal static class DnsWireNameCodec {
        internal static string Normalize(string name) {
            if (name == null) throw new ArgumentNullException(nameof(name));
            string value = name.Trim();
            if (value.Length == 0) throw new ArgumentException("DNS name must not be empty.", nameof(name));
            if (value == ".") return ".";
            if (IsPlainName(value)) {
                return value[value.Length - 1] == '.' ? value : value + ".";
            }

            if (value.IndexOf('\\') >= 0) {
                byte[][] escapedLabels = ParseEscapedLabels(value);
                return string.Join(".", escapedLabels.Select(ToPresentationLabel)) + ".";
            }

            string[] inputLabels = value.TrimEnd('.').Split('.');
            var idn = new IdnMapping();
            var output = new string[inputLabels.Length];
            int wireLength = 1;
            for (int i = 0; i < inputLabels.Length; i++) {
                if (inputLabels[i].Length == 0) throw new ArgumentException("DNS names cannot contain empty labels.", nameof(name));
                string ascii;
                bool isAscii = IsAscii(inputLabels[i]);
                try {
                    // DNS allows any ASCII label, including ones that IDN rules reject, such as "-a" or "xn--a".
                    ascii = isAscii ? ToPresentationLabel(Encoding.ASCII.GetBytes(inputLabels[i])) : idn.GetAscii(inputLabels[i]);
                } catch (ArgumentException ex) {
                    throw new ArgumentException($"DNS label '{inputLabels[i]}' is not a valid IDN label.", nameof(name), ex);
                }
                // Escapes such as \001 stand for one octet.
                int byteLength = isAscii ? inputLabels[i].Length : ascii.Length;
                if (byteLength > 63) throw new ArgumentException("A DNS label cannot exceed 63 octets.", nameof(name));
                wireLength += 1 + byteLength;
                output[i] = ascii;
            }
            if (wireLength > 255) throw new ArgumentException("A DNS name cannot exceed 255 wire-format octets.", nameof(name));
            return string.Join(".", output) + ".";
        }

        /// <summary>Whether a name is valid and needs no escaping or IDN conversion, as nearly every name.</summary>
        private static bool IsPlainName(string value) {
            int length = value[value.Length - 1] == '.' ? value.Length - 1 : value.Length;
            if (length > 253) {
                return false;
            }
            int labelLength = 0;
            for (int index = 0; index < length; index++) {
                char character = value[index];
                if (character == '.') {
                    if (labelLength == 0) {
                        return false;
                    }
                    labelLength = 0;
                } else if (character < 0x21 || character > 0x7E || character == '\\' || character == '"' || ++labelLength > 63) {
                    return false;
                }
            }
            return labelLength != 0;
        }

        private static bool IsAscii(string value) {
            foreach (char character in value) {
                if (character > 0x7F) return false;
            }
            return true;
        }

        internal static byte[][] EncodeLabels(string normalizedName) {
            if (normalizedName == ".") return Array.Empty<byte[]>();
            if (normalizedName.IndexOf('\\') >= 0) return ParseEscapedLabels(normalizedName);
            string[] labels = normalizedName.TrimEnd('.').Split('.');
            var encoded = new byte[labels.Length][];
            for (int i = 0; i < labels.Length; i++) encoded[i] = Encoding.ASCII.GetBytes(labels[i]);
            return encoded;
        }

        internal static string Canonical(string name) => Normalize(name).ToLowerInvariant();

        internal static string[] CanonicalLabels(string name) =>
            EncodeLabels(Canonical(name)).Select(ToPresentationLabel).ToArray();

        internal static string ParentName(string name) {
            string[] labels = CanonicalLabels(name);
            return labels.Length <= 1 ? "." : string.Join(".", labels.Skip(1)) + ".";
        }

        internal static bool IsStrictSubdomain(string name, string parent) =>
            HasLabelSuffix(name, parent, strict: true);

        internal static string TrimTrailingRootDot(string name) {
            if (string.IsNullOrEmpty(name) || name == "." || name[name.Length - 1] != '.') return name;
            int escapes = 0;
            for (int index = name.Length - 2; index >= 0 && name[index] == '\\'; index--) escapes++;
            return escapes % 2 == 0 ? name.Substring(0, name.Length - 1) : name;
        }

        internal static bool IsSubdomainOrEqual(string name, string parent) =>
            HasLabelSuffix(name, parent, strict: false);

        internal static string RewriteDnameTarget(string name, string owner, string replacement) {
            string canonicalName = Canonical(name);
            string canonicalOwner = Canonical(owner);
            if (!IsStrictSubdomain(canonicalName, canonicalOwner)) {
                throw new ArgumentException("The DNAME owner must be a strict ancestor of the queried name.", nameof(owner));
            }
            string prefix = canonicalName.Substring(0, canonicalName.Length - canonicalOwner.Length);
            // Remove only the label separator. TrimEnd('.') would also erase an escaped
            // trailing data dot in a label such as a\..old.example.
            if (canonicalOwner != ".") prefix = prefix.Substring(0, prefix.Length - 1);
            string canonicalReplacement = Canonical(replacement);
            return Canonical(canonicalReplacement == "."
                ? prefix + "."
                : prefix + "." + canonicalReplacement);
        }

        private static bool HasLabelSuffix(string name, string parent, bool strict) {
            string canonicalName = Canonical(name);
            string canonicalParent = Canonical(parent);
            if (canonicalParent == ".") return !strict || canonicalName != ".";
            if (canonicalName == canonicalParent) return !strict;
            if (canonicalName.Length <= canonicalParent.Length
                || !canonicalName.EndsWith(canonicalParent, StringComparison.Ordinal)) return false;
            int separator = canonicalName.Length - canonicalParent.Length - 1;
            if (canonicalName[separator] != '.') return false;
            int escapes = 0;
            for (int index = separator - 1; index >= 0 && canonicalName[index] == '\\'; index--) escapes++;
            return escapes % 2 == 0;
        }

        /// <summary>Encodes a name read from a message without changing the case of its labels.</summary>
        internal static byte[] ToWire(string name) {
            var output = new List<byte>();
            foreach (byte[] label in EncodeLabels(name)) {
                AppendLabel(output, label);
            }
            output.Add(0);
            return output.ToArray();
        }

        internal static byte[] ToCanonicalWire(string name) {
            if (name == null) throw new ArgumentNullException(nameof(name));
            if (name.IndexOf('\\') >= 0) return EscapedPresentationToCanonicalWire(name);
            byte[][] labels = EncodeLabels(Canonical(name));
            var bytes = new List<byte>();
            foreach (byte[] label in labels) {
                bytes.Add((byte)label.Length);
                bytes.AddRange(label);
            }
            bytes.Add(0);
            return bytes.ToArray();
        }

        private static byte[] EscapedPresentationToCanonicalWire(string name) {
            var output = new List<byte>();
            foreach (byte[] parsedLabel in ParseEscapedLabels(name)) {
                var canonicalLabel = parsedLabel
                    .Select(value => value >= 'A' && value <= 'Z' ? (byte)(value + ('a' - 'A')) : value)
                    .ToArray();
                AppendLabel(output, canonicalLabel);
            }
            output.Add(0);
            if (output.Count > 255) throw new ArgumentException("A DNS name cannot exceed 255 wire-format octets.", nameof(name));
            return output.ToArray();
        }

        private static byte[][] ParseEscapedLabels(string name) {
            var labels = new List<byte[]>();
            var label = new List<byte>();
            string value = TrimTrailingRootDot(name);
            for (int index = 0; index < value.Length; index++) {
                char current = value[index];
                if (current == '.') {
                    if (label.Count == 0) throw new ArgumentException("DNS names cannot contain empty labels.", nameof(name));
                    labels.Add(label.ToArray());
                    label.Clear();
                    continue;
                }

                int octet;
                if (current == '\\') {
                    if (index + 1 >= value.Length) throw new ArgumentException("DNS presentation name ends with an incomplete escape.", nameof(name));
                    if (index + 3 < value.Length
                        && char.IsDigit(value[index + 1])
                        && char.IsDigit(value[index + 2])
                        && char.IsDigit(value[index + 3])) {
                        octet = (value[index + 1] - '0') * 100 + (value[index + 2] - '0') * 10 + value[index + 3] - '0';
                        if (octet > byte.MaxValue) throw new ArgumentException("DNS presentation name contains an escape above 255.", nameof(name));
                        index += 3;
                    } else {
                        octet = value[++index];
                    }
                } else {
                    if (current > 0x7F) throw new ArgumentException("Escaped DNS presentation names must contain ASCII or decimal octet escapes.", nameof(name));
                    octet = current;
                }

                label.Add((byte)octet);
                if (label.Count > 63) throw new ArgumentException("A DNS label cannot exceed 63 octets.", nameof(name));
            }

            if (label.Count == 0) throw new ArgumentException("DNS names cannot contain empty labels.", nameof(name));
            labels.Add(label.ToArray());
            int wireLength = 1 + labels.Sum(item => item.Length + 1);
            if (wireLength > 255) throw new ArgumentException("A DNS name cannot exceed 255 wire-format octets.", nameof(name));
            return labels.ToArray();
        }

        private static string ToPresentationLabel(byte[] label) {
            var builder = new StringBuilder(label.Length);
            foreach (byte value in label) {
                if (value == (byte)'.' || value == (byte)'\\' || value == (byte)'"') {
                    builder.Append('\\').Append((char)value);
                } else if (value < 0x21 || value > 0x7e) {
                    builder.Append('\\').Append(value.ToString("D3", CultureInfo.InvariantCulture));
                } else {
                    builder.Append((char)value);
                }
            }
            return builder.ToString();
        }

        private static void AppendLabel(List<byte> output, IEnumerable<byte> labelValues) {
            byte[] label = labelValues.ToArray();
            if (label.Length > 63) throw new ArgumentException("A DNS label cannot exceed 63 octets.");
            output.Add((byte)label.Length);
            output.AddRange(label);
        }
    }
}
