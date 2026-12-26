namespace DnsClientX;
using System;
using System.Collections.Generic;

/// <summary>
/// Represents a parsed DKIM TXT record.
/// </summary>
public sealed class DkimRecord {
    private static readonly string[] KeyTags = { "p", "k", "h", "n", "s", "t", "g" };

    /// <summary>Gets the record tags.</summary>
    public IReadOnlyDictionary<string, string> Tags { get; }

    /// <summary>Initializes a new instance of the <see cref="DkimRecord"/> class.</summary>
    /// <param name="tags">Tags parsed from the record.</param>
    public DkimRecord(IReadOnlyDictionary<string, string> tags) => Tags = tags;

    /// <summary>Attempts to parse a DKIM record.</summary>
    /// <param name="record">Raw TXT record.</param>
    /// <param name="result">Parsed record.</param>
    /// <returns><c>true</c> if parsing succeeded.</returns>
    public static bool TryParse(string record, out DkimRecord? result) {
        result = null;
        if (!DnsTxtTags.TryParse(record, "DKIM1", out var tags)) {
            // The version is optional (RFC 6376 section 3.6.1). Without it, a key and only DKIM tags identify the record.
            if (!DnsTxtTags.TryParse(record, null, out tags) || !tags.ContainsKey("p")) return false;
            foreach (string name in tags.Keys) {
                if (Array.IndexOf(KeyTags, name) < 0) return false;
            }
        }
        result = new DkimRecord(tags);
        return true;
    }
}
