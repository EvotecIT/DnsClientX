namespace DnsClientX;
using System;
using System.Linq;
using System.Net;
/// <summary>
/// Factory to convert <see cref="DnsAnswer"/> into typed record objects.
/// </summary>
public static class DnsRecordFactory {
    /// <summary>
    /// Parses an answer into a typed record if the type is known.
    /// </summary>
    /// <param name="answer">Answer to parse.</param>
    /// <param name="parseTypedTxtRecords">Whether to parse TXT records into specialized types (DMARC, SPF, etc.). When false, returns simple TXT records.</param>
    /// <returns>A typed record, or an <see cref="UnknownRecord"/> preserving unsupported or malformed data.</returns>
    public static object? Create(DnsAnswer answer, bool parseTypedTxtRecords = false) {
        string data = answer.Data;
        if (answer.Type is DnsRecordType.OPENPGPKEY or DnsRecordType.CERT) {
            return CreateBinary(answer.Type, data);
        }
        if (data.TrimStart().StartsWith("\\#", StringComparison.Ordinal)) return new UnknownRecord(data);
        switch (answer.Type) {
            case DnsRecordType.A:
                if (IPAddress.TryParse(data, out var ip4)) {
                    return new ARecord(ip4);
                }
                break;
            case DnsRecordType.AAAA:
                if (IPAddress.TryParse(data, out var ip6)) {
                    return new AAAARecord(ip6);
                }
                break;
            case DnsRecordType.CNAME:
                return new CNameRecord(DnsWireNameCodec.TrimTrailingRootDot(data));
            case DnsRecordType.MX:
                var parts = data.Split((char[]?)null, StringSplitOptions.RemoveEmptyEntries);
                if (parts.Length == 2 && int.TryParse(parts[0], out int pref)) {
                    return new MxRecord(pref, DnsWireNameCodec.TrimTrailingRootDot(parts[1]));
                }
                break;
            case DnsRecordType.NS:
                return new NsRecord(DnsWireNameCodec.TrimTrailingRootDot(data));
            case DnsRecordType.PTR:
                return new PtrRecord(DnsWireNameCodec.TrimTrailingRootDot(data));
            case DnsRecordType.TXT:
            case DnsRecordType.SPF:
                if (!parseTypedTxtRecords) {
                    return new TxtRecord(answer, data);
                }
                if (DmarcRecord.TryParse(data, out var dmarc)) {
                    return dmarc;
                }
                if (DkimRecord.TryParse(data, out var dkim)) {
                    return dkim;
                }
                if (SpfRecord.TryParse(data, out var spf)) {
                    return spf;
                }
                if (DomainVerificationRecord.TryParse(data, out var verify)) {
                    return verify;
                }
                if (KeyValueTxtRecord.TryParse(data, out var kv)) {
                    return kv;
                }
                return new TxtRecord(answer, data);
            case DnsRecordType.SOA:
                var soa = data.Split((char[]?)null, StringSplitOptions.RemoveEmptyEntries);
                if (soa.Length == 7 &&
                    uint.TryParse(soa[2], out var serial) &&
                    uint.TryParse(soa[3], out var refresh) &&
                    uint.TryParse(soa[4], out var retry) &&
                    uint.TryParse(soa[5], out var expire) &&
                    uint.TryParse(soa[6], out var minimum)) {
                    return new SoaRecord(DnsWireNameCodec.TrimTrailingRootDot(soa[0]), DnsWireNameCodec.TrimTrailingRootDot(soa[1]), serial, refresh, retry, expire, minimum);
                }
                break;
            case DnsRecordType.SRV:
                var srv = data.Split((char[]?)null, StringSplitOptions.RemoveEmptyEntries);
                if (srv.Length == 4 &&
                    ushort.TryParse(srv[0], out var prio) &&
                    ushort.TryParse(srv[1], out var weight) &&
                    ushort.TryParse(srv[2], out var port)) {
                    return new SrvRecord(prio, weight, port, DnsWireNameCodec.TrimTrailingRootDot(srv[3]));
                }
                break;
            case DnsRecordType.DNSKEY:
                var dnskey = data.Split((char[]?)null, StringSplitOptions.RemoveEmptyEntries);
                if (dnskey.Length == 4 &&
                    ushort.TryParse(dnskey[0], out var flags) &&
                    byte.TryParse(dnskey[1], out var protocol) &&
                    Enum.TryParse<DnsKeyAlgorithm>(dnskey[2], true, out var alg)) {
                    return new DnsKeyRecord(flags, protocol, alg, dnskey[3]);
                }
                break;
            case DnsRecordType.DS:
                var ds = data.Split((char[]?)null, StringSplitOptions.RemoveEmptyEntries);
                if (ds.Length == 4 &&
                    ushort.TryParse(ds[0], out var keyTag) &&
                    Enum.TryParse<DnsKeyAlgorithm>(ds[1], true, out var dsAlg) &&
                    byte.TryParse(ds[2], out var digestType)) {
                    return new DsRecord(keyTag, dsAlg, digestType, ds[3]);
                }
                break;
            case DnsRecordType.CAA:
                var caa = DnsPresentationFormat.Tokenize(data, out bool caaComplete);
                if (caaComplete && caa.Count == 3 && byte.TryParse(caa[0].Value, out var flag)) {
                    return new CaaRecord(flag, DnsPresentationFormat.Unescape(caa[1].Value), DnsPresentationFormat.Unescape(caa[2].Value));
                }
                break;
            case DnsRecordType.TLSA:
                var tlsa = data.Split((char[]?)null, StringSplitOptions.RemoveEmptyEntries);
                if (tlsa.Length == 4 &&
                    byte.TryParse(tlsa[0], out var cu) &&
                    byte.TryParse(tlsa[1], out var selector) &&
                    byte.TryParse(tlsa[2], out var mt)) {
                    return new TlsaRecord(cu, selector, mt, tlsa[3]);
                }
                break;
            case DnsRecordType.NAPTR:
                var naptr = DnsPresentationFormat.Tokenize(data, out bool complete);
                if (complete && naptr.Count == 6 &&
                    ushort.TryParse(naptr[0].Value, out var order) &&
                    ushort.TryParse(naptr[1].Value, out var preference)) {
                    string replacement = naptr[5].Raw;
                    return new NaptrRecord(order, preference,
                        DnsPresentationFormat.Unescape(naptr[2].Value),
                        DnsPresentationFormat.Unescape(naptr[3].Value),
                        DnsPresentationFormat.Unescape(naptr[4].Value),
                        DnsWireNameCodec.TrimTrailingRootDot(replacement));
                }
                break;
            case DnsRecordType.SMIMEA:
                var smimea = data.Split((char[]?)null, StringSplitOptions.RemoveEmptyEntries);
                if (smimea.Length == 4 &&
                    byte.TryParse(smimea[0], out var smimeaUsage) &&
                    byte.TryParse(smimea[1], out var smimeaSelector) &&
                    byte.TryParse(smimea[2], out var smimeaMatching) &&
                    IsHex(smimea[3])) {
                    return new SmimeaRecord(smimeaUsage, smimeaSelector, smimeaMatching, smimea[3]);
                }
                break;
            case DnsRecordType.SSHFP:
                var sshfp = data.Split((char[]?)null, StringSplitOptions.RemoveEmptyEntries);
                if (sshfp.Length == 3 &&
                    byte.TryParse(sshfp[0], out var sshAlgorithm) &&
                    byte.TryParse(sshfp[1], out var fingerprintType) &&
                    IsHex(sshfp[2])) {
                    return new SshfpRecord(sshAlgorithm, fingerprintType, sshfp[2]);
                }
                break;
            case DnsRecordType.CDS:
                var cds = data.Split((char[]?)null, StringSplitOptions.RemoveEmptyEntries);
                if (cds.Length == 4 &&
                    ushort.TryParse(cds[0], out var cdsKeyTag) &&
                    TryParseAlgorithm(cds[1], out var cdsAlgorithm) &&
                    byte.TryParse(cds[2], out var cdsDigestType) &&
                    IsHex(cds[3])) {
                    return new CdsRecord(cdsKeyTag, cdsAlgorithm, cdsDigestType, cds[3]);
                }
                break;
            case DnsRecordType.CDNSKEY:
                var cdnskey = data.Split((char[]?)null, StringSplitOptions.RemoveEmptyEntries);
                if (cdnskey.Length == 4 &&
                    ushort.TryParse(cdnskey[0], out var cdnskeyFlags) &&
                    byte.TryParse(cdnskey[1], out var cdnskeyProtocol) &&
                    TryParseAlgorithm(cdnskey[2], out var cdnskeyAlgorithm) &&
                    IsBase64(cdnskey[3])) {
                    return new CdnsKeyRecord(cdnskeyFlags, cdnskeyProtocol, cdnskeyAlgorithm, cdnskey[3]);
                }
                break;
            case DnsRecordType.URI:
                var uri = DnsPresentationFormat.Tokenize(data, out bool uriComplete);
                if (uriComplete && uri.Count == 3 &&
                    ushort.TryParse(uri[0].Value, out var uriPriority) &&
                    ushort.TryParse(uri[1].Value, out var uriWeight)) {
                    return new UriRecord(uriPriority, uriWeight, DnsPresentationFormat.Unescape(uri[2].Value));
                }
                break;
            case DnsRecordType.HINFO:
                var hinfo = DnsPresentationFormat.Tokenize(data, out bool hinfoComplete);
                if (hinfoComplete && hinfo.Count == 2) {
                    return new HinfoRecord(DnsPresentationFormat.Unescape(hinfo[0].Value), DnsPresentationFormat.Unescape(hinfo[1].Value));
                }
                break;
            case DnsRecordType.DNAME:
                return new DnameRecord(DnsWireNameCodec.TrimTrailingRootDot(data));
            case DnsRecordType.LOC:
                if (DnsLocPresentation.TryParse(data, out var location)) return location;
                break;
            case DnsRecordType.SVCB:
            case DnsRecordType.HTTPS:
                if (DnsSvcbCodec.TryParse(data, out var service)) return service;
                break;
            default:
                return new UnknownRecord(data);
        }
        return new UnknownRecord(data);
    }

    /// <summary>Parses types that arrive as generic RFC 3597 data from the wire and as Base64 text from zone files and JSON.</summary>
    private static object CreateBinary(DnsRecordType type, string data) {
        if (data.TrimStart().StartsWith("\\#", StringComparison.Ordinal)) {
            if (!DnsPresentationFormat.TryDecodeRfc3597(data, out byte[] rdata)) {
                return new UnknownRecord(data);
            }
            if (type == DnsRecordType.OPENPGPKEY && rdata.Length > 0) {
                return new OpenPgpKeyRecord(Convert.ToBase64String(rdata));
            }
            if (type == DnsRecordType.CERT && rdata.Length > 5) {
                return new CertRecord((ushort)((rdata[0] << 8) | rdata[1]), (ushort)((rdata[2] << 8) | rdata[3]),
                    (DnsKeyAlgorithm)rdata[4], Convert.ToBase64String(rdata, 5, rdata.Length - 5));
            }
            return new UnknownRecord(data);
        }

        // Zone files put parentheses around data that continues on the next line.
        string[] fields = data.Replace('(', ' ').Replace(')', ' ').Split((char[]?)null, StringSplitOptions.RemoveEmptyEntries);
        int first = type == DnsRecordType.CERT ? 3 : 0;
        if (fields.Length <= first) {
            return new UnknownRecord(data);
        }
        string encoded = string.Concat(fields.Skip(first));
        if (!IsBase64(encoded)) {
            return new UnknownRecord(data);
        }
        if (type == DnsRecordType.OPENPGPKEY) {
            return new OpenPgpKeyRecord(encoded);
        }
        return TryParseCertificateType(fields[0], out ushort certificateType)
            && ushort.TryParse(fields[1], out ushort keyTag)
            && TryParseAlgorithm(fields[2], out DnsKeyAlgorithm algorithm)
            ? new CertRecord(certificateType, keyTag, algorithm, encoded)
            : new UnknownRecord(data);
    }

    /// <summary>Reads an algorithm by name or number. Numbers without a name are kept when they fit the field.</summary>
    private static bool TryParseAlgorithm(string value, out DnsKeyAlgorithm algorithm) =>
        Enum.TryParse(value, true, out algorithm) && (int)algorithm is >= 0 and <= byte.MaxValue;

    private static bool IsHex(string value) =>
        value.Length > 0 && value.Length % 2 == 0
        && value.All(character => character is (>= '0' and <= '9') or (>= 'a' and <= 'f') or (>= 'A' and <= 'F'));

    private static bool IsBase64(string value) {
        try {
            return Base64Text.Decode(value).Length > 0;
        } catch (FormatException) {
            return false;
        }
    }

    private static bool TryParseCertificateType(string value, out ushort type) {
        // RFC 4398, section 2.1.
        type = value.ToUpperInvariant() switch {
            "PKIX" => 1,
            "SPKI" => 2,
            "PGP" => 3,
            "IPKIX" => 4,
            "ISPKI" => 5,
            "IPGP" => 6,
            "ACPKIX" => 7,
            "IACPKIX" => 8,
            "URI" => 253,
            "OID" => 254,
            _ => 0
        };
        return type != 0 || ushort.TryParse(value, out type);
    }
}
