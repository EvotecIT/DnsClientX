# /// script
# requires-python = ">=3.10"
# dependencies = ["dnspython==2.8.0", "cryptography==46.0.3"]
# ///
"""Writes DnsSecIndependentVectors.cs, DNS messages signed by dnspython.

The other DNSSEC fixtures sign with DnsClientX's own canonical form, so they cannot notice a
mistake in it. Run with `uv run DnsClientX.Tests/Vectors/generate-dnssec-vectors.py`.
Every run creates a new throwaway key, so the whole file changes.
"""
import base64
import hashlib
import pathlib

import dns.dnssec
import dns.flags
import dns.message
import dns.name
import dns.rdatatype as T
import dns.rrset
from cryptography.hazmat.primitives.asymmetric import rsa

INCEPTION, EXPIRATION, NOW = 1767225600, 3786912000, 1798761600  # 2026-01-01, 2090-01-01, 2027-01-01
ZONE = dns.name.from_text("example.com.")
private = rsa.generate_private_key(public_exponent=65537, key_size=2048)
dnskey = dns.dnssec.make_dnskey(private.public_key(), dns.dnssec.Algorithm.RSASHA256, flags=257)
# A longer zone-signing key that sorts first, because its flags are 256.
longer = rsa.generate_private_key(public_exponent=65537, key_size=3072)
zone_key = dns.dnssec.make_dnskey(longer.public_key(), dns.dnssec.Algorithm.RSASHA256, flags=256)
keys = dns.rrset.from_rdata(ZONE, 3600, dnskey, zone_key)


def signed(owner, rdtype, *rdata, zone=ZONE):
    rrset = dns.rrset.from_text(owner, 3600, "IN", rdtype, *rdata)
    signature = dns.dnssec.sign(rrset, private, zone, dnskey, inception=INCEPTION, expiration=EXPIRATION)
    signatures = dns.rrset.from_rdata(rrset.name, 3600, signature)
    dns.dnssec.validate(rrset, signatures, {zone: dns.rrset.from_rdata(zone, 3600, dnskey, zone_key)}, now=NOW)
    return [rrset, signatures]


HEX = "0123456789ABCDEFGHIJKLMNOPQRSTUV"


def nsec3(name, types=None, opt_out=0, iterations=0, salt="-"):
    """The record of an existing name, or without types one that covers a missing name."""
    digest = dns.dnssec.nsec3_hash(name, None if salt == "-" else salt, iterations, 1)
    number = int(digest, 32)

    def text(value):
        return "".join(HEX[(value >> shift) & 31] for shift in range(155, -1, -5))
    owner = number if types is not None else number - 1
    return signed(f"{text(owner)}.example.com.", "NSEC3", f"1 {opt_out} {iterations} {salt} {text(number + 1)} {types or ''}".strip())


def message(qname, qtype, answer=(), authority=(), rcode=0):
    response = dns.message.make_response(dns.message.make_query(qname, qtype, want_dnssec=True, id=1))
    response.flags |= dns.flags.RA
    response.answer, response.authority = list(answer), list(authority)
    response.set_rcode(rcode)
    return response.to_wire(max_size=65535)


apex = signed("example.com.", "NSEC", "_dmarc.example.com. NS SOA MX RRSIG NSEC DNSKEY")
dmarc = signed("_dmarc.example.com.", "NSEC", "s1._domainkey.example.com. TXT RRSIG NSEC")
selector = signed("s1._domainkey.example.com.", "NSEC", "a.*.sub.example.com. TXT RRSIG NSEC")
# RFC 4592 section 2.2.3: "*.sub" exists as an empty non-terminal because "a.*.sub" exists.
sub = signed("sub.example.com.", "NSEC", "a.*.sub.example.com. A RRSIG NSEC")
sub_wildcard = signed("a.*.sub.example.com.", "NSEC", "www.example.com. A RRSIG NSEC")
last = signed("www.example.com.", "NSEC", "example.com. A RRSIG NSEC")
to_ent = signed("example.com.", "NSEC", "a.ent.example.com. NS SOA RRSIG NSEC DNSKEY")
below_ent = signed("a.ent.example.com.", "NSEC", "z.example.com. A RRSIG NSEC")
wild = signed("*.wild.example.com.", "NSEC", "z.example.com. A RRSIG NSEC")
CHILD = dns.name.from_text("child.example.com.")


def ds_text(algorithm, hash_name, digest_type, wrong=False):
    digest = hashlib.new(hash_name, CHILD.to_digestable() + dnskey.to_digestable()).hexdigest()
    return f"{dns.dnssec.key_id(dnskey)} {algorithm} {digest_type} {'00' + digest[2:] if wrong else digest}"


def delegation(*records):
    return message(CHILD, "DS", signed("child.example.com.", "DS", *records))


def missing(iterations=0, opt_out=0):
    return (nsec3("example.com.", "NS SOA RRSIG DNSKEY NSEC3PARAM", iterations=iterations)
            + nsec3("missing.example.com.", opt_out=opt_out, iterations=iterations))


def nsec3_name_error(**options):
    return message("missing.example.com.", "A", rcode=3,
                   authority=missing(**options) + nsec3("*.example.com.", iterations=options.get("iterations", 0)))


mixed_case = signed("upper.example.com.", "NSEC", "WWW.Example.COM. A RRSIG NSEC")
mx = signed("example.com.", "MX", "10 mail.example.com.", "20 mx.example.com.")
repeated = dns.rrset.from_text("example.com.", 3600, "IN", "MX", "20 mx.example.com.")

vectors = {
    "DnsKey": ("The DNSKEY RRset of example.com, with keys of different lengths.",
               message(ZONE, "DNSKEY", signed("example.com.", "DNSKEY", dnskey.to_text(), zone_key.to_text()))),
    "Mx": ("MX 10 mail and MX 20 mx: the later record has the shorter RDATA.", message(ZONE, "MX", mx)),
    "Ns": ("Name servers where the longer name sorts first.",
           message(ZONE, "NS", signed("example.com.", "NS", "a.nameservers.example.net.", "ns.example.com."))),
    "Txt": ("Text records where the longer one sorts first.",
            message(ZONE, "TXT", signed("example.com.", "TXT", '"ab" "a longer second string"', '"abc"'))),
    "Caa": ("CAA records where a longer one sorts first.",
            message(ZONE, "CAA", signed("example.com.", "CAA", '0 issue "letsencrypt.org"', '0 iodef "mailto:a@example.com"', '0 issuewild ";"'))),
    "RepeatedMx": ("The MX RRset with one record sent twice; RFC 4034 section 6.3 signs it once.",
                   message(ZONE, "MX", [mx[0], repeated, mx[1]])),
    "MixedCaseNsecNoData": ("No AAAA at upper.example.com; the NSEC next name keeps its case (RFC 6840 section 5.1).",
                            message("upper.example.com.", "AAAA", authority=mixed_case)),
    "ReplayedNameError": ("NXDOMAIN for s1._domainkey.example.com, which the second NSEC record names as existing.",
                          message("s1._domainkey.example.com.", "TXT", authority=apex + dmarc, rcode=3)),
    "EmptyNonTerminalNameError": ("NXDOMAIN for _domainkey.example.com, an empty non-terminal.",
                                  message("_domainkey.example.com.", "TXT", authority=apex + dmarc, rcode=3)),
    "WildcardNameError": ("NXDOMAIN for b.sub.example.com although *.sub.example.com exists as an empty non-terminal.",
                          message("b.sub.example.com.", "A", authority=sub + sub_wildcard, rcode=3)),
    "NameErrorBelowEmptyNonTerminal": ("NXDOMAIN for foo.ent.example.com, where only a.ent.example.com exists.",
                                       message("foo.ent.example.com.", "A", authority=to_ent + below_ent, rcode=3)),
    "NameError": ("NXDOMAIN for zzz.example.com, which does not exist.",
                  message("zzz.example.com.", "A", authority=apex + last, rcode=3)),
    "NameErrorAsNoData": ("The same records with NOERROR, although no wildcard exists.",
                          message("zzz.example.com.", "A", authority=apex + last)),
    "EmptyNonTerminalNoData": ("No records at ent.example.com, which exists only because of a.ent.example.com.",
                               message("ent.example.com.", "A", authority=to_ent)),
    "WildcardNoData": ("No AAAA at x.wild.example.com, which *.wild.example.com with an A record answers for.",
                       message("x.wild.example.com.", "AAAA", authority=wild)),
    "WildcardNoDataForExistingType": ("The same denial for A, which the wildcard has.",
                                      message("x.wild.example.com.", "A", authority=wild)),
    "Nsec3NameError": ("NXDOMAIN for missing.example.com with NSEC3.", nsec3_name_error()),
    "Nsec3OptOutNameError": ("The same with Opt-Out, as in com and org.", nsec3_name_error(opt_out=1)),
    "Nsec3FiftyIterations": ("The same with 50 extra hash iterations.", nsec3_name_error(iterations=50)),
    "Nsec3TooManyIterations": ("The same with 51 extra hash iterations.", nsec3_name_error(iterations=51)),
    "Nsec3MixedParameters": ("NXDOMAIN whose records use different salts.",
                             message("missing.example.com.", "A", authority=missing() + nsec3("*.example.com.", salt="AB"), rcode=3)),
    "Nsec3MixedIterations": ("NXDOMAIN whose records use 0 and 51 extra hash iterations.",
                             message("missing.example.com.", "A", authority=missing() + nsec3("*.example.com.", iterations=51), rcode=3)),
    "Nsec3NoDataWithUnknownFlags": ("No AAAA at www.example.com, beside a record with an unknown flag, 51 iterations and a salt.",
                                    message("www.example.com.", "AAAA", authority=nsec3("www.example.com.", "A RRSIG")
                                            + nsec3("other.example.com.", opt_out=2, iterations=51, salt="AB"))),
    "Nsec3WildcardNoData": ("No AAAA at missing.example.com, which *.example.com with an A record answers for.",
                            message("missing.example.com.", "AAAA", authority=missing() + nsec3("*.example.com.", "A RRSIG"))),
    "Nsec3OptOutWildcardNoData": ("The same with Opt-Out.",
                                  message("missing.example.com.", "AAAA", authority=missing(opt_out=1) + nsec3("*.example.com.", "A RRSIG"))),
    "Nsec3WildcardNoDataForExistingType": ("The same denial for A, which the wildcard has.",
                                           message("missing.example.com.", "A", authority=missing() + nsec3("*.example.com.", "A RRSIG"))),
    "ChildA": ("An address in child.example.com, signed by that zone.",
               message("www.child.example.com.", "A", signed("www.child.example.com.", "A", "192.0.2.1", zone=CHILD))),
    "UnsignedChildA": ("An unsigned address at child.example.com itself.",
                       message(CHILD, "A", [dns.rrset.from_text(CHILD, 3600, "IN", "A", "192.0.2.1")])),
    "ChildDnsKey": ("The DNSKEY RRset of child.example.com.",
                    message(CHILD, "DNSKEY", signed("child.example.com.", "DNSKEY", dnskey.to_text(), zone_key.to_text(), zone=CHILD))),
    "DsSha1": ("A delegation with only a SHA-1 digest.", delegation(ds_text(8, "sha1", 1))),
    "DsWrongSha256": ("A matching SHA-1 digest beside a SHA-256 digest that matches no key.",
                      delegation(ds_text(8, "sha1", 1), ds_text(8, "sha256", 2, wrong=True))),
    "DsUnknownAlgorithm": ("A delegation with the retired algorithm 12.", delegation(ds_text(12, "sha256", 2))),
    "DsUnknownDigest": ("A delegation with the retired digest type 3.", delegation(ds_text(8, "sha256", 3))),
    "DsEd25519": ("A delegation with Ed25519, which needs a signature verifier.", delegation(ds_text(15, "sha256", 2))),
}

ds = dns.dnssec.make_ds(ZONE, dnskey, "SHA256")
lines = [
    "namespace DnsClientX.Tests;",
    "",
    "// Generated by Vectors/generate-dnssec-vectors.py with dnspython. Do not edit.",
    "internal static class DnsSecIndependentVectors {",
    f"    internal const long Now = {NOW};",
    f"    internal const ushort KeyTag = {ds.key_tag};",
    f'    internal const string Digest = "{ds.digest.hex().upper()}";',
]
for name, (summary, wire) in vectors.items():
    text = base64.b64encode(wire).decode()
    lines += ["", f"    // {summary}", f"    internal const string {name} ="]
    parts = [text[i:i + 110] for i in range(0, len(text), 110)]
    lines += [f'        "{part}"' + (" +" if i < len(parts) - 1 else ";") for i, part in enumerate(parts)]
lines.append("}")
target = pathlib.Path(__file__).with_name("DnsSecIndependentVectors.cs")
target.write_text("\n".join(lines) + "\n", encoding="utf-8")
print(target, len(vectors), "vectors")
