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


def signed(owner, rdtype, *rdata):
    rrset = dns.rrset.from_text(owner, 3600, "IN", rdtype, *rdata)
    signature = dns.dnssec.sign(rrset, private, ZONE, dnskey, inception=INCEPTION, expiration=EXPIRATION)
    signatures = dns.rrset.from_rdata(rrset.name, 3600, signature)
    dns.dnssec.validate(rrset, signatures, {ZONE: keys}, now=NOW)
    return [rrset, signatures]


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
