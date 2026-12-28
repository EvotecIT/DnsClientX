# Optional packages

The core `DnsClientX` package has no cryptographic dependencies. Protocols that need them are separate NuGet packages, available from version 2.4.0. Use the same version as `DnsClientX`.

| Package | What it adds | Dependency |
| --- | --- | --- |
| [`DnsClientX.DnsCrypt`](DnsClientX.DnsCrypt/README.md) | DNSCrypt v2 and Anonymized DNSCrypt | `libsodium` |
| [`DnsClientX.Odoh`](DnsClientX.Odoh/README.md) | Oblivious DNS over HTTPS (RFC 9230) | `BouncyCastle.Cryptography` |
| [`DnsClientX.DnsSec.EdDsa`](DnsClientX.DnsSec.EdDsa/README.md) | DNSSEC validation with Ed25519 and Ed448, and ECDSA for platforms without it | `BouncyCastle.Cryptography` |

- Every package targets .NET 10, .NET Framework 4.7.2 and .NET Standard 2.0.
- The transports implement `IDnsWireTransport` and the verifier implements `IDnsSecSignatureVerifier`. The core still matches replies to queries, parses records and validates DNSSEC.
- A failed exchange never falls back to unencrypted DNS or direct DNS over HTTPS.
- There are no built-in resolver names for these protocols. Configure the resolver, relay and keys from a source you trust, or import a DNS stamp.
- The PowerShell module and the CLI do not include the packages. They load a provider DLL that you name, together with the dependencies beside it.
