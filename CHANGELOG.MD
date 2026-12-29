## 2.4.2 - 2026-12-29

### DNSSEC

- Lookups below an unsigned zone, such as the mail hosts of Microsoft 365 domains, no longer time out during DNSSEC validation. Validation stops at the first delegation that is proven to be unsigned, so servers below it are not asked for a DS record they may never answer. A failed or unanswered query still proves nothing.
- An unsigned answer below a zone with broken keys is always `Bogus`; before, it could be `Indeterminate`. Below a configured zone trust anchor, a child zone whose keys cannot be loaded is `Indeterminate` instead of `Bogus`.

### Packages

- `DnsClientX.DnsCrypt` uses libsodium 1.0.23.

## 2.4.1 - 2026-12-29

### Lookups

- Lookups through the system resolver no longer time out on Windows computers with WSL, Hyper-V or another adapter without its own DNS server. Windows lists the placeholder addresses `fec0:0:0:ffff::1` to `::3` there, and they could be asked before the real server.

## 2.4.0 - 2026-12-28

### Packages

- `DnsClientX.DnsCrypt`, `DnsClientX.Odoh` and `DnsClientX.DnsSec.EdDsa` are published on NuGet, with the same version as `DnsClientX`. Before, they had to be built from source.

### Supported versions

- .NET 8 and PowerShell 7.4 are no longer supported. The packages target .NET 10, .NET Framework 4.7.2 and .NET Standard 2.0, and the module needs Windows PowerShell 5.1 or PowerShell 7.6 or later.
- NuGet gives .NET 8 and .NET 9 applications the .NET Standard 2.0 build, which lacks DNS over HTTP/3, QUIC and gRPC, custom TLS trust anchors, HTTP bootstrap resolvers and connection addresses, and zone transfers over TLS, and sends DNS over HTTPS as HTTP/1.1. Move them to .NET 10, or stay on 2.3.4.
- The downloadable command-line tool needs the .NET 10 runtime.
- TSIG keys, DNSSEC keys and other base64 values that .NET 10 accepts are also accepted on .NET 11, which rejects unused bits in the last character.

### Lookups

- A lost UDP packet no longer fails a lookup. The query is sent once more halfway through a timeout of one second or longer, and a late first reply still counts.
- Stray, duplicate and late UDP replies are ignored instead of failing the query.
- A DNS over HTTPS connection that died without closing, for example after sleep or a network change, is replaced after one timed-out attempt. Before, every later lookup on that client timed out.
- When a reused TCP or TLS connection stays silent for half the timeout, the query is also sent on a new connection, so the lookup succeeds without a retry.
- Parallel TCP and TLS lookups no longer fail when the server closes the connection after each reply.
- A UDP reply that was cut off inside a record falls back to TCP. Truncated answers are no longer cached.
- A server that times out or cannot be reached is skipped for `UnavailableCooldown` (one minute by default) with every selection strategy, so the second system DNS server is used. Parallel failures no longer step over a healthy server.
- With the response cache on, TCP and TLS timeouts no longer take twice as long, and a canceled query returns within about a quarter of a second.
- Names such as `-a.example` and `xn--a.example` can be queried.
- A server that answers with only a header and an error, such as `Refused` or `FormatError`, is reported with that code. Before, it was reported as `ServerFailure`.
- A LOC record with an unknown version or invalid precision no longer discards the whole reply. Its data is returned in the generic `\#` form.
- An alias from a signed wildcard to a missing record in an unsigned zone is `Insecure` instead of `Bogus`.
- Zones signed with ECDSA are validated in Windows PowerShell 5.1, on .NET Framework and in the .NET Standard build without the optional signature package. Before, they were `Indeterminate`.
- JSON queries send the checking-disabled flag and the client subnet.
- `TraceFromRootAsync` and `Trace-Dns` follow a name from the root servers to its answer and return every query with its server, reply and time, also when the lookup fails.
- The new `Hedged` strategy asks a second server only when the first has not answered within `HedgeDelay` (200 ms by default) or fails. A slow or dead server then costs little time, without sending every query to every server.

### Performance

- Parallel TCP and TLS lookups are several times faster. Queries no longer wait for each other on a connection, and up to four connections are opened to a busy server.
- A UDP lookup allocates about 13 KB instead of 79 KB, and parallel UDP lookups are about a quarter faster.
- A TCP lookup allocates about half as much memory, and names are read and written with less work on every transport.
- A lookup from the root servers asks for each referral only once. The addresses of name servers, aliases and DNSSEC keys are looked up from the closest zone already found.

### Requests with several names

- A retry repeats only the names that failed and keeps the other answers.
- `-Fallback` asks the next server for every name that failed, not only when all of them did.

### Zone files, updates and typed records

- Updates can be signed with a Kerberos login (GSS-TSIG), as secure dynamic updates of Active Directory need. Set `Configuration.GssTsig` or use `Invoke-DnsUpdate -Kerberos`.
- Zone file owners that look like a TTL, class or record type, such as `10`, `ns` and `mx`, are read as owners.
- Dynamic updates send quoted TXT and CAA values without the quotes and escapes, and keep separate TXT strings separate. To delete or expect a record that an earlier version stored with its quotes, escape them: `"\"text\""`.
- SMIMEA, SSHFP, URI, HINFO, OPENPGPKEY, CERT, CDS and CDNSKEY records are returned as typed records. Before, they were returned as `UnknownRecord`.
- DKIM records without the optional `v=` tag and TLSA records with parentheses are returned as typed records.
- The first value of a repeated DNS-SD TXT key is used.
- `DnsWireMessageParser.TryParseEdns` reads messages whose names have more than 50 labels.

### Response cache

- `ClientX.MaxStaleAge` allows an expired answer when no server can be reached. It is off by default, and such a response has `ResponseSource` set to `StaleCache`.
- `ClientX.RefreshCacheEarly` looks up answers in frequent use again before they expire. It is off by default.
- DNS over HTTPS with POST returns a failed response when it cannot connect, as GET does, instead of throwing `HttpRequestException`. Both are retried, also on .NET Framework.

### Security

- UDP lookups send DNS cookies (RFC 7873, RFC 9018), ignore replies with a different client cookie and retry after `BADCOOKIE`. `Configuration.UseDnsCookies` turns them off.
- UDP lookups send the name in random upper and lower case (DNS 0x20) and check that a reply without the right cookie repeats it. Responses keep the requested spelling. `Configuration.RandomizeQueryNameCase` turns it off.
- Servers that cannot handle a cookie, EDNS or the name case still work. A second query confirms it, and the protection is left out for 15 minutes. The query without EDNS is also sent when the timeout is shorter than one second.
- Wire-format queries over TLS, HTTPS and gRPC are padded to a multiple of 128 bytes (RFC 8467), as DNS over QUIC queries already were. `Configuration.PadEncryptedQueries` turns it off.
- Every UDP query opens its own socket, and the operating system picks the source port unless `LocalEndPoint` sets a fixed one. Windows picks consecutive ports by default, so the client asks it for random ones. A Windows version without that option keeps consecutive ports. Before, sequential lookups shared one port, which made forged replies easier.
- Resolving from the root servers stops after 200 queries, 800 more for DNSSEC validation, or 15 times the timeout (30 seconds by default). These limits apply to each attempt; an attempt that reaches one is not retried. Resends and the TCP fallback of a query are not counted separately. At most five name servers without addresses are looked up per referral, three with an address are enough, and such lookups nest at most five deep (CVE-2020-12662).

### Encrypted resolvers of the network

- `DnsNetworkResolver` reads encrypted resolvers that a network advertises through DHCP (DNR, RFC 9463) and creates a configuration that checks their certificate name. It asks the DHCP client on Windows and accepts the option data on other systems.

### Changed behavior

- The default EDNS UDP size is 1232 bytes instead of 4096, in `Configuration`, `EdnsOptions` and `DnsMessageOptions`. Larger answers are truncated and use TCP. Where TCP port 53 is blocked or `UseTcpFallback` is off, set `UdpBufferSize` to keep the old size.
- UDP lookups, and wire-format lookups over TLS, HTTPS and gRPC, include an EDNS record by default, so `Additional` can contain the server's `OPT` record. `EdnsOptions { EnableEdns = false }` leaves it out. Messages sent with `DnsWireQueryClient` get no cookie, padding or random case.
- `DnsResponseCode` values from `BadSignature` to `BadCookie` were one too high and now match the assigned numbers, 16 to 23. `BadCookie` was reported as `BadTruncation`. Rebuild code that uses these names.
- A DNS over HTTPS lookup that times out with `retryOnTransient: false` returns a failed response with `ErrorCode` set to `Timeout`, as UDP and TCP lookups do. Before, it threw `TaskCanceledException`. Canceling through the caller's token still throws.
- `QueryDns` and `QueryDnsStreaming` return a failed response for a name that could not be resolved when the request has several names or types. Before, the exception discarded every answer. A request with one name and type still throws.

## 2.3.4 - 2026-12-26

### DNSSEC validation

- Correctly signed answers are no longer reported as `Bogus` when records of different lengths share a name, such as the MX records of `cloudflare.com` (#609).
- Missing names in `com`, `net` and `org` are `Insecure` instead of `Indeterminate`, because those zones use NSEC3 Opt-Out. Names that exist only because of names below them, and types that a wildcard lacks, are now proven (#610).
- A zone that uses only unknown algorithms or digests is `Insecure`. A SHA-1 digest is ignored beside a stronger one that can be checked (#610).
- `DnsSecValidationMessage` keeps the reason for an `Insecure` result (#610).

### Security

- Genuine NSEC records can no longer be replayed to deny a name that exists (#609).
- Validation stops after 16 failed signature or digest checks, or 512 in total, for one response (CVE-2023-50387, #609).
- NSEC3 records with more than 50 extra hash iterations are `Insecure` and are not hashed. The limit was 500 (CVE-2023-50868, #610).

### Changed behavior

- `Resolve-Dns -ValidateDnsSec` writes a warning when the result is `Bogus` or `Indeterminate`. The records are still returned, but scripts that treat warnings as errors will stop (#609).

## 2.3.3 - 2026-12-10

- Add names for Extended DNS Error codes, the reason for a failed resolver expectation, and `DnsResolverEndpoint.TryGetKnownProvider` to recognize public resolvers (#603).
- Return System.Text.Json and Microsoft.Bcl.AsyncInterfaces to the 10.x line on .NET Framework and .NET Standard, so projects that cap them below 11 restore again (#603).
- Use the patched .NET 10 runtime for the CLI (#604, #605).

## 2.3.2 - 2026-12-08

- Let resolver profiles check the response code, answers, AD bit and Extended DNS Errors, and report reply size, truncation, timeouts and p50/p95 latency (#601).
- Reject invalid or incomplete DNS JSON responses (#601).
- Update the native runtimes to their November security patches (#595).

## 2.3.1 - 2026-11-06

- Preserve signatures on manifest-loaded format and type XML in the PowerShell Gallery package through the shared publisher fix in PSPublishModule #1233.
- Include the Native AOT and trim compatibility changes from 2.3.0 across the modern library targets.

## 2.3.0 - 2026-11-06

- Make the .NET 8 and .NET 10 libraries trim and Native AOT compatible, with strict analyzers on the core and source-only provider projects.
- Use generated JSON metadata for response output, resolver profiles and scores, and managed trust-anchor persistence. Add metadata-based JSON overloads for caller-owned payloads.
- Preserve the general reflection-based JSON helpers and dynamic provider loaders with explicit trim/AOT annotations. Static provider construction remains available to native consumers.
- Publish and run a deterministic native consumer on Windows, Linux and macOS for both modern targets, covering loopback queries, typed answers, cache hits, JSON and persistence, plus source-only provider validation.
- Align the maintained release configuration with the core package, PowerShell module and CLI boundary. Optional providers remain source-only.

## 2.2.0 - 2026-11-02

- Publish the core NuGet package, PowerShell module and CLI archives without optional provider dependencies. `DnsClientX.Odoh`, `DnsClientX.DnsCrypt` and `DnsClientX.DnsSec.EdDsa` are not published on NuGet and are excluded from this release; their examples require source-built providers.
- Include the DNS correctness, configuration, DNSSEC, cache and cross-platform workflow fixes from #581, authenticated DNS administration and discovery workflows from #582, and stable resolver-candidate identity and reporting from #583.
- Add a deterministic provider-by-transport JSON catalog at `Assets/Data/provider-profiles.json`, generated with the README from the library's supported formats and default configurations. Packaged-module validation checks both outputs against the library.
- Refresh dependencies and improve regression coverage across the supported .NET and PowerShell targets.

- Normalize recognized JSON EDE comments into structured extended DNS errors without replacing provider comments or explicit error arrays.
- Select published provider transports without changing existing preset defaults, with shared provider definitions for configuration, resolver expansion and generated documentation.
- Configure DNSCrypt and ODoH providers from role-specific DNS stamps, inspect privacy stamps from CLI/PowerShell, and load trusted optional providers explicitly for queries without adding crypto dependencies to the core or CLI.
- Add New-DnsPrivacyTransport for caller-owned PowerShell setup and CLI privacy query options using the shared response and explanation workflow.
- Preserve completed TCP/DoT replies when a peer closes while the request write finishes, avoiding a false failure and duplicate retry.
- Add `data_normalized` to record JSON while preserving the existing raw `data` field.
- Show provider diagnostics in regular CLI text output and include DNS status in PowerShell warnings through shared display-safe formatting.
- Give cooperative PowerShell query cleanup up to one second to finish when the pipeline is stopped, using the canonical async cmdlet implementation.
- Add CleanBrowsing Security, Adult, and Family DoH presets, and Control D Unfiltered, Malware, Ads & Tracking, and Family DoH presets.
- Add Comodo Secure DNS and DNS.WATCH plain-DNS presets, including DNS.WATCH's IPv6 resolvers.
- Refresh AdGuard presets to the current `adguard-dns.com` hostnames and share their endpoint definitions with multi-resolver queries.
- Document personal NextDNS profile URLs and distinguish generic resolution, filtering policy, and encrypted transports.

## Unreleased - 2026.07.20
### 2.1.0 DNS correctness, policy, transfer, and performance release

- Adds persistent pipelined DNS-over-TCP and DNS-over-TLS sessions, exact-key single-flight caching, controlled load tests, and allocation/latency benchmark scenarios.
- Adds Windows NRPT discovery and policy-aware system resolver routing.
- Adds bounded IXFR, RFC 9103 XFR-over-TLS, and RFC 8976 ZONEMD validation.
- Adds RFC 9156 QNAME minimization and opt-in RFC 5011 managed root trust anchors.
- Adds the optional `DnsClientX.DnsSec.EdDsa` package for RFC 8080 Ed25519 and Ed448 validation without adding dependencies to the core package. It shares the DnsClientX release version.

### 2.0.0 breaking RFC and reliability release
* Enforce DNS response correlation and wire-format bounds, including transaction ID, QR/opcode/question validation, compression-loop protection, complete section parsing, and EDNS extended response codes
* Validate DoH HTTP status, media type, protocol version, and response body before DNS parsing so proxy and resolver error pages cannot masquerade as DNS responses
* Correct retry, bounded TTL cache, RFC 2308 negative-cache, immutable snapshot, and UDP peer-validation behavior
* Add dependency-free DNSSEC chain and denial validation for RSA and ECDSA using bundled IANA root trust anchors, delegation-cut-aware NSEC/NSEC3 proofs, and public trust-anchor/key-tag metadata
* Add RFC 8945 TSIG authentication for RFC 2136 updates, typed update RDATA, exact-value deletes, and correct zero-TTL update encoding
* Implement pooled DNS over QUIC for published DoQ endpoints and reject misleading provider, DNSCrypt v2, and ODoH declarations explicitly
* Make the shared multi-resolver pool clients, enforce a global parallelism bound, preserve terminal NXDOMAIN/NODATA responses, and provide bounded-worker batch queries
* Harden AXFR response correlation and opening/closing SOA validation
* Rename `SequentialAll` to `SequentialFallback` and remove dead asymmetric `SigningKey`/`ValidateRootDnsSec` APIs whose names did not describe implemented DNS protocols
* Add public response cloning/filtering helpers so consumers can preserve DNS metadata without their own resolver implementation
* Add a caller-owned-`HttpClient` DNS JSON client for browser/WASM and dependency-injected hosts, including HTTP and media-type validation
* Stop injecting the application icon into every consuming target framework while retaining package and assembly branding
* Discover system resolvers without silent public fallback, preserve local forwarding/link-local servers, expose search domains and `ndots`, and apply system search expansion with an explicit opt-in public fallback
* Correct RFC 6763 DNS-SD browsing, RFC 2782 weighted SRV ordering, and bounded RFC 6762 multicast collection across IPv4/IPv6 interfaces
* Harden iterative referrals with closest-zone selection, bailiwick-constrained glue, missing nameserver resolution, and CNAME/DNAME loop limits
* Add a public diagnostic BIND master-file parser with `$ORIGIN`, `$INCLUDE`, `$GENERATE`, owner inheritance, multiline records, and RFC 3597 generic types
* Add UDP socket reuse, explicit UDP/TCP/DoT/DoQ source binding, zero-cost-when-disabled query telemetry, and a controlled DnsClient.NET comparison benchmark
* Document the exact DNSSEC algorithm boundary and the reviewed dependency gates for future optional DNSCrypt and ODoH packages
* Stop guessing TXT record boundaries from SPF/verification content, preserve complete TXT RRs during filtering, route the default Google profile through RFC 8484 wire format, and reject built-in JSON POST profiles that their providers do not publish
* Prevent malformed eleven-field LOC presentation data from reaching a twelfth-field parser read
* Make the advertised `RootServer` profile executable through every shared resolver workflow, preserve root-label DNSKEY lookups, and apply glue against the responding authority's bailiwick
* Reject encrypted/recursive resolver profiles as RFC 2136 update targets instead of silently sending plaintext DNS to their ports, and share TCP source binding with authenticated updates
* Validate RFC 6672 DNAME-synthesized unsigned CNAMEs through their signed DNAME RRset and validate cross-zone iterative alias packets independently
* Correlate mDNS packets by requested owner/type, retain only related DNS-SD records, and cap collected responses to resist unrelated multicast traffic and floods
* Make zone-file includes opt-in, root-confined, and link-safe by default, and turn TTL/`$GENERATE` overflow or hostile expansion into bounded diagnostics
* Keep source/interface/family/fallback selections out of one another's cache entries, continue system search lists after NODATA without skipping projected alias successes, and isolate telemetry subscriber failures
* Atomically claim client resources before asynchronous disposal, construct TCP/update/AXFR sockets for the resolved IPv4/IPv6 family, and enforce DoQ FIN, one-response, and EDNS keepalive rules
* Route the root profile through normal retry, cache, audit, projection, typed-record, PTR, and IDN behavior with an independent iterative-hop setting
* Rename the misleading `ResolveFromRoot(... maxRetries ...)` parameter to `maxHops`, keep `RetryCount` for actual repeated attempts, and retain ordinary RRsets for ANY queries

### Earlier unreleased changes
* Fix custom endpoint docs and add `ClientX(Configuration ...)` constructor
* Improve UDP/Multicast timeout handling to rely on cancellation tokens
* Add tests for TXT record filtering and configuration constructor
* Add shared modern transport capability reporting for DoH3 and DoQ
* Add `doh3@...` and `doq@...` custom endpoint parsing across library, CLI, and PowerShell flows
* Add built-in Quad9 HTTP/3 and QUIC endpoints plus capability-aware diagnostics
* Persist runtime capability hints in saved probe and benchmark resolver score snapshots
* Add opt-in live DoH3 and DoQ verification tests that stay skipped by default
* Add cached DNS server hostname resolution with stale fallback, configurable TTLs, and tests
* Add LRU-style cache trimming, failure backoff options, and resolver deduplication tests

## 0.3.4 - 2024.11.15
### What's Changed
* Further changes to PTR (I'm pretty bad at this), changes default provider from Cloudflare to System by @PrzemyslawKlys in https://github.com/EvotecIT/DnsClientX/pull/14

**Full Changelog**: https://github.com/EvotecIT/DnsClientX/compare/v...v0.3.4

## 0.3.2/0.3.3 - 2024.11.15
### What's Changed
* Few improvements, fix PTR by @PrzemyslawKlys in https://github.com/EvotecIT/DnsClientX/pull/12
* Fix ptr & bump version by @PrzemyslawKlys in https://github.com/EvotecIT/DnsClientX/pull/13

**Full Changelog**: https://github.com/EvotecIT/DnsClientX/compare/v0.3.1...v0.3.2

## 0.3.1 - 2024.10.19

### What's Changed
* Bump System.Text.Json from 8.0.4 to 8.0.5 in /DnsClientX by @dependabot in https://github.com/EvotecIT/DnsClientX/pull/11

**Full Changelog**: https://github.com/EvotecIT/DnsClientX/compare/v0.3.0...v0.3.1

## 0.3.0 - 2024.09.19
- Added IDN conversion (punycode) for domain names
- Added timeout for UDP requests
- Added error handling for UDP requests

## 0.2.2 - 2024.07.21
- Update dll package

## 0.2.1 - 2024.04.27

### What's new
- Updated description of package

**Full Changelog**: https://github.com/EvotecIT/DnsClientX/compare/v0.2.0...v0.2.1

## 0.2.0 - 2024.04.27

### What's Changed
* Add TLSA record improvements & other by @PrzemyslawKlys in https://github.com/EvotecIT/DnsClientX/pull/7
  - Improves TLSA record processing, making sure it's the same output in all DnsProviders
  - Update dependency of System.Text.Json to 8.0.3
  - Other small updates
  - Removes old converting projects that won't be needed

**Full Changelog**: https://github.com/EvotecIT/DnsClientX/compare/v0.1.1...v0.2.0

## 0.1.1 - 2024.04.05
- Fixes packaging for NUGET to display proper readme

## 0.1.0 - 2024.04.05
- Initial release
