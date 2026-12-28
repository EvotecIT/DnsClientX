using System;
using System.Collections.Generic;
using System.Linq;
using System.Management.Automation;
using System.Net;
using System.Threading.Tasks;
using DnsClientX;

namespace DnsClientX.PowerShell {
    /// <summary>
    /// <para type="synopsis">Resolves DNS records (A, AAAA, MX, TXT, …) over UDP, TCP, DoT, DoH, QUIC, or multicast with optional multi-resolver strategies.</para>
    /// <para type="description">Supports single-provider queries, explicit servers with transport selection, multiple providers with FirstSuccess/FastestWins/SequentialFallback/RoundRobin/Random/Hedged, direct resolver endpoints, DNSSEC, EDNS/ECS, concurrency control, and TTL-based response caching.</para>
    /// <para type="description">Specify either Name or Pattern. When no resolver source is specified, the library's default resolver is used. Timeout, retry, response, typed-record, and DNSSEC options apply to every resolver source.</para>
    /// <para type="description">Name accepts pipeline strings or objects with Name, Domain, or DnsName properties. By default each answer is an individual pipeline row. Use FullResponse for complete response objects, TypedRecords for typed values, or TypedRecordMetadata to keep typed values and record metadata together.</para>
    /// <para type="description">Non-success DNS responses produce a warning with the DNS status and available provider diagnostics. FullResponse retains comments and structured extended DNS errors. NoError describes the DNS response code; a filtering resolver can still return a sinkhole address.</para>
    /// </summary>
    /// <example>
    ///  <para>Simple (system default)</para>
    ///  <code>Resolve-Dns -Name "example.com" -Type A</code>
    /// </example>
    /// <example>
    ///  <para>Single provider (classic)</para>
    ///  <code>Resolve-Dns -Name "example.com" -Type A -DnsProvider Cloudflare</code>
    /// </example>
    /// <example>
    ///  <para>Select CleanBrowsing's family filtering profile over DNS-over-HTTPS.</para>
    ///  <code>Resolve-Dns -Name 'example.com' -Type A -DnsProvider CleanBrowsingFamily</code>
    /// </example>
    /// <example>
    ///  <para>Use a personal NextDNS configuration. Replace abc123 with the configuration ID from your NextDNS setup page; the generic NextDNS preset does not select that profile.</para>
    ///  <code>Resolve-Dns -Name 'example.com' -Type A -ResolverEndpoint 'doh@https://dns.nextdns.io/abc123'</code>
    /// </example>
    /// <example>
    ///  <para>FirstSuccess across providers</para>
    ///  <code>Resolve-Dns -Name "example.com" -Type A -DnsProvider Cloudflare,Google -ResolverStrategy FirstSuccess</code>
    /// </example>
    /// <example>
    ///  <para>FastestWins with cache</para>
    ///  <code>Resolve-Dns -Name "example.com" -Type A -DnsProvider Cloudflare,Google -ResolverStrategy FastestWins -FastestCacheMinutes 10 -ResponseCache</code>
    /// </example>
    /// <example>
    ///  <para>RoundRobin with per-endpoint cap</para>
    ///  <code>Resolve-Dns -Name @('a.com','b.com') -Type A -DnsProvider System,Cloudflare,Quad9 -ResolverStrategy RoundRobin -MaxParallelism 16 -PerEndpointMaxInFlight 4</code>
    /// </example>
    /// <example>
    ///  <para>Mixed endpoints (UDP + DoH)</para>
    ///  <code>Resolve-Dns -Name 'example.com' -Type TXT -ResolverEndpoint '1.1.1.1:53','https://dns.google/dns-query' -ResolverStrategy FirstSuccess</code>
    /// </example>
    /// <example>
    ///  <para>Modern endpoints (DoQ + DoH3) through the shared endpoint parser</para>
    ///  <code>Resolve-Dns -Name 'example.com' -Type A -ResolverEndpoint 'doq@dns.quad9.net:853','doh3@https://dns.quad9.net/dns-query' -ResolverStrategy FirstSuccess</code>
    /// </example>
    /// <example>
    ///  <para>Enable TTL-based response cache with bounds</para>
    ///  <code>Resolve-Dns -Name 'example.com' -Type MX -DnsProvider Cloudflare,Google -ResponseCache -MaxCacheTtlSeconds 3600</code>
    /// </example>
    /// <example>
    ///  <para>Query a specific server over DoH with explicit transport settings</para>
    ///  <code>Resolve-Dns -Name 'example.com' -Type A -Server 'dns.google' -RequestFormat DnsOverHttps -Port 443 -UserAgent 'DnsClientX/PowerShell' -HttpVersion 2.0</code>
    /// </example>
    /// <example>
    ///  <para>Send EDNS client subnet and request NSID metadata</para>
    ///  <code>Resolve-Dns -Name 'example.com' -Type A -DnsProvider Quad9ECS -EnableEdns -ClientSubnet '192.0.2.0/24' -RequestNsid -FullResponse</code>
    /// </example>
    /// <example>
    ///  <para>Reuse the recommended resolver from a saved selection snapshot</para>
    ///  <code>Resolve-Dns -Name 'example.com' -Type A -ResolverSelectionPath '.\resolver-score.json'</code>
    /// </example>
    /// <example>
    ///  <para>Resolve names from a pipeline and filter individual answers</para>
    ///  <code>'example.com','example.net' | Resolve-Dns -Type A | Where-Object Type -EQ A</code>
    /// </example>
    /// <example>
    ///  <para>Stream a bounded batch in completion order</para>
    ///  <code>Resolve-Dns -Name 'example.com','example.net' -Type A,AAAA -Stream -CompletionOrder -MaxConcurrency 4</code>
    /// </example>
    /// <example>
    ///  <para>Keep typed payloads together with their owner and TTL</para>
    ///  <code>Resolve-Dns -Name 'example.com' -Type MX -TypedRecordMetadata | Select-Object Name,TTL,Value</code>
    /// </example>
    /// <seealso cref="DnsClientX.PowerShell.AsyncPSCmdlet" />
    [Alias("Resolve-DnsQuery")]
    [Cmdlet(VerbsDiagnostic.Resolve, "Dns", DefaultParameterSetName = "Name")]
    [OutputType(typeof(DnsAnswerMinimal), typeof(DnsResponse), typeof(DnsTypedRecord<object>))]
    public sealed class CmdletResolveDnsQuery : AsyncPSCmdlet {
        /// <summary>
        /// <para type="description">DNS names to query. Accepts pipeline strings and Name, Domain, or DnsName properties.</para>
        /// </summary>
        [Parameter(Mandatory = true, Position = 0, ParameterSetName = "Name", ValueFromPipeline = true, ValueFromPipelineByPropertyName = true)]
        [Parameter(Mandatory = true, Position = 0, ParameterSetName = "NameConfiguration", ValueFromPipeline = true, ValueFromPipelineByPropertyName = true)]
        [Alias("Domain", "DnsName")]
        [ValidateNotNullOrEmpty]
        public string[] Name { get; set; } = Array.Empty<string>();

        /// <summary>
        /// <para type="description">Pattern to expand into multiple DNS queries.</para>
        /// </summary>
        [Parameter(Mandatory = true, Position = 0, ParameterSetName = "Pattern")]
        [Parameter(Mandatory = true, ParameterSetName = "PatternConfiguration")]
        public string? Pattern { get; set; }
        /// <summary><para type="description">Complete resolver configuration, including an optional provider or verified DDR transport.
        /// Its endpoint, security policy and timeout are retained; explicitly specified query options can override query settings.
        /// The caller retains optional provider ownership.</para></summary>
        [Parameter(Mandatory = true, ParameterSetName = "NameConfiguration")]
        [Parameter(Mandatory = true, ParameterSetName = "PatternConfiguration")]
        [ValidateNotNull]
        public Configuration? Configuration { get; set; }

        /// <summary><para type="description">Published provider transport overriding the selected DnsProvider or ResolverDnsProvider defaults, preserving filtering policy.</para></summary>
        [Parameter(ParameterSetName = "Name")]
        [Parameter(ParameterSetName = "Pattern")]
        public DnsRequestFormat? ProviderTransport { get; set; }

        /// <summary>
        /// <para type="description">The type of the record to query for. NXNAME is a denial bitmap signal and cannot be queried directly. If not specified, A record is queried.</para>
        /// </summary>
        [Parameter(Mandatory = false, Position = 1)]
        public DnsRecordType[] Type = [DnsRecordType.A];
        /// <summary>
        /// <para type="description">Predefined provider(s) (DnsEndpoint) for the query.</para>
        /// <para type="description">When a single provider is specified, the classic single-resolver path is used. When multiple providers are specified, the multi-resolver path is used.</para>
        /// <para type="description">If not specified, the default provider System (UDP) is used.</para>
        /// </summary>
        [Parameter(Mandatory = false, ParameterSetName = "Name")]
        [Parameter(Mandatory = false, ParameterSetName = "Pattern")]
        public DnsEndpoint[] DnsProvider { get; set; } = Array.Empty<DnsEndpoint>();

        /// <summary>
        /// <para type="description">How to choose among built-in provider hostnames when a single provider exposes multiple backends.</para>
        /// </summary>
        [Parameter(Mandatory = false, ParameterSetName = "Name")]
        [Parameter(Mandatory = false, ParameterSetName = "Pattern")]
        public DnsSelectionStrategy DnsSelectionStrategy { get; set; } = DnsSelectionStrategy.First;

        /// <summary>
        /// <para type="description">Server to use for the query. If not specified, the default provider System (UDP) is used.</para>
        /// <para type="description">Once a server is specified, the query will be sent to that server.</para>
        /// </summary>
        [Alias("ServerName")]
        [Parameter(Mandatory = false, ParameterSetName = "Name")]
        [Parameter(Mandatory = false, ParameterSetName = "Pattern")]
        [ValidateNotNull]
        public List<string> Server { get; set; } = new List<string>();

        /// <summary>
        /// <para type="description">One or more resolver endpoints in string format. Accepted: "1.1.1.1:53", "[2606:4700:4700::1111]:53", "dns.google:53", DoH URLs like "https://dns.google/dns-query", and transport-prefixed values such as "doq@dns.quad9.net:853" or "doh3@https://dns.quad9.net/dns-query".</para>
        /// </summary>
        [Parameter(Mandatory = false, ParameterSetName = "Name")]
        [Parameter(Mandatory = false, ParameterSetName = "Pattern")]
        public string[] ResolverEndpoint { get; set; } = Array.Empty<string>();

        /// <summary>
        /// <para type="description">One or more files containing resolver endpoints for the multi-resolver. Blank lines and full-line comments are ignored.</para>
        /// </summary>
        [Parameter(Mandatory = false, ParameterSetName = "Name")]
        [Parameter(Mandatory = false, ParameterSetName = "Pattern")]
        public string[] ResolverEndpointFile { get; set; } = Array.Empty<string>();

        /// <summary>
        /// <para type="description">One or more HTTP or HTTPS URLs exposing resolver endpoints for the multi-resolver.</para>
        /// </summary>
        [Parameter(Mandatory = false, ParameterSetName = "Name")]
        [Parameter(Mandatory = false, ParameterSetName = "Pattern")]
        public string[] ResolverEndpointUrl { get; set; } = Array.Empty<string>();

        /// <summary>
        /// <para type="description">One or more predefined providers (DnsEndpoint enum) to expand into endpoints for the multi-resolver.</para>
        /// <para type="description">This enables strategy control (FirstSuccess/FastestWins/SequentialFallback/RoundRobin/Random/Hedged) and other multi-resolver options.</para>
        /// </summary>
        [Alias("DnsProviders")]
        [Parameter(Mandatory = false, ParameterSetName = "Name")]
        [Parameter(Mandatory = false, ParameterSetName = "Pattern")]
        [ValidateNotNullOrEmpty]
        public DnsEndpoint[] ResolverDnsProvider { get; set; } = Array.Empty<DnsEndpoint>();

        /// <summary>
        /// <para type="description">Path to a saved resolver score snapshot whose recommended resolver should be reused for the query.</para>
        /// </summary>
        [Parameter(Mandatory = false, ParameterSetName = "Name")]
        [Parameter(Mandatory = false, ParameterSetName = "Pattern")]
        [ValidateNotNullOrEmpty]
        public string ResolverSelectionPath { get; set; } = string.Empty;

        /// <summary>
        /// <para type="description">Multi-resolver strategy to use when multiple endpoints are provided.</para>
        /// </summary>
        [Parameter(Mandatory = false, ParameterSetName = "Name")]
        [Parameter(Mandatory = false, ParameterSetName = "Pattern")]
        public MultiResolverStrategy ResolverStrategy { get; set; } = MultiResolverStrategy.FirstSuccess;

        /// <summary>
        /// <para type="description">Limits concurrent queries across endpoints. Defaults to 4.</para>
        /// </summary>
        [Parameter(Mandatory = false, ParameterSetName = "Name")]
        [Parameter(Mandatory = false, ParameterSetName = "Pattern")]
        public int MaxParallelism { get; set; } = 4;

        /// <summary>
        /// <para type="description">Respect endpoint-level timeouts if present. When not set, the cmdlet's -TimeOut value is used.</para>
        /// </summary>
        [Parameter(Mandatory = false, ParameterSetName = "Name")]
        [Parameter(Mandatory = false, ParameterSetName = "Pattern")]
        public SwitchParameter RespectEndpointTimeout { get; set; }

        /// <summary>
        /// <para type="description">Cache duration in minutes for FastestWins strategy.</para>
        /// </summary>
        [Parameter(Mandatory = false, ParameterSetName = "Name")]
        [Parameter(Mandatory = false, ParameterSetName = "Pattern")]
        public int FastestCacheMinutes { get; set; } = 5;

        /// <summary>
        /// <para type="description">Limits concurrent queries per endpoint when using the multi-resolver. Set to a positive value to cap in-flight queries per endpoint; 0 disables the cap.</para>
        /// </summary>
        [Parameter(Mandatory = false, ParameterSetName = "Name")]
        [Parameter(Mandatory = false, ParameterSetName = "Pattern")]
        public int PerEndpointMaxInFlight { get; set; } = 0;

        /// <summary>
        /// <para type="description">Enables TTL-based response caching for any resolver source. Disabled by default.</para>
        /// </summary>
        [Parameter(Mandatory = false)]
        public SwitchParameter ResponseCache { get; set; }

        /// <summary>
        /// <para type="description">Maximal TTL allowed for cached entries (seconds). 0 leaves library default.</para>
        /// </summary>
        [Parameter(Mandatory = false)]
        public int MaxCacheTtlSeconds { get; set; } = 0;

        /// <summary>
        /// <para type="description">If specified, all servers listed in <see cref="Server"/> are queried sequentially and the responses are aggregated in server order.</para>
        /// <para type="description">When not specified, only the first server is queried for faster results.</para>
        /// </summary>
        [Parameter(Mandatory = false, ParameterSetName = "Name")]
        [Parameter(Mandatory = false, ParameterSetName = "Pattern")]
        public SwitchParameter AllServers;

        /// <summary>
        /// <para type="description">If specified, each name that a server could not resolve is asked again from the next server.</para>
        /// <para type="description">It stops when every name has a <c>DnsResponseCode.NoError</c> response. Failed responses are returned too.</para>
        /// </summary>
        [Parameter(Mandatory = false, ParameterSetName = "Name")]
        [Parameter(Mandatory = false, ParameterSetName = "Pattern")]
        public SwitchParameter Fallback;

        /// <summary>
        /// <para type="description">If specified, the order of servers defined in <see cref="Server"/> is randomized before querying.</para>
        /// </summary>
        [Parameter(Mandatory = false, ParameterSetName = "Name")]
        [Parameter(Mandatory = false, ParameterSetName = "Pattern")]
        public SwitchParameter RandomServer;
        /// <summary>
        /// <para type="description">Provides full response objects. If not specified, answers are enumerated as individual pipeline rows.</para>
        /// <para type="description">If specified, the full response is provided (answer, authority, and additional sections).</para>
        /// </summary>
        [Parameter(Mandatory = false)]
        public SwitchParameter FullResponse;

        /// <summary><para type="description">Emit each response when its turn is available in record type order, then name order. MaxConcurrency bounds active queries without collecting the entire batch.</para></summary>
        [Parameter]
        public SwitchParameter Stream { get; set; }

        /// <summary><para type="description">With Stream, emit responses in completion order. Omit this switch to preserve record type order, then name order.</para></summary>
        [Parameter]
        public SwitchParameter CompletionOrder { get; set; }

        /// <summary>
        /// <para type="description">When set, attempts to parse answers into typed record objects.</para>
        /// </summary>
        [Parameter(Mandatory = false)]
        public SwitchParameter TypedRecords;

        /// <summary><para type="description">Return typed answer values together with their owner, TTL, class and original record. This implies TypedRecords; FullResponse takes precedence.</para></summary>
        [Parameter]
        public SwitchParameter TypedRecordMetadata { get; set; }

        /// <summary>
        /// Gets or sets a value indicating whether TXT records should be
        /// parsed into specialized types (DMARC, SPF, etc.) when <see cref="TypedRecords"/> is
        /// specified. When false, returns simple TXT records.
        /// </summary>
        [Parameter(Mandatory = false)]
        public SwitchParameter ParseTypedTxtRecords;

        /// <summary>
        /// <para type="description">Specifies the timeout for the DNS query, in milliseconds. If the DNS server does not respond within this time, the query will fail. Default is 2000 ms (2 seconds) as defined by <see cref="DnsClientX.Configuration.DefaultTimeout"/>. Increase this value for slow networks or unreliable servers.</para>
        /// </summary>
        [Parameter(Mandatory = false)]
        public int TimeOut = DnsClientX.Configuration.DefaultTimeout;

        /// <summary>
        /// <para type="description">Number of retry attempts on transient errors.</para>
        /// </summary>
        [Parameter(Mandatory = false)]
        public int RetryCount = 3;

        /// <summary>
        /// <para type="description">Delay between retry attempts in milliseconds.</para>
        /// </summary>
        [Parameter(Mandatory = false)]
        public int RetryDelayMs = 200;

        /// <summary>
        /// <para type="description">Request DNSSEC data (sets the DO bit).</para>
        /// </summary>
        [Parameter(Mandatory = false)]
        public SwitchParameter RequestDnsSec;

        /// <summary>
        /// <para type="description">Validate DNSSEC signatures. Implies requesting DNSSEC data.</para>
        /// </summary>
        [Parameter(Mandatory = false)]
        public SwitchParameter ValidateDnsSec;

        /// <summary><para type="description">Local optional DNSSEC provider DLL path, with its dependencies beside it. Enables additional signature algorithms when ValidateDnsSec is selected.</para></summary>
        [Parameter]
        public string? DnsSecVerifierPath { get; set; }

        /// <summary><para type="description">Optional typed signature verifier for DNSSEC algorithms supplied by an installed provider.
        /// Specify this object or DnsSecVerifierPath. The verifier remains caller-owned.</para></summary>
        [Parameter]
        public IDnsSecSignatureVerifier? DnsSecSignatureVerifier { get; set; }

        /// <summary><para type="description">Explicit private-zone DNSSEC trust anchors. These replace configured anchors only when supplied.</para></summary>
        [Parameter]
        [ValidateNotNull]
        public DnsSecZoneTrustAnchor[]? DnsSecTrustAnchors { get; set; }

        /// <summary>
        /// <para type="description">Enables EDNS on outgoing queries.</para>
        /// </summary>
        [Parameter(Mandatory = false)]
        public SwitchParameter EnableEdns;

        /// <summary>
        /// <para type="description">Sets the EDNS UDP buffer size. When specified, EDNS is enabled automatically.</para>
        /// </summary>
        [Parameter(Mandatory = false)]
        public int EdnsBufferSize { get; set; }

        /// <summary>
        /// <para type="description">Sets the EDNS Client Subnet (ECS) in CIDR notation, for example 192.0.2.0/24.</para>
        /// </summary>
        [Parameter(Mandatory = false)]
        public string? ClientSubnet { get; set; }

        /// <summary>
        /// <para type="description">Sets the CD (checking disabled) bit on outgoing queries.</para>
        /// </summary>
        [Parameter(Mandatory = false)]
        public SwitchParameter CheckingDisabled;

        /// <summary>
        /// <para type="description">Requests the NSID EDNS option so compatible servers may include resolver identity metadata in the response.</para>
        /// </summary>
        [Parameter(Mandatory = false)]
        public SwitchParameter RequestNsid;

        /// <summary>
        /// <para type="description">Resolves endpoint hostnames through an IP-literal UDP/TCP endpoint, such as udp@1.1.1.1:53. Failures do not fall back to system DNS.</para>
        /// </summary>
        [Parameter(Mandatory = false)]
        public string? BootstrapResolver { get; set; }

        /// <summary>
        /// <para type="description">Explicit request format for the -Server path, such as DnsOverUDP, DnsOverTCP, DnsOverTLS, or DnsOverHttps.</para>
        /// </summary>
        [Parameter(Mandatory = false, ParameterSetName = "Name")]
        [Parameter(Mandatory = false, ParameterSetName = "Pattern")]
        public DnsRequestFormat RequestFormat { get; set; } = DnsRequestFormat.DnsOverUDP;

        /// <summary>
        /// <para type="description">Optional port override for the -Server path. If omitted, the selected request format decides the default port.</para>
        /// </summary>
        [Parameter(Mandatory = false, ParameterSetName = "Name")]
        [Parameter(Mandatory = false, ParameterSetName = "Pattern")]
        public int Port { get; set; }

        /// <summary>
        /// <para type="description">Optional User-Agent header for HTTP-based transports.</para>
        /// </summary>
        [Parameter(Mandatory = false, ParameterSetName = "Name")]
        [Parameter(Mandatory = false, ParameterSetName = "Pattern")]
        public string? UserAgent { get; set; }

        /// <summary>
        /// <para type="description">Optional preferred HTTP protocol version, for example 2.0 or 3.0.</para>
        /// </summary>
        [Parameter(Mandatory = false, ParameterSetName = "Name")]
        [Parameter(Mandatory = false, ParameterSetName = "Pattern")]
        public Version? HttpVersion { get; set; }

        /// <summary>
        /// <para type="description">Ignore TLS certificate validation errors.</para>
        /// </summary>
        [Parameter(Mandatory = false, ParameterSetName = "Name")]
        [Parameter(Mandatory = false, ParameterSetName = "Pattern")]
        public SwitchParameter IgnoreCertificateErrors { get; set; }

        /// <summary>
        /// <para type="description">Controls whether UDP queries may fall back to TCP when truncated.</para>
        /// </summary>
        [Parameter(Mandatory = false, ParameterSetName = "Name")]
        [Parameter(Mandatory = false, ParameterSetName = "Pattern")]
        public bool UseTcpFallback { get; set; } = true;

        /// <summary>
        /// <para type="description">Optional web proxy URI for HTTP-based transports.</para>
        /// </summary>
        [Parameter(Mandatory = false, ParameterSetName = "Name")]
        [Parameter(Mandatory = false, ParameterSetName = "Pattern")]
        public Uri? ProxyUri { get; set; }

        /// <summary>
        /// <para type="description">Maximum HTTP connections allowed per server. When 0, the library default is used.</para>
        /// </summary>
        [Parameter(Mandatory = false, ParameterSetName = "Name")]
        [Parameter(Mandatory = false, ParameterSetName = "Pattern")]
        public int MaxConnectionsPerServer { get; set; }

        /// <summary>
        /// <para type="description">Optional cap on client-side query concurrency for single-resolver operations. When 0, a supplied Configuration retains its limit; otherwise the library default is used.</para>
        /// </summary>
        [Parameter(Mandatory = false)]
        public int MaxConcurrency { get; set; }

        private void WriteResponse(DnsResponse record) {
            if (FullResponse.IsPresent) {
                WriteObject(record);
            } else if (TypedRecordMetadata.IsPresent) {
                foreach (DnsTypedRecord<object> answer in record.GetTypedAnswers<object>(ParseTypedTxtRecords.IsPresent)) {
                    PSObject output = PSObject.AsPSObject(answer);
                    output.TypeNames.Insert(0, "DnsClientX.TypedRecord");
                    WriteObject(output);
                }
            } else if (TypedRecords.IsPresent && record.TypedAnswers != null) {
                WriteObject(record.TypedAnswers, true);
            } else {
                WriteObject(record.AnswersMinimal, true);
            }
        }

        private ResolveDnsRequest CreateRequest() {
            return new ResolveDnsRequest {
                Names = Name,
                Configuration = Configuration,
                ConfigurationTimeoutMilliseconds = Configuration != null && MyInvocation.BoundParameters.ContainsKey(nameof(TimeOut)) ? TimeOut : (int?)null,
                Pattern = Pattern,
                RecordTypes = Type,
                DnsProviders = DnsProvider ?? Array.Empty<DnsEndpoint>(),
                ProviderRequestFormat = ProviderTransport,
                DnsSelectionStrategy = DnsSelectionStrategy,
                Servers = Server?.ToArray() ?? Array.Empty<string>(),
                ResolverEndpoints = ResolverEndpoint ?? Array.Empty<string>(),
                ResolverEndpointFiles = ResolverEndpointFile ?? Array.Empty<string>(),
                ResolverEndpointUrls = ResolverEndpointUrl ?? Array.Empty<string>(),
                ResolverDnsProviders = ResolverDnsProvider ?? Array.Empty<DnsEndpoint>(),
                ResolverSelectionPath = ResolverSelectionPath,
                ResolverStrategy = ResolverStrategy,
                MaxParallelism = MaxParallelism,
                RespectEndpointTimeout = RespectEndpointTimeout.IsPresent,
                FastestCacheMinutes = FastestCacheMinutes,
                PerEndpointMaxInFlight = PerEndpointMaxInFlight,
                ResponseCache = ResponseCache.IsPresent,
                MaxCacheTtlSeconds = MaxCacheTtlSeconds,
                AllServers = AllServers.IsPresent,
                Fallback = Fallback.IsPresent,
                RandomServer = RandomServer.IsPresent,
                TimeOutMilliseconds = TimeOut,
                RetryCount = RetryCount,
                RetryDelayMs = RetryDelayMs,
                RequestDnsSec = RequestDnsSec.IsPresent || ValidateDnsSec.IsPresent,
                ValidateDnsSec = ValidateDnsSec.IsPresent,
                DnsSecSignatureVerifier = DnsSecSignatureVerifier ?? DnsSecProviderPath.Load(this, DnsSecVerifierPath),
                DnsSecTrustAnchors = DnsSecTrustAnchors,
                TypedRecords = TypedRecords.IsPresent || TypedRecordMetadata.IsPresent,
                ParseTypedTxtRecords = ParseTypedTxtRecords.IsPresent,
                EnableEdns = EnableEdns.IsPresent,
                EdnsBufferSize = EdnsBufferSize,
                ClientSubnet = ClientSubnet,
                CheckingDisabled = CheckingDisabled.IsPresent,
                RequestNsid = RequestNsid.IsPresent,
                BootstrapResolver = string.IsNullOrWhiteSpace(BootstrapResolver) ? null : EndpointParser.ParseBootstrap(BootstrapResolver!),
                RequestFormat = RequestFormat,
                Port = Port,
                UserAgent = UserAgent,
                HttpVersion = HttpVersion,
                IgnoreCertificateErrors = IgnoreCertificateErrors.IsPresent,
                UseTcpFallback = UseTcpFallback,
                ProxyUri = ProxyUri,
                MaxConnectionsPerServer = MaxConnectionsPerServer,
                MaxConcurrency = MaxConcurrency
            };
        }

        private void ValidateResolverInputs() {
            var bound = MyInvocation.BoundParameters;
            if (bound.ContainsKey(nameof(DnsSecSignatureVerifier)) && bound.ContainsKey(nameof(DnsSecVerifierPath))) {
                throw new PSArgumentException("Specify either DnsSecSignatureVerifier or DnsSecVerifierPath.");
            }
            bool hasEndpointParameters = bound.ContainsKey(nameof(ResolverEndpoint)) ||
                bound.ContainsKey(nameof(ResolverEndpointFile)) || bound.ContainsKey(nameof(ResolverEndpointUrl));
            bool hasInlineEndpoints = ResolverEndpoint is { Length: > 0 };
            bool hasFiles = ResolverEndpointFile is { Length: > 0 };
            bool hasUrls = ResolverEndpointUrl is { Length: > 0 };

            if (hasEndpointParameters && !hasInlineEndpoints && !hasFiles && !hasUrls) {
                throw new PSArgumentException(
                    "At least one resolver endpoint, resolver endpoint file, or resolver endpoint URL must be specified.",
                    nameof(ResolverEndpoint));
            }

            bool hasProviderOrEndpoint = bound.ContainsKey(nameof(DnsProvider)) || hasEndpointParameters ||
                bound.ContainsKey(nameof(ResolverDnsProvider)) || bound.ContainsKey(nameof(ResolverSelectionPath));
            if (hasProviderOrEndpoint && new[] {
                    nameof(AllServers), nameof(Fallback), nameof(RandomServer), nameof(RequestFormat), nameof(Port)
                }.Any(bound.ContainsKey)) {
                throw new PSArgumentException("Server transport and server selection options cannot be combined with another resolver source.");
            }

            bool hasMultiResolverSource = (bound.ContainsKey(nameof(DnsProvider)) && DnsProvider is { Length: > 1 }) || hasEndpointParameters ||
                bound.ContainsKey(nameof(ResolverDnsProvider));
            if ((!hasMultiResolverSource || bound.ContainsKey(nameof(Server)) || bound.ContainsKey(nameof(ResolverSelectionPath))) && new[] {
                    nameof(ResolverStrategy), nameof(MaxParallelism), nameof(RespectEndpointTimeout), nameof(FastestCacheMinutes),
                    nameof(PerEndpointMaxInFlight)
                }.Any(bound.ContainsKey)) {
                throw new PSArgumentException("Multi-resolver options require multiple DnsProvider values, ResolverEndpoint, or ResolverDnsProvider.");
            }
        }

        private void LogResponse(DnsResponse record) {
            string names = string.Join(", ", record.Questions.Select(q => q.OriginalName ?? q.Name));
            string types = string.Join(", ", record.Questions.Select(q => q.Type).Distinct());
            string source = record.Questions.Length > 0 ? record.Questions[0].HostName ?? string.Empty : string.Empty;

            // The records are still returned, so a failed validation must not look like an ordinary success.
            bool unauthenticated = record.DnsSecValidationStatus == DnsSecValidationStatus.Bogus
                || record.DnsSecValidationStatus == DnsSecValidationStatus.Indeterminate;
            if (record.Status == DnsResponseCode.NoError && !unauthenticated) {
                WriteVerbose($"Query successful for {names} with type {types}, {source} (retries {record.RetryCount})");
            } else {
                string[] diagnostics = DnsResponseTextFormatter.BuildDiagnosticLines(record);
                string detail = diagnostics.Length == 0 ? string.Empty : ": " + string.Join("; ", diagnostics);
                WriteWarning($"Query returned {record.Status} for {names} with type {types}, {source}{detail}");
            }
        }

        /// <inheritdoc />
        protected override async Task ProcessRecordAsync() {
            ValidateResolverInputs();
            if (CompletionOrder.IsPresent && !Stream.IsPresent) {
                throw new PSArgumentException("CompletionOrder requires Stream.");
            }
            ResolveDnsRequest request;
            try {
                request = CreateRequest();
            } catch (Exception ex) {
                WriteError(new ErrorRecord(ex, "ResolveDnsInvalidInput", ErrorCategory.InvalidArgument, this));
                return;
            }

            try {
                if (Stream.IsPresent) {
                    await foreach (DnsResponse record in ClientX.QueryDnsStreaming(request, !CompletionOrder.IsPresent, CancelToken).ConfigureAwait(false)) {
                        LogResponse(record);
                        WriteResponse(record);
                    }
                } else {
                    var result = await ClientX.QueryDns(request, CancelToken).ConfigureAwait(false);
                    foreach (var record in result) {
                        LogResponse(record);
                        WriteResponse(record);
                    }
                }
            } catch (Exception ex) when (ex is ArgumentException || ex is InvalidOperationException) {
                WriteError(new ErrorRecord(ex, "ResolveDnsInvalidInput", ErrorCategory.InvalidArgument, request));
            }
        }
    }
}
