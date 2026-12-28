using System.Collections.Generic;
using System;
using System.Linq;
using System.Net;
using System.Net.Sockets;
using System.Text.Json;
using System.Text.Json.Serialization;

namespace DnsClientX {
    /// <summary>
    /// Represents a DNS message returned by a resolver.
    /// The structure mirrors the response format described in
    /// <a href="https://www.rfc-editor.org/rfc/rfc1035">RFC 1035</a>.
    /// </summary>
    /// <remarks>
    /// Instances are produced by <see cref="ClientX"/> when a query completes.
    /// </remarks>
    public partial class DnsResponse {
        /// <summary>
        /// Gets the transaction identifier from a DNS wire response.
        /// </summary>
        [JsonIgnore]
        public ushort TransactionId { get; internal set; }

        /// <summary>
        /// Gets whether the DNS QR flag identifies this packet as a response.
        /// </summary>
        [JsonIgnore]
        public bool IsResponse { get; internal set; }

        /// <summary>
        /// Gets the DNS operation code from the response header.
        /// </summary>
        [JsonIgnore]
        public int OperationCode { get; internal set; }

        /// <summary>
        /// The status code of the DNS response.
        /// </summary>
        [JsonPropertyName("Status")]
        public DnsResponseCode Status {
            get => _status;
            set {
                _status = value;
                HasStatus = true;
            }
        }

        private DnsResponseCode _status;

        [JsonIgnore]
        internal bool HasStatus { get; private set; }

        [JsonIgnore]
        internal DnsResponseCode? ReceivedResponseCode { get; set; }

        /// <summary>
        /// Number of retry attempts performed before receiving this response.
        /// </summary>
        [JsonIgnore]
        public int RetryCount { get; internal set; }

        /// <summary>Gets whether this caller used the network, the response cache, or an identical in-flight query.</summary>
        [JsonPropertyName("response_source")]
        public DnsResponseSource ResponseSource { get; internal set; } = DnsResponseSource.Network;

        /// <summary>Gets whether the response was served from the response cache, also when it has expired.</summary>
        [JsonIgnore]
        public bool ServedFromCache => ResponseSource is DnsResponseSource.Cache or DnsResponseSource.StaleCache;

        /// <summary>Where an expired answer may be found when every attempt fails.</summary>
        internal string? StaleCacheKey { get; set; }

        /// <summary>
        /// Indicates whether the response was truncated. This can occur if the response is larger than the maximum size allowed by the transmission channel.
        /// This is typically false for DNS over HTTPS, as most providers support the maximum response size.
        /// </summary>
        [JsonPropertyName("TC")]
        public bool IsTruncated { get; set; }

        /// <summary>
        /// Indicates whether the responding server is authoritative for the answer.
        /// </summary>
        [JsonPropertyName("AA")]
        public bool IsAuthoritativeAnswer { get; set; }

        /// <summary>
        /// Convenience mirror of <see cref="IsTruncated"/>.
        /// </summary>
        [JsonIgnore]
        public bool Truncated => IsTruncated;

        /// <summary>
        /// Indicates whether recursion was requested in the query. This is typically true for DNS over HTTPS.
        /// </summary>
        [JsonPropertyName("RD")]
        public bool IsRecursionDesired { get; set; }

        /// <summary>
        /// Indicates whether recursion is available on the DNS server. This is typically true for DNS over HTTPS.
        /// </summary>
        [JsonPropertyName("RA")]
        public bool IsRecursionAvailable { get; set; }

        /// <summary>
        /// Indicates whether the DNS server believes the response is authentic and has been validated by DNSSEC.
        /// </summary>
        [JsonPropertyName("AD")]
        public bool AuthenticData { get; set; }

        /// <summary>
        /// Indicates whether a security-aware resolver should disable DNSSEC signature validation.
        /// </summary>
        [JsonPropertyName("CD")]
        public bool CheckingDisabled { get; set; }

        /// <summary>
        /// Gets the outcome of local DNSSEC validation. This is independent of the resolver-provided AD flag.
        /// </summary>
        [JsonPropertyName("dnssec_validation_status")]
        public DnsSecValidationStatus DnsSecValidationStatus { get; internal set; }

        /// <summary>
        /// Gets a concise explanation of the local DNSSEC validation outcome.
        /// </summary>
        [JsonPropertyName("dnssec_validation_message")]
        public string DnsSecValidationMessage { get; internal set; } = string.Empty;

        /// <summary>Gets material lookups observed during local recursive-resolver validation.</summary>
        public DnsSecValidationDependency[] DnsSecValidationDependencies { get; internal set; } = Array.Empty<DnsSecValidationDependency>();

        /// <summary>Bounds cached validation by the lifetime of every authenticated dependency.</summary>
        [JsonIgnore]
        internal DateTimeOffset? DnsSecValidationExpiresUtc { get; set; }

        /// <summary>Receipt time for aging retained wire responses during iterative validation.</summary>
        [JsonIgnore]
        internal DateTimeOffset? ReceivedAtUtc { get; set; }

        /// <summary>
        /// Gets whether DNSSEC validation was attempted locally rather than inferred from the resolver's AD flag.
        /// </summary>
        [JsonPropertyName("dnssec_validation_attempted")]
        public bool DnsSecValidationAttempted => DnsSecValidationStatus != DnsSecValidationStatus.NotRequested;

        /// <summary>
        /// Gets whether local validation proved a secure chain to a configured trust anchor.
        /// </summary>
        [JsonPropertyName("dnssec_validated_locally")]
        public bool DnsSecValidatedLocally => DnsSecValidationStatus == DnsSecValidationStatus.Secure;

        /// <summary>Gets whether local validation authenticated an RFC 9824 NXNAME denial proof.</summary>
        [JsonPropertyName("dnssec_compact_denial")]
        public bool DnsSecCompactDenial { get; internal set; }

        /// <summary>Gets the response code with authenticated compact name errors represented as NXDOMAIN.</summary>
        /// <remarks><see cref="Status"/> retains the server's response code. Unvalidated NXNAME data does not change this value.</remarks>
        [JsonPropertyName("effective_status")]
        public DnsResponseCode EffectiveStatus => DnsSecValidatedLocally && DnsSecCompactDenial ? DnsResponseCode.NXDomain : Status;

        /// <summary>
        /// The questions that were asked in the DNS query. Some providers do
        /// not return the question section in their response. In those cases
        /// this property will be <c>null</c>.
        /// </summary>
        [JsonPropertyName("Question")]
        public DnsQuestion[] Questions { get; set; } = Array.Empty<DnsQuestion>();

        /// <summary>
        /// The answers provided by the DNS server.
        /// </summary>
        [JsonPropertyName("Answer")]
        public DnsAnswer[] Answers { get; set; } = Array.Empty<DnsAnswer>();

        /// <summary>
        /// Remembers whether the complete, unprojected answer contained the requested RRset.
        /// This keeps system search-list decisions correct after alias records are hidden from
        /// the caller-facing answer projection.
        /// </summary>
        [JsonIgnore]
        public bool RequestedAnswerPresent { get; internal set; }

        /// <summary>Whether iterative resolution gave up because it reached its query or time limit.</summary>
        internal bool ResolutionLimitReached { get; set; }

        /// <summary>
        /// Minimum TTL across <see cref="Answers"/> (seconds).
        /// </summary>
        [JsonIgnore]
        public int? TtlMin { get; internal set; }

        /// <summary>
        /// Average TTL across <see cref="Answers"/> (seconds).
        /// </summary>
        [JsonIgnore]
        public double? TtlAvg { get; internal set; }

        /// <summary>
        /// When typed parsing is enabled, contains typed representations of <see cref="Answers"/>.
        /// </summary>
        [JsonIgnore]
        public object[]? TypedAnswers { get; internal set; }

        /// <summary>Gets typed Authority records when typed parsing is enabled.</summary>
        [JsonIgnore]
        public object[]? TypedAuthorities { get; internal set; }

        /// <summary>Gets typed Additional records when typed parsing is enabled.</summary>
        [JsonIgnore]
        public object[]? TypedAdditional { get; internal set; }

        /// <summary>Gets an independent copy of the complete original wire message, or null for JSON-only responses.</summary>
        /// <remarks>The message retains all received sections, including records omitted by an answer projection. When the
        /// UDP query used random letter case, the queried name is spelled as it was requested.</remarks>
        [JsonIgnore]
        public byte[]? RawWireMessage => WireMessage == null || WireMessage.Length == 0 ? null : (byte[])WireMessage.Clone();

        /// <summary>
        /// Gets the answers in their minimal form.
        /// </summary>
        [JsonIgnore]
        private DnsAnswerMinimal[] _answersMinimal = Array.Empty<DnsAnswerMinimal>();

        /// <summary>
        /// Address of the DNS server that returned this response.
        /// </summary>
        [JsonIgnore]
        public string? ServerAddress { get; private set; }

        /// <summary>
        /// Transport used to obtain this response.
        /// </summary>
        [JsonIgnore]
        public Transport UsedTransport { get; internal set; }

        /// <summary>Gets endpoint hostname resolution provenance when available.</summary>
        [JsonPropertyName("server_resolution")]
        public DnsServerResolutionInfo? ServerResolution { get; internal set; }

        /// <summary>
        /// Endpoint used to obtain this response.
        /// </summary>
        [JsonIgnore]
        public DnsResolverEndpoint? UsedEndpoint { get; internal set; }

        /// <summary>Gets the Windows NRPT rule applied to this response, when a system endpoint matched one.</summary>
        [JsonIgnore]
        public SystemDnsPolicyMatch? AppliedSystemDnsPolicy { get; internal set; }

        /// <summary>Gets the number of delegation-discovery queries protected by RFC 9156 QNAME minimization.</summary>
        [JsonIgnore]
        public int QNameMinimizedQueryCount { get; internal set; }

        /// <summary>
        /// Gets the number of times iterative resolution had to reveal the complete question early
        /// because a server did not return a usable referral for a minimized question.
        /// </summary>
        [JsonIgnore]
        public int QNameMinimizationFallbackCount { get; internal set; }

        /// <summary>
        /// Measured round-trip time for the query.
        /// </summary>
        [JsonIgnore]
        public TimeSpan RoundTripTime { get; internal set; }

        /// <summary>
        /// Duration of the primary transport execution, including connection and transport-level
        /// address setup, but excluding HTTP bootstrap preparation and subsequent DNSSEC validation.
        /// Null when no individual exchange was measured (including root iteration and cache hits).
        /// </summary>
        [JsonIgnore]
        public TimeSpan? TransportElapsed { get; internal set; }

        /// <summary>
        /// Normalized error code for failures.
        /// </summary>
        [JsonIgnore]
        public DnsQueryErrorCode ErrorCode { get; internal set; }

        /// <summary>
        /// Captured exception for failures (if available).
        /// </summary>
        [JsonIgnore]
        public Exception? Exception { get; internal set; }

        /// <summary>
        /// Gets the answers in their minimal form.
        /// </summary>
        [JsonIgnore]
        public DnsAnswerMinimal[] AnswersMinimal => _answersMinimal;

        /// <summary>
        /// The authority records provided by the DNS server.
        /// </summary>
        [JsonPropertyName("Authority")]
        public DnsAnswer[] Authorities { get; set; } = Array.Empty<DnsAnswer>();

        /// <summary>
        /// Any additional records provided by the DNS server.
        /// </summary>
        [JsonPropertyName("Additional")]
        public DnsAnswer[] Additional { get; set; } = Array.Empty<DnsAnswer>();

        /// <summary>
        /// An error message, if there was an issue with the DNS query. This is typically included when the HTTP status code is 400 (Bad Request).
        /// </summary>
        [JsonPropertyName("error")]
        public string Error { get; set; } = string.Empty;

        /// <summary>
        /// An extended DNS error code message. For more information, see the <a href="https://developers.cloudflare.com/1.1.1.1/infrastructure/extended-dns-error-codes/">Cloudflare documentation</a>.
        /// </summary>
        [JsonIgnore]
        public string Comments { get; set; } = string.Empty;

        /// <summary>
        /// Extended DNS error information provided by the DNS server.
        /// JSON deserialization also recognizes EDE(code): text comments when no structured errors were supplied.
        /// </summary>
        [JsonPropertyName("extended_dns_errors")]
        public ExtendedDnsError[] ExtendedDnsErrors { get; set; } = Array.Empty<ExtendedDnsError>();

        /// <summary>
        /// Gets the extended DNS error information in a simplified form.
        /// </summary>
        [JsonIgnore]
        public ExtendedDnsErrorInfo[] ExtendedDnsErrorInfo =>
            ExtendedDnsErrors == null
                ? Array.Empty<ExtendedDnsErrorInfo>()
                : ExtendedDnsErrors
                    .Select(e => new ExtendedDnsErrorInfo { Code = e.InfoCode, Text = e.ExtraText })
                    .ToArray();


        /// <summary>
        /// The client subnet information that the DNS server used to generate the response.
        /// </summary>
        [JsonPropertyName("edns_client_subnet")]
        public string EdnsClientSubnet { get; set; } = string.Empty;

        /// <summary>
        /// Gets the UDP payload size advertised by the response OPT record, when present.
        /// </summary>
        [JsonIgnore]
        public int? EdnsUdpPayloadSize { get; internal set; }

        /// <summary>
        /// Gets the EDNS version returned by the server, when present.
        /// </summary>
        [JsonIgnore]
        public byte? EdnsVersion { get; internal set; }

        /// <summary>
        /// Gets whether the response OPT record has the DNSSEC OK flag set.
        /// </summary>
        [JsonIgnore]
        public bool EdnsDnsSecOk { get; internal set; }

        /// <summary>Gets whether the response OPT record advertises RFC 9824 compact answers.</summary>
        [JsonIgnore]
        public bool EdnsCompactAnswersOk { get; internal set; }

        /// <summary>
        /// Gets the raw EDNS NSID option returned by the server.
        /// </summary>
        [JsonIgnore]
        public byte[] EdnsNsid { get; internal set; } = Array.Empty<byte>();

        /// <summary>Gets NSID as lossless hexadecimal text, or an empty string when absent.</summary>
        [JsonPropertyName("edns_nsid_hex")]
        public string EdnsNsidHex => BitConverter.ToString(EdnsNsid ?? Array.Empty<byte>()).Replace("-", string.Empty);

        /// <summary>Gets NSID text only when every octet is printable ASCII; otherwise returns null.</summary>
        [JsonPropertyName("edns_nsid_text")]
        public string? EdnsNsidText => EdnsNsid != null && EdnsNsid.Length > 0 && Array.TrueForAll(EdnsNsid, value => value >= 0x20 && value <= 0x7e)
            ? System.Text.Encoding.ASCII.GetString(EdnsNsid) : null;

        /// <summary>
        /// Gets the raw EDNS Cookie option returned by the server.
        /// </summary>
        [JsonIgnore]
        public byte[] EdnsCookie { get; internal set; } = Array.Empty<byte>();

        [JsonIgnore]
        internal byte[] WireMessage { get; set; } = Array.Empty<byte>();

        [JsonIgnore]
        internal int? TruncatedUdpResponseBytes { get; set; }

        /// <summary>
        /// Gets the number of bytes in the validated wire-format response.
        /// </summary>
        [JsonIgnore]
        public int WireMessageLength => WireMessage?.Length ?? 0;

        [JsonIgnore]
        internal DnsWireResourceRecord[] WireAnswers { get; set; } = Array.Empty<DnsWireResourceRecord>();

        [JsonIgnore]
        internal DnsWireResourceRecord[] WireAuthorities { get; set; } = Array.Empty<DnsWireResourceRecord>();

        [JsonIgnore]
        internal DnsWireResourceRecord[] WireAdditional { get; set; } = Array.Empty<DnsWireResourceRecord>();

        /// <summary>
        /// Adds the server details to the DNS questions for output purposes.
        /// </summary>
        /// <param name="configuration">Client configuration used when querying.</param>
        /// <param name="usedTransport">Optional explicit transport override for cases such as UDP-to-TCP fallback.</param>
        internal void AddServerDetails(Configuration configuration, Transport? usedTransport = null) {
            if (Questions == null) {
                Questions = Array.Empty<DnsQuestion>();
            }
            for (int i = 0; i < Questions.Length; i++) {
                Questions[i].HostName = configuration.Hostname;
                if (configuration.BaseUri != null) {
                    Questions[i].BaseUri = configuration.BaseUri;
                }
                Questions[i].RequestFormat = configuration.RequestFormat;
                Questions[i].Port = configuration.Port;
            }

            ServerAddress = configuration.Hostname;
            ServerResolution = configuration.ServerResolution;
            UsedTransport = usedTransport ?? MapTransport(configuration.RequestFormat);
            AppliedSystemDnsPolicy = configuration.AppliedSystemDnsPolicy;

            RefreshDerivedData(configuration.Port, configuration.RequestFormat);
        }

        internal void RefreshDerivedData(int? port = null, DnsRequestFormat? requestFormat = null) {
            DnsAnswer[] currentAnswers = Answers ?? Array.Empty<DnsAnswer>();
            int effectivePort = port ?? (Questions != null && Questions.Length > 0 ? Questions[0].Port : 0);
            DnsRequestFormat effectiveFormat = requestFormat ??
                (Questions != null && Questions.Length > 0 ? Questions[0].RequestFormat : default);
            if (_answersMinimal.Length != currentAnswers.Length) {
                _answersMinimal = new DnsAnswerMinimal[currentAnswers.Length];
            }
            for (int index = 0; index < currentAnswers.Length; index++) {
                DnsAnswer answer = currentAnswers[index];
                _answersMinimal[index] = new DnsAnswerMinimal {
                    Name = answer.Name,
                    TTL = answer.TTL,
                    Type = answer.Type,
                    Data = answer.Data,
                    Port = effectivePort,
                    RequestFormat = effectiveFormat
                };
            }
            ComputeTtlMetrics();
        }

        /// <summary>
        /// Creates an independent response copy suitable for filtering or retaining beyond a cache lookup.
        /// </summary>
        public DnsResponse Clone() {
            var clone = (DnsResponse)MemberwiseClone();
            clone.DnsSecValidationDependencies = (DnsSecValidationDependency[])DnsSecValidationDependencies.Clone();
            // Section models are structs, so cloning each array copies every record value.
            clone.Questions = Questions == null ? Array.Empty<DnsQuestion>() : (DnsQuestion[])Questions.Clone();
            clone.Answers = Answers == null ? Array.Empty<DnsAnswer>() : (DnsAnswer[])Answers.Clone();
            clone.Authorities = Authorities == null ? Array.Empty<DnsAnswer>() : (DnsAnswer[])Authorities.Clone();
            clone.Additional = Additional == null ? Array.Empty<DnsAnswer>() : (DnsAnswer[])Additional.Clone();
            clone.ExtendedDnsErrors = ExtendedDnsErrors == null ? Array.Empty<ExtendedDnsError>() : (ExtendedDnsError[])ExtendedDnsErrors.Clone();
            clone.EdnsNsid = EdnsNsid == null ? Array.Empty<byte>() : (byte[])EdnsNsid.Clone();
            clone.EdnsCookie = EdnsCookie == null ? Array.Empty<byte>() : (byte[])EdnsCookie.Clone();
            clone.TypedAnswers = TypedAnswers?.Select(CloneTypedAnswer).ToArray();
            clone.TypedAuthorities = TypedAuthorities?.Select(CloneTypedAnswer).ToArray();
            clone.TypedAdditional = TypedAdditional?.Select(CloneTypedAnswer).ToArray();
            clone._answersMinimal = (DnsAnswerMinimal[])_answersMinimal.Clone();
            clone.WireMessage = WireMessage == null ? Array.Empty<byte>() : (byte[])WireMessage.Clone();
            clone.WireAnswers = WireAnswers == null ? Array.Empty<DnsWireResourceRecord>() : (DnsWireResourceRecord[])WireAnswers.Clone();
            clone.WireAuthorities = WireAuthorities == null ? Array.Empty<DnsWireResourceRecord>() : (DnsWireResourceRecord[])WireAuthorities.Clone();
            clone.WireAdditional = WireAdditional == null ? Array.Empty<DnsWireResourceRecord>() : (DnsWireResourceRecord[])WireAdditional.Clone();
            clone.RefreshDerivedData();
            return clone;
        }

        // Strings and scalar-only record models are immutable. Copy every library-owned
        // collection/address exposed by a typed model so cache snapshots remain independent.
        private static object CloneTypedAnswer(object record) => record switch {
            KeyValueTxtRecord tags => new KeyValueTxtRecord((TagRecord[])tags.Tags.Clone()),
            DkimRecord dkim => new DkimRecord(CloneTags(dkim.Tags)),
            DmarcRecord dmarc => new DmarcRecord(CloneTags(dmarc.Tags)),
            SpfRecord spf => new SpfRecord(spf.Version, spf.Mechanisms.ToArray()),
            ARecord ipv4 => new ARecord(CloneAddress(ipv4.Address)),
            AAAARecord ipv6 => new AAAARecord(CloneAddress(ipv6.Address)),
            _ => record
        };

        private static Dictionary<string, string> CloneTags(IReadOnlyDictionary<string, string> tags) =>
            tags.ToDictionary(pair => pair.Key, pair => pair.Value,
                tags is Dictionary<string, string> dictionary ? dictionary.Comparer : StringComparer.Ordinal);

        private static IPAddress CloneAddress(IPAddress address) =>
            address.AddressFamily == AddressFamily.InterNetworkV6
                ? new IPAddress(address.GetAddressBytes(), address.ScopeId)
                : new IPAddress(address.GetAddressBytes());

        /// <summary>
        /// Creates an independent response copy with a replacement answer projection while preserving
        /// status, flags, transport, DNSSEC, EDNS, timing, and error metadata.
        /// </summary>
        /// <param name="answers">Answers to expose on the projected response.</param>
        public DnsResponse WithAnswers(IEnumerable<DnsAnswer>? answers) {
            DnsResponse clone = Clone();
            clone.Answers = answers?.ToArray() ?? Array.Empty<DnsAnswer>();
            clone.TypedAnswers = null;
            clone.RefreshDerivedData();
            return clone;
        }

        private static Transport MapTransport(DnsRequestFormat requestFormat) {
            return requestFormat switch {
                DnsRequestFormat.DnsOverUDP => Transport.Udp,
                DnsRequestFormat.DnsOverTCP => Transport.Tcp,
                DnsRequestFormat.DnsOverTLS => Transport.Dot,
                DnsRequestFormat.DnsOverQuic => Transport.Quic,
                DnsRequestFormat.DnsOverGrpc => Transport.Grpc,
                DnsRequestFormat.Multicast => Transport.Multicast,
                DnsRequestFormat.DnsOverHttps => Transport.Doh,
                DnsRequestFormat.DnsOverHttpsJSON => Transport.Doh,
                DnsRequestFormat.DnsOverHttpsPOST => Transport.Doh,
                DnsRequestFormat.DnsOverHttpsWirePost => Transport.Doh,
                DnsRequestFormat.DnsOverHttpsJSONPOST => Transport.Doh,
                DnsRequestFormat.DnsOverHttp2 => Transport.Doh,
                DnsRequestFormat.DnsOverHttp3 => Transport.Doh,
                DnsRequestFormat.ObliviousDnsOverHttps => Transport.Doh,
                _ => Transport.Udp
            };
        }

        internal void ComputeTtlMetrics() {
            try {
                if (Answers == null || Answers.Length == 0) { TtlMin = null; TtlAvg = null; return; }
                int min = int.MaxValue;
                long sum = 0;
                int count = 0;
                foreach (var a in Answers) {
                    min = a.TTL < min ? a.TTL : min;
                    sum += a.TTL;
                    count++;
                }
                if (count > 0) {
                    TtlMin = min;
                    TtlAvg = sum / (double)count;
                } else { TtlMin = null; TtlAvg = null; }
            } catch {
                // ignore TTL computation failures; keep metrics null
                TtlMin = null; TtlAvg = null;
            }
        }
    }

    /// <summary>
    /// Extended DNS error information provided by the DNS server.
    /// Googles documentation: https://developers.google.com/speed/public-dns/docs/dns-over-https#extended_dns_errors
    /// </summary>
    public struct ExtendedDnsError {
        /// <summary>
        /// The extended DNS error information code.
        /// </summary>
        [JsonPropertyName("info_code")]
        public int InfoCode { get; set; }

        /// <summary>
        /// Additional text providing more details about the error.
        /// </summary>
        [JsonPropertyName("extra_text")]
        public string ExtraText { get; set; }
    }

    /// <summary>
    /// Converts the comment field in the JSON response to a string.
    /// In some cases the comment field is an array of strings, so this converter will join them together.
    /// </summary>
    public class CommentConverter : JsonConverter<string> {
        /// <inheritdoc />
        public override string Read(ref Utf8JsonReader reader, Type typeToConvert, JsonSerializerOptions options) {
            switch (reader.TokenType) {
                case JsonTokenType.String:
                    return reader.GetString()!;
                case JsonTokenType.StartArray:
                    var comments = new List<string>();
                    while (reader.Read() && reader.TokenType != JsonTokenType.EndArray) {
                        if (reader.TokenType == JsonTokenType.String) {
                            string? comment = reader.GetString();
                            if (comment != null) {
                                comments.Add(comment);
                            }
                        }
                    }
                    return string.Join("; ", comments);
                default:
                    throw new JsonException();
            }
        }

        /// <inheritdoc />
        public override void Write(Utf8JsonWriter writer, string value, JsonSerializerOptions options) {
            writer.WriteStringValue(value);
        }
    }
}
