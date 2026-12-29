using System;
using System.Collections.Generic;
using System.IO;
using System.Linq;
using System.Threading;
using System.Threading.Tasks;

namespace DnsClientX {
    internal sealed partial class DnsSecValidationEngine {
        // Key tags are not unique, so a hostile zone can force every signature to be tried with every
        // key (CVE-2023-50387). Both limits cover the whole chain checked for one response. Honest zones
        // only fail on a rare tag collision or a stale signature.
        internal const int MaxFailedVerifications = 16;
        internal const int MaxVerifications = 512;
        internal const string LimitMessage = "The response needs more DNSSEC signature and key checks than validation allows.";
        private int _verifications;
        private int _failedVerifications;
        private readonly Func<string, DnsRecordType, CancellationToken, Task<DnsResponse>> _lookup;
        private readonly DateTimeOffset _now;
        private readonly bool _useCurrentTime;
        private DateTimeOffset ValidationTime => _useCurrentTime ? DateTimeOffset.UtcNow : _now;
        private readonly Dictionary<string, Task<ZoneKeysResult>> _zoneCache = new(StringComparer.Ordinal);
        private readonly Dictionary<string, DnsResponse> _dsResponses = new(StringComparer.Ordinal);
        private readonly Rfc5011Store? _trustAnchorStore;
        private readonly IDnsSecSignatureVerifier? _signatureVerifier;
        private readonly IReadOnlyList<DnsSecZoneTrustAnchor> _zoneTrustAnchors;

        internal DnsSecValidationEngine(Func<string, DnsRecordType, CancellationToken, Task<DnsResponse>> lookup,
            DateTimeOffset? now = null, string? trustAnchorStorePath = null,
            IDnsSecSignatureVerifier? signatureVerifier = null,
            IReadOnlyList<DnsSecZoneTrustAnchor>? zoneTrustAnchors = null) {
            _lookup = lookup ?? throw new ArgumentNullException(nameof(lookup));
            _now = now ?? DateTimeOffset.UtcNow;
            _useCurrentTime = !now.HasValue;
            _signatureVerifier = signatureVerifier;
            _zoneTrustAnchors = DnsSecZoneTrustAnchor.Snapshot(zoneTrustAnchors) ?? Array.Empty<DnsSecZoneTrustAnchor>();
            if (!string.IsNullOrWhiteSpace(trustAnchorStorePath)) {
                _trustAnchorStore = new Rfc5011Store(trustAnchorStorePath!);
            }
        }

        internal async Task<DnsSecValidationResult> ValidateAsync(DnsResponse response, string name,
            DnsRecordType type, CancellationToken cancellationToken) {
            cancellationToken.ThrowIfCancellationRequested();
            response.DnsSecCompactDenial = false;
            if (response.WireMessage == null || response.WireMessage.Length == 0) {
                return DnsSecValidationResult.Indeterminate("Local DNSSEC validation requires a DNS wire-format response.");
            }
            if (response.Status != DnsResponseCode.NoError && response.Status != DnsResponseCode.NXDomain) {
                return DnsSecValidationResult.Indeterminate($"DNSSEC validation is not defined for the {response.Status} response status.");
            }

            DnsWireResourceRecord[] answerRecords = response.WireAnswers ?? Array.Empty<DnsWireResourceRecord>();
            var rrsets = answerRecords
                .Where(record => record.Type != DnsRecordType.RRSIG && record.Type != DnsRecordType.OPT)
                .GroupBy(record => new RrsetKey(DnsWireNameCodec.Canonical(record.Name), record.Type, record.Class))
                .ToArray();

            if (rrsets.Length > 0) {
                return CompleteValidation(response, await ValidatePositiveAsync(response, answerRecords, rrsets, name, type,
                    requireTerminal: true, cancellationToken).ConfigureAwait(false));
            }

            return CompleteValidation(response, await ValidateNegativeAsync(response, name, type, cancellationToken).ConfigureAwait(false));
        }

        internal async Task<DnsSecValidationResult> ValidateAliasAsync(DnsResponse response, string name,
            DnsRecordType type, CancellationToken cancellationToken) {
            cancellationToken.ThrowIfCancellationRequested();
            response.DnsSecCompactDenial = false;
            if (response.WireMessage == null || response.WireMessage.Length == 0) {
                return DnsSecValidationResult.Indeterminate("Local DNSSEC validation requires a DNS wire-format response.");
            }
            if (response.Status != DnsResponseCode.NoError && response.Status != DnsResponseCode.NXDomain) {
                return DnsSecValidationResult.Indeterminate($"DNSSEC validation is not defined for the {response.Status} response status.");
            }
            DnsWireResourceRecord[] answers = response.WireAnswers ?? Array.Empty<DnsWireResourceRecord>();
            var rrsets = answers
                .Where(record => record.Type != DnsRecordType.RRSIG && record.Type != DnsRecordType.OPT)
                .GroupBy(record => new RrsetKey(DnsWireNameCodec.Canonical(record.Name), record.Type, record.Class))
                .ToArray();
            if (rrsets.Length == 0) {
                return DnsSecValidationResult.Indeterminate("The iterative alias response contained no answer RRset.");
            }
            return CompleteValidation(response, await ValidatePositiveAsync(response, answers, rrsets, name, type,
                requireTerminal: response.Status == DnsResponseCode.NXDomain, cancellationToken).ConfigureAwait(false));
        }

        private async Task<DnsSecValidationResult> ValidatePositiveAsync(
            DnsResponse response,
            DnsWireResourceRecord[] answerRecords,
            IGrouping<RrsetKey, DnsWireResourceRecord>[] rrsets,
            string name,
            DnsRecordType type,
            bool requireTerminal,
            CancellationToken cancellationToken) {
            DnsSecValidationResult? insecure = null;
            foreach (IGrouping<RrsetKey, DnsWireResourceRecord> rrset in rrsets) {
                if (rrset.Key.Type == DnsRecordType.CNAME
                    && ReadSignatures(response, rrset.Key.Name, rrset.Key.Type, rrset.Key.Class).Count == 0
                    && rrset.All(record => IsSynthesizedDnameCname(answerRecords, record))) {
                    foreach (DnsWireResourceRecord record in rrset) {
                        TryGetDnameTarget(answerRecords, record.Name, out _, out string? dnameOwner);
                        if (!DnameRespectsZoneTrustBoundary(record.Name, dnameOwner!)) {
                            return DnsSecValidationResult.Bogus("An ancestor DNAME cannot bypass a configured zone trust boundary.");
                        }
                    }
                    continue;
                }
                DnsSecValidationResult result = await ValidateAnswerRrsetAsync(response, rrset.Key, cancellationToken).ConfigureAwait(false);
                if (result.Status == DnsSecValidationStatus.Bogus || result.Status == DnsSecValidationStatus.Indeterminate) return result;
                if (result.Status == DnsSecValidationStatus.Insecure) insecure ??= result;
            }

            bool rejectedDname = false;
            bool AcceptDname(string source, string owner) {
                if (DnameRespectsZoneTrustBoundary(source, owner)) return true;
                rejectedDname = true;
                return false;
            }
            if (!TryFollowAnswerChain(answerRecords, name, type, out string finalName, out bool terminal, out string? chainError, AcceptDname)) {
                return rejectedDname
                    ? DnsSecValidationResult.Bogus("An ancestor DNAME cannot bypass a configured zone trust boundary.")
                    : DnsSecValidationResult.Indeterminate(chainError ?? "The answer did not contain a usable canonical-name chain.");
            }
            DnsSecProof.ProvesCompactNameError(response, finalName, out bool hasNxName);
            if (response.Status == DnsResponseCode.NXDomain || hasNxName) {
                if (terminal) {
                    return DnsSecValidationResult.Bogus("An NXDOMAIN response cannot contain a terminal answer for the requested type.");
                }
                if (rrsets.Any(rrset => string.Equals(rrset.Key.Name, finalName, StringComparison.Ordinal))) {
                    return DnsSecValidationResult.Bogus("An NXDOMAIN response cannot contain a positive RRset at the denied final target.");
                }
                if (string.Equals(DnsWireNameCodec.Canonical(name), finalName, StringComparison.Ordinal)) {
                    return DnsSecValidationResult.Bogus("An NXDOMAIN response with answer RRsets must redirect to a denied final target.");
                }
            }
            if (!terminal && !requireTerminal && !hasNxName) {
                if (string.Equals(DnsWireNameCodec.Canonical(name), finalName, StringComparison.Ordinal)) {
                    return DnsSecValidationResult.Indeterminate("The answer did not redirect the iterative query to another name.");
                }
                return insecure ?? DnsSecValidationResult.Secure("The iterative alias segment was authenticated.");
            }
            if (!terminal) {
                DnsSecValidationResult denial = await ValidateNegativeAsync(response, finalName, type, cancellationToken).ConfigureAwait(false);
                if (denial.Status == DnsSecValidationStatus.Bogus || denial.Status == DnsSecValidationStatus.Indeterminate) {
                    if (type == DnsRecordType.DS
                        || string.Equals(DnsWireNameCodec.Canonical(name), finalName, StringComparison.Ordinal)) {
                        return denial;
                    }
                    // The denial records can belong to an earlier zone in the chain, such as the proof for a wildcard
                    // alias. They do not matter when the target is in a zone that is proven to be unsigned.
                    DnsSecValidationResult unsigned;
                    try {
                        unsigned = await FindUnsignedDelegationAsync(finalName, type, cancellationToken).ConfigureAwait(false);
                    } catch (Exception) when (!cancellationToken.IsCancellationRequested) {
                        // These lookups can only improve the verdict, so a failed one leaves it as it is.
                        return denial;
                    }
                    if (unsigned.Status != DnsSecValidationStatus.Insecure || unsigned.OverIterationLimit) {
                        return denial;
                    }
                    denial = unsigned;
                }
                if (denial.Status == DnsSecValidationStatus.Insecure) insecure ??= denial;
            }

            return insecure ?? DnsSecValidationResult.Secure(terminal
                ? "The complete answer and delegation chains were validated to a configured trust anchor."
                : "The canonical-name chain and authenticated denial for its final target were validated.");
        }

        private async Task<DnsSecValidationResult> ValidateAnswerRrsetAsync(DnsResponse response, RrsetKey rrset,
            CancellationToken cancellationToken) {
            List<DnsSecSignature> signatures = ReadSignatures(response, rrset.Name, rrset.Type, rrset.Class);
            if (signatures.Count == 0) {
                return await FindUnsignedDelegationAsync(rrset.Name, rrset.Type, cancellationToken).ConfigureAwait(false);
            }

            DnsSecValidationResult? unsupported = null;
            foreach (IGrouping<string, DnsSecSignature> signer in signatures.GroupBy(item => item.SignerName, StringComparer.Ordinal)) {
                if (rrset.Type == DnsRecordType.DS && !IsStrictAncestor(rrset.Name, signer.Key)) {
                    continue;
                }
                if (!IsNameWithinZone(rrset.Name, signer.Key)) {
                    continue;
                }
                if (!IsPermittedByZoneTrustBoundary(rrset.Name, rrset.Type, signer.Key)) continue;
                ZoneKeysResult keys = await GetZoneKeysAsync(signer.Key, cancellationToken).ConfigureAwait(false);
                if (keys.Status != DnsSecValidationStatus.Secure) {
                    unsupported = new DnsSecValidationResult(keys.Status, keys.Message, keys.OverIterationLimit);
                    continue;
                }
                foreach (DnsSecSignature signature in signer) {
                    if (rrset.Type == DnsRecordType.DS && IsWildcardExpansion(signature)) continue;
                    DnsSecValidationResult verification = VerifyRrset(response, rrset, new[] { signature }, keys.Keys);
                    if (verification.Status == DnsSecValidationStatus.Secure) {
                        if (!IsWildcardExpansion(signature)) return verification;
                        verification = await ValidateWildcardAsync(response, signature, cancellationToken).ConfigureAwait(false);
                        if (verification.Status == DnsSecValidationStatus.Secure
                            || verification.Status == DnsSecValidationStatus.Insecure) return verification;
                    }
                    unsupported = verification;
                }
            }
            return unsupported ?? DnsSecValidationResult.Bogus($"No signature validated the {rrset.Name} {rrset.Type} RRset.");
        }

        private async Task<DnsSecValidationResult> ValidateNegativeAsync(DnsResponse response, string name,
            DnsRecordType type, CancellationToken cancellationToken) {
            DnsWireResourceRecord[] proofRecords = DnsSecWire.Records(response)
                .Where(record => record.Type == DnsRecordType.NSEC || record.Type == DnsRecordType.NSEC3)
                .ToArray();
            if (proofRecords.Length == 0) return await FindUnsignedDelegationAsync(name, type, cancellationToken).ConfigureAwait(false);

            bool optOut = false;
            bool compactDenial = false;
            DnsSecValidationResult result = await ValidateDenialBySignerAsync(response, proofRecords, name, cancellationToken,
                candidate => {
                    optOut = false;
                    if (DnsSecProof.ProvesCompactNameError(candidate, name, out bool hasNxName)) {
                        compactDenial = true;
                        return true;
                    }
                    if (hasNxName) return false;
                    return response.Status == DnsResponseCode.NXDomain
                        ? DnsSecProof.ProvesNameError(candidate, name, out optOut)
                        : DnsSecProof.ProvesNoData(candidate, name, type, out optOut);
                },
                "The authenticated denial records prove the requested name or type does not exist.",
                requireParent: type == DnsRecordType.DS && DnsWireNameCodec.Canonical(name) != ".").ConfigureAwait(false);
            response.DnsSecCompactDenial = result.Status == DnsSecValidationStatus.Secure && compactDenial;
            return result.Status == DnsSecValidationStatus.Secure && optOut
                ? DnsSecValidationResult.Insecure("The authenticated denial uses NSEC3 Opt-Out, so an unsigned delegation may exist at the name.")
                : result;
        }

        private Task<ZoneKeysResult> GetZoneKeysAsync(string zone, CancellationToken cancellationToken) {
            cancellationToken.ThrowIfCancellationRequested();
            zone = DnsWireNameCodec.Canonical(zone);
            lock (_zoneCache) {
                if (!_zoneCache.TryGetValue(zone, out Task<ZoneKeysResult>? task)) {
                    task = LoadZoneKeysAsync(zone, cancellationToken);
                    _zoneCache[zone] = task;
                }
                return task;
            }
        }

        private async Task<ZoneKeysResult> LoadZoneKeysAsync(string zone, CancellationToken cancellationToken) {
            DnsResponse keyResponse = await _lookup(zone, DnsRecordType.DNSKEY, cancellationToken).ConfigureAwait(false);
            if (keyResponse.Status != DnsResponseCode.NoError) {
                return keyResponse.Status == DnsResponseCode.NXDomain
                    ? ZoneKeysResult.Bogus($"The DNSKEY response for {zone} claims that the zone does not exist.")
                    : ZoneKeysResult.Indeterminate($"The DNSKEY response for {zone} returned {keyResponse.Status}.");
            }
            DnsWireResourceRecord[] records = DnsSecWire.Records(keyResponse);
            DnsWireResourceRecord[] keyRecords = records.Where(record => record.Type == DnsRecordType.DNSKEY &&
                string.Equals(DnsWireNameCodec.Canonical(record.Name), zone, StringComparison.Ordinal)).ToArray();
            var observedSepKeys = new List<DnsSecKey>();
            var keys = new List<DnsSecKey>();
            var identities = new HashSet<string>(StringComparer.Ordinal);
            foreach (DnsWireResourceRecord record in keyRecords) {
                if (!DnsSecWire.TryReadKey(keyResponse.WireMessage, record, out DnsSecKey key)
                    || (key.Flags & 0x0100) == 0
                    || !identities.Add(RecordIdentity(key))) continue;
                observedSepKeys.Add(key);
                if ((key.Flags & 0x0080) == 0) keys.Add(key);
            }
            if (keys.Count == 0) return ZoneKeysResult.Indeterminate($"No usable DNSKEY RRset was returned for {zone}");

            RrsetKey keyRrset = new(zone, DnsRecordType.DNSKEY, keyRecords[0].Class);
            List<DnsSecSignature> keySignatures = ReadSignatures(keyResponse, zone, DnsRecordType.DNSKEY, keyRecords[0].Class);
            DnsSecZoneTrustAnchor[] configuredZone = _zoneTrustAnchors.Where(anchor => anchor.Zone == zone).ToArray();
            if (configuredZone.Length != 0) return ValidateConfiguredZoneKeys(zone, keyResponse, keyRrset, keySignatures, keys, configuredZone);
            if (zone == ".") {
                DnsSecKey[] configuredAnchors;
                try {
                    configuredAnchors = _trustAnchorStore?.ActiveKeys(_now)
                        ?? RootTrustAnchors.DnsKeys.Where(key => DnsSecTrustAnchors.Current.Any(anchor =>
                            anchor.IsValidAt(_now) && anchor.KeyTag == key.KeyTag
                            && (byte)anchor.Algorithm == key.Algorithm)).ToArray();
                } catch (Exception ex) when (IsTrustAnchorStoreFailure(ex)) {
                    return ZoneKeysResult.Indeterminate($"RFC 5011 trust-anchor state could not be loaded: {ex.Message}");
                }

                var validatingAnchors = new List<DnsSecKey>();
                foreach (DnsSecKey anchor in configuredAnchors) {
                    DnsSecValidationResult anchorSignature = VerifyRrset(
                        keyResponse, keyRrset, keySignatures, new[] { anchor });
                    if (anchorSignature.Status == DnsSecValidationStatus.Secure) validatingAnchors.Add(anchor);
                }
                if (validatingAnchors.Count == 0) {
                    return configuredAnchors.Any(key => DnsSecCrypto.IsSupportedAlgorithm(key.Algorithm, _signatureVerifier))
                        ? ZoneKeysResult.Bogus("The root DNSKEY RRset was not signed by a configured trust-anchor key.")
                        : ZoneKeysResult.Indeterminate("No supported configured root trust-anchor key was available.");
                }

                if (_trustAnchorStore != null) {
                    var verifiedRevocations = new List<string>();
                    foreach (DnsSecKey key in observedSepKeys.Where(key => (key.Flags & 0x0080) != 0)) {
                        if (VerifyRrset(keyResponse, keyRrset, keySignatures, new[] { key }).Status
                            == DnsSecValidationStatus.Secure) {
                            verifiedRevocations.Add(Rfc5011Store.KeyIdentity(key));
                        }
                    }
                    // An unfinished check could miss a revocation or a signer, so it must not count as a refresh.
                    if (LimitReached) {
                        return ZoneKeysResult.Bogus(LimitMessage);
                    }
                    uint originalTtl = keyRecords.Min(record => record.RawTtl);
                    DateTimeOffset signatureExpiration = keySignatures.Count == 0
                        ? _now
                        : DateTimeOffset.FromUnixTimeSeconds(keySignatures.Min(signature => (long)signature.Expiration));
                    try {
                        _trustAnchorStore.ObserveAuthenticated(
                            observedSepKeys,
                            validatingAnchors.Select(Rfc5011Store.KeyIdentity).ToArray(),
                            verifiedRevocations,
                            originalTtl,
                            signatureExpiration,
                            _now);
                    } catch (Exception ex) when (IsTrustAnchorStoreFailure(ex)) {
                        return ZoneKeysResult.Indeterminate($"RFC 5011 trust-anchor state could not be updated: {ex.Message}");
                    }
                }
                return ZoneKeysResult.Secure(keys, _trustAnchorStore == null
                    ? "The root DNSKEY RRset was signed by a bundled IANA trust-anchor key."
                    : "The root DNSKEY RRset was signed by an active RFC 5011 trust-anchor key.");
            }

            DnsResponse dsResponse = await LookupDsAsync(zone, cancellationToken).ConfigureAwait(false);
            if (dsResponse.Status != DnsResponseCode.NoError) {
                return dsResponse.Status == DnsResponseCode.NXDomain
                    ? ZoneKeysResult.Bogus($"The DS response for {zone} claims that the zone does not exist.")
                    : ZoneKeysResult.Indeterminate($"The DS response for {zone} returned {dsResponse.Status}.");
            }
            DnsWireResourceRecord[] dsRecords = (dsResponse.WireAnswers ?? Array.Empty<DnsWireResourceRecord>())
                .Where(record => record.Type == DnsRecordType.DS && string.Equals(DnsWireNameCodec.Canonical(record.Name), zone, StringComparison.Ordinal))
                .ToArray();
            if (dsRecords.Length == 0) return await ValidateUnsignedDelegationAsync(zone, dsResponse, cancellationToken).ConfigureAwait(false);

            List<DnsSecSignature> dsSignatures = ReadSignatures(dsResponse, zone, DnsRecordType.DS, dsRecords[0].Class);
            if (dsSignatures.Count == 0) return ZoneKeysResult.Bogus($"The DS RRset for {zone} is missing its parent signature.");
            DnsSecValidationResult dsSignature = DnsSecValidationResult.Bogus(
                $"No ancestor zone signed the DS RRset for {zone}.");
            foreach (IGrouping<string, DnsSecSignature> signer in dsSignatures.GroupBy(signature => signature.SignerName)) {
                // DS belongs to the parent side of a zone cut. Loading the child's keys here
                // creates a self-dependency; a strict ancestor also prevents multi-zone cycles.
                if (!IsStrictAncestor(zone, signer.Key)) continue;
                if (!IsPermittedByZoneTrustBoundary(zone, DnsRecordType.DS, signer.Key)) continue;
                ZoneKeysResult parent = await GetZoneKeysAsync(signer.Key, cancellationToken).ConfigureAwait(false);
                if (parent.Status != DnsSecValidationStatus.Secure) {
                    dsSignature = new DnsSecValidationResult(parent.Status, parent.Message, parent.OverIterationLimit);
                    continue;
                }
                dsSignature = VerifyRrset(dsResponse,
                    new RrsetKey(zone, DnsRecordType.DS, dsRecords[0].Class),
                    signer.Where(signature => !IsWildcardExpansion(signature)), parent.Keys);
                if (dsSignature.Status == DnsSecValidationStatus.Secure) break;
            }
            if (dsSignature.Status != DnsSecValidationStatus.Secure) return new ZoneKeysResult(dsSignature.Status, Array.Empty<DnsSecKey>(), dsSignature.Message, dsSignature.OverIterationLimit);

            var delegations = new List<(ushort KeyTag, byte Algorithm, byte DigestType, byte[] Digest)>();
            bool readable = true;
            bool missingAlgorithm = false;
            foreach (DnsWireResourceRecord dsRecord in dsRecords) {
                if (!TryReadDs(dsResponse.WireMessage, dsRecord, out ushort keyTag, out byte algorithm, out byte digestType, out byte[] expected)) {
                    readable = false;
                } else if (digestType == 1 || digestType == 2 || digestType == 4) {
                    if (DnsSecCrypto.IsSupportedAlgorithm(algorithm, _signatureVerifier)) {
                        delegations.Add((keyTag, algorithm, digestType, expected));
                    } else {
                        missingAlgorithm |= DnsSecCrypto.IsOptionalAlgorithm(algorithm);
                    }
                }
            }
            if (delegations.Count == 0) {
                // The zone can be checked elsewhere, so calling it unsigned would mislead.
                if (missingAlgorithm) return ZoneKeysResult.Indeterminate($"The zone {zone} is signed with an algorithm that needs a signature verifier or a newer .NET version.");
                // RFC 4035 section 5.2: a zone that nobody here can check counts as unsigned.
                return readable
                    ? ZoneKeysResult.Insecure($"The authenticated DS RRset for {zone} uses no supported algorithm or digest.")
                    : ZoneKeysResult.Bogus($"The authenticated DS RRset for {zone} cannot be read.");
            }
            // RFC 4509 section 3: a SHA-1 digest must not weaken a zone that also publishes a stronger one.
            if (delegations.Any(item => item.DigestType != 1)) delegations.RemoveAll(item => item.DigestType == 1);
            var dsMatchedKeys = new List<DnsSecKey>();
            foreach ((ushort keyTag, byte algorithm, byte digestType, byte[] expected) in delegations) {
                foreach (DnsSecKey key in keys.Where(item => item.KeyTag == keyTag && item.Algorithm == algorithm)) {
                    if (LimitReached) {
                        return ZoneKeysResult.Bogus(LimitMessage);
                    }
                    if (!DnsSecCrypto.TryComputeDsDigest(zone, key, digestType, out byte[] actual)) continue;
                    if (!RecordVerification(actual.SequenceEqual(expected))) {
                        continue;
                    }
                    if (!dsMatchedKeys.Any(candidate =>
                            RecordIdentity(candidate) == RecordIdentity(key))) {
                        dsMatchedKeys.Add(key);
                    }
                    break;
                }
            }
            if (dsMatchedKeys.Count > 0) {
                DnsSecValidationResult keySignature = VerifyRrset(
                    keyResponse, keyRrset, keySignatures, dsMatchedKeys);
                if (keySignature.Status == DnsSecValidationStatus.Secure) {
                    return ZoneKeysResult.Secure(keys,
                        $"The {zone} DNSKEY RRset is signed by a key matching its authenticated DS record.");
                }
                return new ZoneKeysResult(keySignature.Status, Array.Empty<DnsSecKey>(), keySignature.Message);
            }
            return ZoneKeysResult.Bogus($"No DNSKEY for {zone} matched the authenticated DS digest.");
        }

        private static bool IsTrustAnchorStoreFailure(Exception exception) =>
            exception is IOException
            || exception is UnauthorizedAccessException
            || exception is InvalidOperationException
            || exception is FormatException
            || exception is System.Security.SecurityException;

        private async Task<ZoneKeysResult> ValidateUnsignedDelegationAsync(string zone, DnsResponse response,
            CancellationToken cancellationToken) {
            if (response.Status != DnsResponseCode.NoError) {
                return ZoneKeysResult.Indeterminate($"A DS-absence proof for {zone} requires a NoError response, not {response.Status}.");
            }
            DnsWireResourceRecord[] proofRecords = DnsSecWire.Records(response)
                .Where(record => record.Type == DnsRecordType.NSEC || record.Type == DnsRecordType.NSEC3)
                .ToArray();
            if (proofRecords.Length == 0) return ZoneKeysResult.Indeterminate($"No authenticated DS denial proof was returned for {zone}");
            DnsSecValidationResult result = await ValidateDenialBySignerAsync(response, proofRecords, zone,
                cancellationToken, candidate => DnsSecProof.ProvesUnsignedDelegation(candidate, zone),
                $"The secure parent proves that {zone} has no DS record.", requireParent: true).ConfigureAwait(false);
            return result.Status == DnsSecValidationStatus.Secure
                ? ZoneKeysResult.Insecure(result.Message)
                : new ZoneKeysResult(result.Status, Array.Empty<DnsSecKey>(), result.Message, result.OverIterationLimit);
        }

        private async Task<DnsSecValidationResult> ValidateDenialBySignerAsync(DnsResponse response,
            DnsWireResourceRecord[] proofRecords, string name, CancellationToken cancellationToken,
            Func<DnsResponse, bool> proves, string successMessage, bool requireParent = false,
            string? requiredSigner = null) {
            var candidates = new Dictionary<string, List<DnsWireResourceRecord>>(StringComparer.Ordinal);
            foreach (DnsWireResourceRecord proof in proofRecords) {
                string owner = DnsWireNameCodec.Canonical(proof.Name);
                foreach (DnsSecSignature signature in ReadSignatures(response, owner, proof.Type, proof.Class)) {
                    if (IsWildcardExpansion(signature)) continue;
                    if (!IsNameWithinZone(name, signature.SignerName)) continue;
                    if (!IsPermittedByZoneTrustBoundary(name, requireParent ? DnsRecordType.DS : DnsRecordType.A, signature.SignerName)) continue;
                    if (requireParent && !IsStrictAncestor(name, signature.SignerName)) continue;
                    if (requiredSigner != null && !string.Equals(requiredSigner, signature.SignerName, StringComparison.Ordinal)) continue;
                    // NSEC3 hashes describe names in exactly the signer's zone.
                    if (proof.Type == DnsRecordType.NSEC3
                        && !string.Equals(DnsSecProof.Nsec3Zone(owner), signature.SignerName, StringComparison.Ordinal)) continue;
                    if (!candidates.TryGetValue(signature.SignerName, out List<DnsWireResourceRecord>? records)) {
                        records = new List<DnsWireResourceRecord>();
                        candidates.Add(signature.SignerName, records);
                    }
                    if (!records.Contains(proof)) records.Add(proof);
                }
            }
            if (candidates.Count == 0) return DnsSecValidationResult.Bogus("No single in-bailiwick signer authenticates the DNSSEC denial records.");

            DnsSecValidationResult? bestFailure = null;
            foreach (KeyValuePair<string, List<DnsWireResourceRecord>> candidate in candidates) {
                ZoneKeysResult keys = await GetZoneKeysAsync(candidate.Key, cancellationToken).ConfigureAwait(false);
                if (keys.Status != DnsSecValidationStatus.Secure) {
                    bestFailure = new DnsSecValidationResult(keys.Status, keys.Message, keys.OverIterationLimit);
                    continue;
                }

                bool authenticated = true;
                foreach (IGrouping<RrsetKey, DnsWireResourceRecord> rrset in candidate.Value.GroupBy(record =>
                    new RrsetKey(DnsWireNameCodec.Canonical(record.Name), record.Type, record.Class))) {
                    List<DnsSecSignature> signatures = ReadSignatures(response, rrset.Key.Name, rrset.Key.Type, rrset.Key.Class)
                        .Where(signature => string.Equals(signature.SignerName, candidate.Key, StringComparison.Ordinal))
                        .ToList();
                    DnsSecValidationResult verified = VerifyRrset(response, rrset.Key, signatures, keys.Keys);
                    if (verified.Status == DnsSecValidationStatus.Secure) continue;
                    authenticated = false;
                    bestFailure = verified;
                    break;
                }
                if (!authenticated) continue;

                DnsResponse restricted = RestrictDenialResponse(response, candidate.Value, candidate.Key);
                bool exceeded = DnsSecProof.ExceedsNsec3Iterations(restricted, out bool consistent);
                if (!consistent) {
                    bestFailure = DnsSecValidationResult.Bogus($"The NSEC3 records of {candidate.Key} use different hash parameters.");
                    continue;
                }
                if (exceeded) {
                    return new DnsSecValidationResult(DnsSecValidationStatus.Insecure,
                        $"The NSEC3 records of {candidate.Key} use more than {DnsSecProof.MaxSupportedNsec3Iterations} hash iterations (RFC 9276).", overIterationLimit: true);
                }
                if (proves(restricted)) return DnsSecValidationResult.Secure(successMessage);
            }

            return bestFailure ?? DnsSecValidationResult.Indeterminate(
                "Authenticated denial records were present but no single signer fully proved the negative response.");
        }

        private static DnsResponse RestrictDenialResponse(DnsResponse response,
            IReadOnlyCollection<DnsWireResourceRecord> proofRecords, string signer) {
            var selected = new HashSet<DnsWireResourceRecord>(proofRecords);
            DnsWireResourceRecord[] Filter(DnsWireResourceRecord[]? section) => (section ?? Array.Empty<DnsWireResourceRecord>())
                .Where(record => selected.Contains(record) ||
                    record.Type == DnsRecordType.RRSIG &&
                    DnsSecWire.TryReadSignature(response.WireMessage, record, out DnsSecSignature signature) &&
                    string.Equals(signature.SignerName, signer, StringComparison.Ordinal) &&
                    selected.Any(proof => proof.Type == signature.TypeCovered && proof.Class == record.Class &&
                        string.Equals(DnsWireNameCodec.Canonical(proof.Name), DnsWireNameCodec.Canonical(record.Name), StringComparison.Ordinal)))
                .ToArray();

            return new DnsResponse {
                Status = response.Status,
                WireMessage = response.WireMessage,
                WireAnswers = Filter(response.WireAnswers),
                WireAuthorities = Filter(response.WireAuthorities),
                WireAdditional = Filter(response.WireAdditional)
            };
        }

        internal static bool TryFollowAnswerChain(DnsWireResourceRecord[] answers, string requestedName,
            DnsRecordType requestedType, out string finalName, out bool terminal, out string? error,
            Func<string, string, bool>? acceptDname = null) {
            finalName = DnsWireNameCodec.Canonical(requestedName);
            terminal = false;
            error = null;
            var visited = new HashSet<string>(StringComparer.Ordinal);
            for (int hop = 0; hop <= answers.Length; hop++) {
                if (!visited.Add(finalName)) {
                    error = "The DNS answer contains a canonical-name loop.";
                    return false;
                }
                string currentName = finalName;
                if (answers.Any(record => (record.Type == requestedType
                                             || requestedType == DnsRecordType.ANY
                                             && record.Type != DnsRecordType.RRSIG
                                             && record.Type != DnsRecordType.OPT) &&
                    string.Equals(DnsWireNameCodec.Canonical(record.Name), currentName, StringComparison.Ordinal))) {
                    terminal = true;
                    return true;
                }
                DnsWireResourceRecord? alias = answers.FirstOrDefault(record => record.Type == DnsRecordType.CNAME &&
                    string.Equals(DnsWireNameCodec.Canonical(record.Name), currentName, StringComparison.Ordinal));
                if (alias.HasValue && alias.Value.Type == DnsRecordType.CNAME) {
                    finalName = DnsWireNameCodec.Canonical(alias.Value.Data);
                    continue;
                }
                if (!TryGetDnameTarget(answers, currentName, out string? dnameTarget, out string? dnameOwner)) return true;
                if (acceptDname != null && !acceptDname(currentName, dnameOwner!)) return false;
                finalName = dnameTarget!;
            }
            error = "The DNS answer contains an excessively long canonical-name chain.";
            return false;
        }

        internal static bool IsSynthesizedDnameCname(
            DnsWireResourceRecord[] answers,
            DnsWireResourceRecord cname) {
            if (cname.Type != DnsRecordType.CNAME) return false;
            string owner = DnsWireNameCodec.Canonical(cname.Name);
            return TryGetDnameTarget(answers, owner, out string? target)
                && string.Equals(DnsWireNameCodec.Canonical(cname.Data), target, StringComparison.Ordinal);
        }

        private static bool TryGetDnameTarget(
            DnsWireResourceRecord[] answers,
            string currentName,
            out string? target) => TryGetDnameTarget(answers, currentName, out target, out _);

        private static bool TryGetDnameTarget(DnsWireResourceRecord[] answers, string currentName,
            out string? target, out string? owner) {
            target = null;
            owner = null;
            string canonicalName = DnsWireNameCodec.Canonical(currentName);
            DnsWireResourceRecord? dname = answers
                .Where(record => record.Type == DnsRecordType.DNAME)
                .Where(record => IsStrictSubdomain(canonicalName, DnsWireNameCodec.Canonical(record.Name)))
                .OrderByDescending(record => DnsWireNameCodec.Canonical(record.Name).Length)
                .Cast<DnsWireResourceRecord?>()
                .FirstOrDefault();
            if (!dname.HasValue) return false;

            owner = dname.Value.Name;
            target = DnsWireNameCodec.RewriteDnameTarget(canonicalName, dname.Value.Name, dname.Value.Data);
            return true;
        }

        private static bool IsStrictSubdomain(string name, string parent) =>
            DnsWireNameCodec.IsStrictSubdomain(name, parent);

        internal static bool IsNameWithinZone(string name, string zone) =>
            DnsWireNameCodec.IsSubdomainOrEqual(name, zone);

        /// <summary>
        /// Looks for a proven unsigned delegation at or above the name, from the trust anchor downwards (RFC 4035 section 5.2).
        /// Nothing below such a delegation is asked, because the servers of an unsigned zone may never answer a DS query.
        /// A failed lookup proves nothing, so it never makes the name unsigned.
        /// </summary>
        private async Task<DnsSecValidationResult> FindUnsignedDelegationAsync(string name, DnsRecordType type, CancellationToken cancellationToken) {
            string canonicalName = DnsWireNameCodec.Canonical(name);
            string? boundary = ZoneTrustBoundary(name, type);
            var path = new Stack<string>();
            for (string item = canonicalName; item != "." && item != boundary; item = DnsWireNameCodec.ParentName(item)) {
                path.Push(item);
            }
            foreach (string current in path) {
                DnsResponse response = await LookupDsAsync(current, cancellationToken).ConfigureAwait(false);
                if (!(response.WireAnswers ?? Array.Empty<DnsWireResourceRecord>()).Any(record => record.Type == DnsRecordType.DS)) {
                    ZoneKeysResult result = await ValidateUnsignedDelegationAsync(current, response, cancellationToken).ConfigureAwait(false);
                    if (result.Status == DnsSecValidationStatus.Insecure) return new DnsSecValidationResult(result.Status, result.Message, result.OverIterationLimit);
                    if (result.Status == DnsSecValidationStatus.Bogus) return DnsSecValidationResult.Bogus(result.Message);
                } else if (type != DnsRecordType.DS || current != canonicalName) {
                    // Nobody here can check a zone with only unknown algorithms, signed answer or not. Its DS records belong to the parent.
                    ZoneKeysResult keys = await GetZoneKeysAsync(current, cancellationToken).ConfigureAwait(false);
                    // Every proof further down depends on these keys.
                    if (keys.Status != DnsSecValidationStatus.Secure) return new DnsSecValidationResult(keys.Status, keys.Message, keys.OverIterationLimit);
                }
            }
            return boundary != null
                ? DnsSecValidationResult.Bogus($"The configured trust-anchor zone {boundary} has no authenticated answer or unsigned child delegation proof.")
                : DnsSecValidationResult.Indeterminate("The answer was unsigned and no secure unsigned delegation proof was found.");
        }

        /// <summary>The walk and the key check of a zone need the same DS answer. A failed lookup is not kept.</summary>
        private async Task<DnsResponse> LookupDsAsync(string zone, CancellationToken cancellationToken) {
            if (_dsResponses.TryGetValue(zone, out DnsResponse? known)) {
                return known;
            }
            DnsResponse response = await _lookup(zone, DnsRecordType.DS, cancellationToken).ConfigureAwait(false);
            if (response.Status == DnsResponseCode.NoError) {
                _dsResponses[zone] = response;
            }
            return response;
        }

        private DnsSecValidationResult VerifyRrset(DnsResponse response, RrsetKey rrset,
            IEnumerable<DnsSecSignature> signatures, IReadOnlyCollection<DnsSecKey> keys) {
            bool supported = false;
            bool timeFailure = false;
            bool signerScopeFailure = false;
            foreach (DnsSecSignature signature in signatures) {
                int signerLabels = DnsWireNameCodec.CanonicalLabels(signature.SignerName).Length;
                if (!IsNameWithinZone(rrset.Name, signature.SignerName) || signature.Labels < signerLabels) {
                    signerScopeFailure = true;
                    continue;
                }
                DnsSecKey[] candidates = keys.Where(key => key.KeyTag == signature.KeyTag && key.Algorithm == signature.Algorithm
                    && string.Equals(key.Name, signature.SignerName, StringComparison.Ordinal)).ToArray();
                if (candidates.Length == 0
                    || !DnsSecCrypto.IsSupportedAlgorithm(signature.Algorithm, _signatureVerifier)) continue;
                supported = true;
                if (!DnsSecWire.SignatureTimeIsValid(signature, ValidationTime)) {
                    timeFailure = true;
                    continue;
                }
                if (LimitReached) {
                    return DnsSecValidationResult.Bogus(LimitMessage);
                }
                byte[] data;
                try {
                    data = DnsSecWire.BuildSignedData(response.WireMessage, signature, DnsSecWire.Records(response));
                } catch (DnsClientException ex) {
                    return DnsSecValidationResult.Bogus(ex.Message);
                }
                foreach (DnsSecKey key in candidates) {
                    if (LimitReached) {
                        return DnsSecValidationResult.Bogus(LimitMessage);
                    }
                    if (RecordVerification(DnsSecCrypto.Verify(key, data, signature.Signature, _signatureVerifier))) {
                        RecordAuthenticatedLifetime(response, rrset, signature);
                        return DnsSecValidationResult.Secure($"Validated {rrset.Name} {rrset.Type} with key tag {signature.KeyTag}.");
                    }
                }
            }
            if (timeFailure) return DnsSecValidationResult.Bogus($"Every supported signature for {rrset.Name} {rrset.Type} is outside its validity interval.");
            if (signerScopeFailure) return DnsSecValidationResult.Bogus(
                $"No RRSIG signer is an ancestor of the {rrset.Name} RRset owner.");
            return supported
                ? DnsSecValidationResult.Bogus($"The signature for {rrset.Name} {rrset.Type} failed cryptographic verification.")
                : DnsSecValidationResult.Indeterminate($"No supported signing algorithm/key was available for {rrset.Name} {rrset.Type}.");
        }

        // Unlike the RFC 5011 identity this includes the flags, which change the key tag and DS digest.
        private static string RecordIdentity(DnsSecKey key) => $"{key.Flags}:{Rfc5011Store.KeyIdentity(key)}";

        private bool LimitReached => _failedVerifications >= MaxFailedVerifications || _verifications >= MaxVerifications;

        private bool RecordVerification(bool succeeded) {
            _verifications++;
            if (!succeeded) {
                _failedVerifications++;
            }
            return succeeded;
        }

        private static List<DnsSecSignature> ReadSignatures(DnsResponse response, string owner,
            DnsRecordType type, ushort recordClass) {
            var result = new List<DnsSecSignature>();
            foreach (DnsWireResourceRecord record in DnsSecWire.Records(response)) {
                if (record.Type != DnsRecordType.RRSIG || record.Class != recordClass ||
                    !string.Equals(DnsWireNameCodec.Canonical(record.Name), owner, StringComparison.Ordinal)) continue;
                if (DnsSecWire.TryReadSignature(response.WireMessage, record, out DnsSecSignature signature) && signature.TypeCovered == type) result.Add(signature);
            }
            return result;
        }

        private static bool TryReadDs(byte[] message, DnsWireResourceRecord record, out ushort keyTag,
            out byte algorithm, out byte digestType, out byte[] digest) {
            keyTag = 0;
            algorithm = 0;
            digestType = 0;
            digest = Array.Empty<byte>();
            if (record.RdataLength < 5) return false;
            var reader = new DnsWireReader(message, record.RdataOffset, record.RdataOffset + record.RdataLength);
            keyTag = reader.ReadUInt16();
            algorithm = reader.ReadByte();
            digestType = reader.ReadByte();
            digest = reader.ReadBytes(reader.End - reader.Position);
            return digest.Length > 0;
        }

        private static string ToHex(byte[] value) => BitConverter.ToString(value).Replace("-", string.Empty);

        private readonly struct RrsetKey : IEquatable<RrsetKey> {
            internal RrsetKey(string name, DnsRecordType type, ushort recordClass) {
                Name = name;
                Type = type;
                Class = recordClass;
            }
            internal string Name { get; }
            internal DnsRecordType Type { get; }
            internal ushort Class { get; }
            public bool Equals(RrsetKey other) => Type == other.Type && Class == other.Class && string.Equals(Name, other.Name, StringComparison.Ordinal);
            public override bool Equals(object? obj) => obj is RrsetKey other && Equals(other);
            public override int GetHashCode() => (Name, Type, Class).GetHashCode();
        }

        private readonly struct ZoneKeysResult {
            internal ZoneKeysResult(DnsSecValidationStatus status, IReadOnlyCollection<DnsSecKey> keys, string message, bool overIterationLimit = false) {
                OverIterationLimit = overIterationLimit;
                Status = status;
                Keys = keys;
                Message = message;
            }
            internal DnsSecValidationStatus Status { get; }
            internal IReadOnlyCollection<DnsSecKey> Keys { get; }
            internal string Message { get; }
            internal bool OverIterationLimit { get; }
            internal static ZoneKeysResult Secure(IReadOnlyCollection<DnsSecKey> keys, string message) => new(DnsSecValidationStatus.Secure, keys, message);
            internal static ZoneKeysResult Insecure(string message) => new(DnsSecValidationStatus.Insecure, Array.Empty<DnsSecKey>(), message);
            internal static ZoneKeysResult Bogus(string message) => new(DnsSecValidationStatus.Bogus, Array.Empty<DnsSecKey>(), message);
            internal static ZoneKeysResult Indeterminate(string message) => new(DnsSecValidationStatus.Indeterminate, Array.Empty<DnsSecKey>(), message);
        }
    }
}
