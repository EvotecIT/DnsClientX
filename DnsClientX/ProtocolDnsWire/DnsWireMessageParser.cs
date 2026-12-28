using System;

namespace DnsClientX {
    /// <summary>
    /// Represents a parsed DNS message header (wire format).
    /// </summary>
    public readonly record struct DnsWireHeaderInfo(
        bool IsTruncated,
        bool IsRecursionAvailable,
        bool IsRecursionDesired,
        DnsResponseCode ResponseCode,
        ushort QuestionCount,
        ushort AnswerCount,
        ushort AuthorityCount,
        ushort AdditionalCount,
        ushort TransactionId,
        bool IsResponse,
        int OperationCode,
        bool IsAuthoritativeAnswer,
        bool AuthenticData,
        bool CheckingDisabled);

    /// <summary>Represents a parsed DNS question.</summary>
    public readonly record struct DnsWireQuestionInfo(string Name, ushort Type, ushort Class);

    /// <summary>
    /// Represents basic EDNS (OPT) information extracted from a DNS message (wire format).
    /// </summary>
    public readonly record struct DnsWireEdnsInfo(bool Supported, int UdpPayloadSize);

	    /// <summary>
	    /// Provides lightweight, safe parsing helpers for DNS wire-format messages.
	    /// </summary>
	    public static class DnsWireMessageParser {
	        private const int DnsHeaderLength = 12;
	        private const int QuestionTypeAndClassLength = 4;
	        private const int MaxNameLength = 255;
	        private const int FlagsOffset = 2;
	        private const int QuestionCountOffset = 4;
	        private const int AnswerCountOffset = 6;
	        private const int AuthorityCountOffset = 8;
	        private const int AdditionalCountOffset = 10;
	        private const ushort TcFlag = 0x0200;
	        private const ushort RdFlag = 0x0100;
	        private const ushort RaFlag = 0x0080;
	        private const ushort RcodeMask = 0x000F;
	        private const byte CompressionPointerMask = 0xC0;
	        private const byte CompressionPointerValue = 0xC0;
	        private const byte MaxLabelLength = 63;

        /// <summary>
        /// Attempts to parse the DNS message header (flags and section counts).
        /// </summary>
        /// <param name="data">Raw DNS message bytes.</param>
        /// <param name="header">Parsed header fields.</param>
        /// <returns><c>true</c> when the header was parsed; otherwise <c>false</c>.</returns>
	        public static bool TryParseHeader(byte[]? data, out DnsWireHeaderInfo header) {
	            header = default;
	            if (data == null || data.Length < DnsHeaderLength) {
	                return false;
	            }

	            ushort flags = ReadUInt16At(data, FlagsOffset);
	            ushort qd = ReadUInt16At(data, QuestionCountOffset);
	            ushort an = ReadUInt16At(data, AnswerCountOffset);
	            ushort ns = ReadUInt16At(data, AuthorityCountOffset);
	            ushort ar = ReadUInt16At(data, AdditionalCountOffset);

	            header = new DnsWireHeaderInfo(
	                IsTruncated: (flags & TcFlag) != 0,
	                IsRecursionAvailable: (flags & RaFlag) != 0,
	                IsRecursionDesired: (flags & RdFlag) != 0,
	                ResponseCode: (DnsResponseCode)(flags & RcodeMask),
	                QuestionCount: qd,
	                AnswerCount: an,
	                AuthorityCount: ns,
	                AdditionalCount: ar,
	                TransactionId: ReadUInt16At(data, 0),
	                IsResponse: (flags & 0x8000) != 0,
	                OperationCode: (flags >> 11) & 0x0F,
	                IsAuthoritativeAnswer: (flags & 0x0400) != 0,
	                AuthenticData: (flags & 0x0020) != 0,
	                CheckingDisabled: (flags & 0x0010) != 0);

	            return true;
        }

        /// <summary>Attempts to parse a question by zero-based index.</summary>
        public static bool TryParseQuestion(byte[]? data, int index, out DnsWireQuestionInfo question) {
            question = default;
            if (data == null || data.Length < DnsHeaderLength || index < 0) return false;
            ushort questionCount = ReadUInt16At(data, QuestionCountOffset);
            if (index >= questionCount) return false;
            try {
                var reader = new DnsWireReader(data, DnsHeaderLength);
                for (int i = 0; i <= index; i++) {
                    string name = reader.ReadName();
                    ushort type = reader.ReadUInt16();
                    ushort queryClass = reader.ReadUInt16();
                    if (i == index) {
                        question = new DnsWireQuestionInfo(DnsWireNameCodec.TrimTrailingRootDot(name), type, queryClass);
                        return true;
                    }
                }
            } catch (DnsClientException) {
                return false;
            }
            return false;
        }

        /// <summary>
        /// Attempts to locate an EDNS OPT record and extract the advertised UDP payload size.
        /// </summary>
        /// <param name="data">Raw DNS message bytes.</param>
        /// <param name="edns">Parsed EDNS info.</param>
        /// <returns>
        /// <c>true</c> when parsing succeeded (even if EDNS is not present); otherwise <c>false</c> for malformed messages.
        /// </returns>
        public static bool TryParseEdns(byte[]? data, out DnsWireEdnsInfo edns) {
            edns = default;
            if (data == null || data.Length < DnsHeaderLength) {
                return false;
            }

            int offset = QuestionCountOffset;
            if (!TryReadUInt16(data, ref offset, out var qd)) {
                return false;
            }
            if (!TryReadUInt16(data, ref offset, out var an)) {
                return false;
            }
            if (!TryReadUInt16(data, ref offset, out var ns)) {
                return false;
            }
            if (!TryReadUInt16(data, ref offset, out var ar)) {
                return false;
            }

            offset = DnsHeaderLength;
            for (int i = 0; i < qd; i++) {
                if (!TrySkipName(data, ref offset)) {
                    return false;
                }
                if (offset + QuestionTypeAndClassLength > data.Length) {
                    return false;
                }
                offset += QuestionTypeAndClassLength; // QTYPE + QCLASS
            }

            int rrCount = an + ns + ar;
            bool sawOpt = false;
            for (int i = 0; i < rrCount; i++) {
                if (!TrySkipName(data, ref offset)) {
                    return false;
                }
                if (!TryReadUInt16(data, ref offset, out var type)) {
                    return false;
                }
                if (!TryReadUInt16(data, ref offset, out var rrClass)) {
                    return false;
                }
                if (!TryReadUInt32(data, ref offset, out _)) {
                    return false;
                }
                if (!TryReadUInt16(data, ref offset, out var rdlen)) {
                    return false;
                }
                if (offset + rdlen > data.Length) {
                    return false;
                }

                if (type == (ushort)DnsRecordType.OPT) {
                    if (i < an + ns || sawOpt) return false;
                    sawOpt = true;
                    edns = new DnsWireEdnsInfo(Supported: true, UdpPayloadSize: rrClass);
                }

                offset += rdlen;
            }

            if (offset != data.Length) return false;
            if (!sawOpt) edns = new DnsWireEdnsInfo(Supported: false, UdpPayloadSize: 0);
            return true;
        }

        /// <summary>Safely checks whether an OPT record contains a specific EDNS option code.</summary>
        internal static bool TryContainsEdnsOption(byte[]? data, ushort optionCode, out bool contains) {
            bool parsed = TryReadEdns(data, optionCode, out byte[]? value, out _);
            contains = value != null;
            return parsed;
        }

        /// <summary>Reads the first EDNS option with the given code. False when it is absent or the message is malformed.</summary>
        internal static bool TryReadEdnsOption(byte[]? data, ushort optionCode, out byte[]? value) =>
            TryReadEdns(data, optionCode, out value, out _) && value != null;

        /// <summary>Reads the response code including the upper bits from the OPT record. False without an OPT record.</summary>
        internal static bool TryReadExtendedResponseCode(byte[]? data, out int responseCode) {
            responseCode = 0;
            if (!TryReadEdns(data, 0, out _, out uint? optTtl) || optTtl == null) {
                return false;
            }
            responseCode = (int)(optTtl.Value >> 24) << 4 | (data![FlagsOffset + 1] & RcodeMask);
            return true;
        }

        private static bool TryReadEdns(byte[]? data, ushort optionCode, out byte[]? value, out uint? optTtl) {
            value = null;
            optTtl = null;
            if (data == null || data.Length < DnsHeaderLength) return false;

            int offset = QuestionCountOffset;
            if (!TryReadUInt16(data, ref offset, out ushort qd)
                || !TryReadUInt16(data, ref offset, out ushort an)
                || !TryReadUInt16(data, ref offset, out ushort ns)
                || !TryReadUInt16(data, ref offset, out ushort ar)) return false;

            offset = DnsHeaderLength;
            for (int index = 0; index < qd; index++) {
                if (!TrySkipName(data, ref offset) || offset + QuestionTypeAndClassLength > data.Length) return false;
                offset += QuestionTypeAndClassLength;
            }

            int recordCount = an + ns + ar;
            bool sawOpt = false;
            for (int index = 0; index < recordCount; index++) {
                int owner = offset;
                if (!TrySkipName(data, ref offset)
                    || !TryReadUInt16(data, ref offset, out ushort type)
                    || !TryReadUInt16(data, ref offset, out _)
                    || !TryReadUInt32(data, ref offset, out uint ttl)
                    || !TryReadUInt16(data, ref offset, out ushort length)
                    || offset + length > data.Length) return false;

                int end = offset + length;
                if (type == (ushort)DnsRecordType.OPT) {
                    // The owner has to be the root name (RFC 6891 section 6.1.2).
                    if (index < an + ns || sawOpt || data[owner] != 0) {
                        return false;
                    }
                    sawOpt = true;
                    optTtl = ttl;
                    while (offset < end) {
                        if (!TryReadUInt16(data, ref offset, out ushort code)
                            || !TryReadUInt16(data, ref offset, out ushort optionLength)
                            || offset + optionLength > end) return false;
                        if (code == optionCode && value == null) {
                            value = new byte[optionLength];
                            Buffer.BlockCopy(data, offset, value, 0, optionLength);
                        }
                        offset += optionLength;
                    }
                } else {
                    offset = end;
                }
            }

            return offset == data.Length;
        }

	        internal static bool TrySkipName(byte[] buffer, ref int offset) {
	            int start = offset;
	            while (true) {
	                if (buffer == null || offset < 0 || offset >= buffer.Length) {
                    return false;
                }

                var len = buffer[offset++];
                if (len == 0) {
                    return true;
                }

	                // Compression pointer (RFC 1035 4.1.4): 2 bytes total.
	                if ((len & CompressionPointerMask) == CompressionPointerValue) {
	                    if (offset >= buffer.Length) {
	                        return false;
	                    }
	                    offset++;
	                    return true;
	                }

	                if (len > MaxLabelLength) {
	                    return false;
	                }

                if (offset + len > buffer.Length) {
                    return false;
                }

                offset += len;
                // The closing root label or a pointer still follows.
                if (offset - start >= MaxNameLength) {
                    return false;
                }
            }
        }

	        private static bool TryReadUInt16(byte[] buffer, ref int offset, out ushort value) {
	            value = 0;
	            if (buffer == null || offset < 0 || offset + 2 > buffer.Length) {
	                return false;
	            }

	            value = ReadUInt16At(buffer, offset);
	            offset += 2;
	            return true;
	        }

	        private static bool TryReadUInt32(byte[] buffer, ref int offset, out uint value) {
            value = 0;
	            if (buffer == null || offset < 0 || offset + 4 > buffer.Length) {
	                return false;
	            }

	            value = ((uint)buffer[offset] << 24)
	                    | ((uint)buffer[offset + 1] << 16)
	                    | ((uint)buffer[offset + 2] << 8)
	                    | buffer[offset + 3];
	            offset += 4;
	            return true;
	        }

	        private static ushort ReadUInt16At(byte[] buffer, int offset) {
	            return (ushort)(((ushort)buffer[offset] << 8) | buffer[offset + 1]);
	        }
	    }
}
