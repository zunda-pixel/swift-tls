import SSLTLS

/// Stable TLS 1.3 stream-record size contracts for caller-owned destinations.
public enum TLSRecordSizing {
    public static let maximumApplicationDataByteCount =
        TLS13RecordProtector.maximumPlaintextByteCount
    public static let maximumCiphertextByteCount =
        TLS13RecordProtector.maximumCiphertextByteCount
    public static let maximumRecordByteCount =
        TLS13RecordProtector.recordHeaderByteCount
        + TLS13RecordProtector.maximumCiphertextByteCount
    public static let recordHeaderByteCount =
        TLS13RecordProtector.recordHeaderByteCount
    public static let authenticationTagByteCount =
        TLS13RecordProtector.authenticationTagByteCount
    public static let innerContentTypeByteCount = 1
    public static let closeNotifyRecordByteCount =
        recordHeaderByteCount + 2 + innerContentTypeByteCount
        + authenticationTagByteCount

    public static func encryptedApplicationRecordByteCount(
        plaintextByteCount: Int
    ) throws(TLSError) -> Int {
        guard plaintextByteCount >= 0,
              plaintextByteCount <= maximumApplicationDataByteCount else {
            throw .invalidConfiguration(
                reason: "application data exceeds the TLS record limit"
            )
        }
        return recordHeaderByteCount
            + plaintextByteCount
            + innerContentTypeByteCount
            + authenticationTagByteCount
    }

    public static func maximumInnerPlaintextByteCount(
        recordByteCount: Int
    ) throws(TLSError) -> Int {
        let overhead = recordHeaderByteCount + authenticationTagByteCount
        guard recordByteCount >= overhead + innerContentTypeByteCount else {
            throw .protocolFailure(reason: "TLSCiphertext record is too short")
        }
        guard recordByteCount <= maximumRecordByteCount else {
            throw .protocolFailure(reason: "TLSCiphertext record is too large")
        }
        return recordByteCount - overhead
    }

    /// Returns the exact destination size required to open this record when it
    /// carries TLSInnerPlaintext. Plaintext handshake and compatibility records
    /// return zero because the stream engine consumes them without a destination.
    public static func plaintextDestinationByteCount(
        forRecord record: Span<UInt8>
    ) throws(TLSError) -> Int {
        guard record.count >= recordHeaderByteCount else {
            throw .protocolFailure(reason: "TLS record header is incomplete")
        }
        let declaredPayloadByteCount =
            (Int(record[3]) << 8) | Int(record[4])
        guard declaredPayloadByteCount == record.count - recordHeaderByteCount else {
            throw .protocolFailure(reason: "TLS record length does not match its header")
        }
        guard record.count <= maximumRecordByteCount else {
            throw .protocolFailure(reason: "TLS record is too large")
        }
        guard record[0] == TLS13ContentType.applicationData.rawValue else {
            return 0
        }
        return try maximumInnerPlaintextByteCount(
            recordByteCount: record.count
        )
    }
}
