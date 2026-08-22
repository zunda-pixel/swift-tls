import SSLCore
import SSLTLS

/// The owned result of feeding bytes into a stream TLS session.
///
/// The canonical owner and its checked ranges are retained until a caller asks
/// for the compatibility arrays. Transport adapters should use the scoped
/// `forEach` borrows to avoid materializing an intermediate `[UInt8]`.
public struct TLSOutput: Sendable {
    private let storage: OwnedBytes
    private let bytesToSendRanges: ContiguousArray<Range<Int>>
    private let applicationDataRanges: ContiguousArray<Range<Int>>

    /// Bytes to write back to the peer. Accessing this compatibility property
    /// materializes a new array; transport adapters should use
    /// ``forEachBytesToSend(_:)``.
    public var bytesToSend: [UInt8] {
        materialize(ranges: bytesToSendRanges)
    }

    /// Decrypted application data. Accessing this compatibility property
    /// materializes a new array; transport adapters should use
    /// ``forEachApplicationData(_:)``.
    public var applicationData: [UInt8] {
        materialize(ranges: applicationDataRanges)
    }

    public let bytesToSendByteCount: Int
    public let applicationDataByteCount: Int
    public let handshakeComplete: Bool
    public let peerClosed: Bool
    public let sessionTicketReceived: Bool
    public let capabilityRequest: TLSCapabilityRequest?

    public init(
        bytesToSend: [UInt8] = [],
        applicationData: [UInt8] = [],
        handshakeComplete: Bool = false,
        peerClosed: Bool = false,
        sessionTicketReceived: Bool = false,
        capabilityRequest: TLSCapabilityRequest? = nil
    ) {
        var combined = [UInt8]()
        combined.reserveCapacity(bytesToSend.count + applicationData.count)
        combined.append(contentsOf: bytesToSend)
        combined.append(contentsOf: applicationData)

        var wireRanges = ContiguousArray<Range<Int>>()
        if !bytesToSend.isEmpty {
            wireRanges.append(0..<bytesToSend.count)
        }
        var plaintextRanges = ContiguousArray<Range<Int>>()
        if !applicationData.isEmpty {
            plaintextRanges.append(
                bytesToSend.count..<(bytesToSend.count + applicationData.count)
            )
        }
        self.init(
            storage: OwnedBytes(consuming: combined),
            bytesToSendRanges: wireRanges,
            applicationDataRanges: plaintextRanges,
            handshakeComplete: handshakeComplete,
            peerClosed: peerClosed,
            sessionTicketReceived: sessionTicketReceived,
            capabilityRequest: capabilityRequest
        )
    }

    /// Borrows each contiguous wire range synchronously from the canonical
    /// owner. A yielded span must not escape the closure.
    public borrowing func forEachBytesToSend<Failure: Error>(
        _ body: (Span<UInt8>) throws(Failure) -> Void
    ) throws(Failure) {
        try forEach(bytesToSendRanges, body)
    }

    /// Borrows each contiguous plaintext range synchronously from the
    /// canonical owner. A yielded span must not escape the closure.
    public borrowing func forEachApplicationData<Failure: Error>(
        _ body: (Span<UInt8>) throws(Failure) -> Void
    ) throws(Failure) {
        try forEach(applicationDataRanges, body)
    }

    init(
        storage: consuming OwnedBytes,
        bytesToSendRanges: consuming ContiguousArray<Range<Int>> = [],
        applicationDataRanges: consuming ContiguousArray<Range<Int>> = [],
        handshakeComplete: Bool = false,
        peerClosed: Bool = false,
        sessionTicketReceived: Bool = false,
        capabilityRequest: TLSCapabilityRequest? = nil
    ) {
        let wireByteCount = bytesToSendRanges.reduce(into: 0) {
            $0 += $1.count
        }
        let plaintextByteCount = applicationDataRanges.reduce(into: 0) {
            $0 += $1.count
        }
        self.storage = storage
        self.bytesToSendRanges = bytesToSendRanges
        self.applicationDataRanges = applicationDataRanges
        self.bytesToSendByteCount = wireByteCount
        self.applicationDataByteCount = plaintextByteCount
        self.handshakeComplete = handshakeComplete
        self.peerClosed = peerClosed
        self.sessionTicketReceived = sessionTicketReceived
        self.capabilityRequest = capabilityRequest
    }

    init(applicationData: consuming OwnedBytes) {
        var ranges = ContiguousArray<Range<Int>>()
        if !applicationData.isEmpty {
            ranges.append(0..<applicationData.count)
        }
        self.init(
            storage: applicationData,
            applicationDataRanges: ranges
        )
    }

    func settingCapabilityRequest(
        _ capabilityRequest: TLSCapabilityRequest
    ) -> TLSOutput {
        TLSOutput(
            storage: storage,
            bytesToSendRanges: bytesToSendRanges,
            applicationDataRanges: applicationDataRanges,
            handshakeComplete: handshakeComplete,
            peerClosed: peerClosed,
            sessionTicketReceived: sessionTicketReceived,
            capabilityRequest: capabilityRequest
        )
    }

    func settingPeerClosed() -> TLSOutput {
        TLSOutput(
            storage: storage,
            bytesToSendRanges: bytesToSendRanges,
            applicationDataRanges: applicationDataRanges,
            handshakeComplete: handshakeComplete,
            peerClosed: true,
            sessionTicketReceived: sessionTicketReceived,
            capabilityRequest: capabilityRequest
        )
    }

    private borrowing func forEach<Failure: Error>(
        _ ranges: borrowing ContiguousArray<Range<Int>>,
        _ body: (Span<UInt8>) throws(Failure) -> Void
    ) throws(Failure) {
        try storage.withBorrowedBytes { bytes throws(Failure) in
            var index = ranges.startIndex
            while index < ranges.endIndex {
                let range = ranges[index]
                try body(bytes.extracting(range))
                ranges.formIndex(after: &index)
            }
        }
    }

    private borrowing func materialize(
        ranges: borrowing ContiguousArray<Range<Int>>
    ) -> [UInt8] {
        var result = [UInt8]()
        let byteCount = ranges.reduce(into: 0) { $0 += $1.count }
        result.reserveCapacity(byteCount)
        forEach(ranges) { bytes in
            bytes.bytes.withUnsafeBytes { source in
                result.append(contentsOf: source)
            }
        }
        return result
    }
}

enum CanonicalTLSProjection {
    static func output(
        _ output: consuming TLS13HandshakeOutput
    ) throws(TLSError) -> TLSOutput {
        var bytesToSendRanges = ContiguousArray<Range<Int>>()
        var applicationDataRanges = ContiguousArray<Range<Int>>()
        var handshakeComplete = false

        for action in output.actions {
            switch action {
            case .emitRecordBytes(let range):
                bytesToSendRanges.append(range.offset..<range.endOffset)
            case .deliverApplicationData(let range, _):
                applicationDataRanges.append(range.offset..<range.endOffset)
            case .sendAlert:
                break
            case .handshakeComplete:
                handshakeComplete = true
            case .handshakeConfirmed, .earlyDataAccepted, .earlyDataRejected:
                break
            }
        }

        return TLSOutput(
            storage: output.bytes,
            bytesToSendRanges: bytesToSendRanges,
            applicationDataRanges: applicationDataRanges,
            handshakeComplete: handshakeComplete
        )
    }

    static func transition(
        _ transition: consuming TLS13StreamHandshakeTransition
    ) throws(TLSError) -> TLSOutput {
        switch consume transition {
        case .output(let output):
            return try self.output(output)
        case .suspended(let request, let output):
            return try self.output(output).settingCapabilityRequest(
                TLSCapabilityRequest(core: request)
            )
        }
    }

    static func bytesToSend(
        _ output: consuming TLS13HandshakeOutput
    ) throws(TLSError) -> [UInt8] {
        try self.output(output).bytesToSend
    }
}
