import TLS
import NetworkingCore
import SSLCrypto

@main
struct FacadeValidationCommand {
    static func main() {
        do {
            try runValidation()
            print("swift-tls facade validation: ok")
        } catch {
            // Embedded Swift does not support generic interpolation of any Error.
            print("swift-tls facade validation: failed")
            fatalError("swift-tls facade validation failed")
        }
    }

    private static func runValidation() throws {
        // Keep the primitive provider in the executable link graph. The
        // facade's provider is intentionally supplied by swift-ssl.
        _ = MemoryLayout<SHA256Context>.size

        let probeClient = try TLSClient(
            configuration: TLSConfiguration(
                serverName: "validation.invalid",
                verifyPeer: false
            )
        )
        let clientHello = try probeClient.startHandshake()
        guard !clientHello.isEmpty else {
            throw ValidationFailure.emptyClientHello
        }

        var rejectedMalformedRecord = false
        do {
            _ = try probeClient.receive([0xFF].span)
        } catch {
            rejectedMalformedRecord = true
        }
        guard rejectedMalformedRecord else {
            throw ValidationFailure.malformedRecordAccepted
        }

        let identity = validRawIdentity()
        let server = try TLSServer(configuration: TLSConfiguration(
            verifyPeer: false,
            identity: identity,
            certificateTypes: .rawPublicKey,
            requireClientCertificate: true
        ))
        let client = try TLSClient(configuration: TLSConfiguration(
            verifyPeer: false,
            identity: identity,
            certificateTypes: .rawPublicKey
        ))
        try completeRawHandshake(client: client, server: server)
        guard client.isEstablished, server.isEstablished else {
            throw ValidationFailure.handshakeDidNotEstablish
        }

        let plaintext = ContiguousArray("swift-tls facade application data".utf8)
        let recordByteCount = try TLSRecordSizing.encryptedApplicationRecordByteCount(
            plaintextByteCount: plaintext.count
        )

        // Each `_unsafeStart` borrow below points into a local initialized
        // ContiguousArray sized by positive, checked TLSRecordSizing counts;
        // each synchronous closure keeps the pointer nonescaping and local to
        // this thread.
        var undersizedRecord = ContiguousArray<UInt8>(
            repeating: 0xA5,
            count: recordByteCount - 1
        )
        do {
            _ = try undersizedRecord.withUnsafeMutableBufferPointer { buffer in
                var destination = MutableSpan(
                    _unsafeStart: buffer.baseAddress!,
                    count: buffer.count
                )
                return try client.send(plaintext.span, into: &destination)
            }
            throw ValidationFailure.undersizedRecordAccepted
        } catch let error as TLSError {
            guard error == .outputBufferTooSmall(
                required: recordByteCount,
                actual: recordByteCount - 1
            ) else {
                throw ValidationFailure.unexpectedRecordDestinationError
            }
        }
        guard client.isEstablished,
              undersizedRecord.allSatisfy({ $0 == 0xA5 }) else {
            throw ValidationFailure.failedRecordDestinationMutated
        }

        var encrypted = ContiguousArray<UInt8>(
            repeating: 0,
            count: recordByteCount
        )
        let writtenByteCount = try encrypted.withUnsafeMutableBufferPointer { buffer in
            var destination = MutableSpan(
                _unsafeStart: buffer.baseAddress!,
                count: buffer.count
            )
            return try client.send(plaintext.span, into: &destination)
        }
        guard writtenByteCount == recordByteCount else {
            throw ValidationFailure.recordByteCountMismatch
        }

        let innerByteCount = try TLSRecordSizing.maximumInnerPlaintextByteCount(
            recordByteCount: recordByteCount
        )
        var opened = ContiguousArray<UInt8>(repeating: 0, count: innerByteCount)
        let openedResult = try opened.withUnsafeMutableBufferPointer { buffer in
            var destination = MutableSpan(
                _unsafeStart: buffer.baseAddress!,
                count: buffer.count
            )
            return try server.receive(
                encrypted.span,
                applicationDataInto: &destination
            )
        }
        guard openedResult.applicationDataByteCount == plaintext.count,
              Array(opened.prefix(plaintext.count)) == Array(plaintext),
              server.isEstablished else {
            throw ValidationFailure.applicationDataMismatch
        }

        var undersizedClose = ContiguousArray<UInt8>(
            repeating: 0xA5,
            count: TLSRecordSizing.closeNotifyRecordByteCount - 1
        )
        do {
            _ = try undersizedClose.withUnsafeMutableBufferPointer { buffer in
                var destination = MutableSpan(
                    _unsafeStart: buffer.baseAddress!,
                    count: buffer.count
                )
                return try server.close(into: &destination)
            }
            throw ValidationFailure.undersizedCloseAccepted
        } catch let error as TLSError {
            guard error == .outputBufferTooSmall(
                required: TLSRecordSizing.closeNotifyRecordByteCount,
                actual: TLSRecordSizing.closeNotifyRecordByteCount - 1
            ) else {
                throw ValidationFailure.unexpectedCloseDestinationError
            }
        }
        guard server.isEstablished,
              undersizedClose.allSatisfy({ $0 == 0xA5 }) else {
            throw ValidationFailure.failedCloseDestinationMutated
        }

        var closeRecord = ContiguousArray<UInt8>(
            repeating: 0,
            count: TLSRecordSizing.closeNotifyRecordByteCount
        )
        let closeByteCount = try closeRecord.withUnsafeMutableBufferPointer { buffer in
            var destination = MutableSpan(
                _unsafeStart: buffer.baseAddress!,
                count: buffer.count
            )
            return try server.close(into: &destination)
        }
        guard closeByteCount == TLSRecordSizing.closeNotifyRecordByteCount,
              !server.isEstablished else {
            throw ValidationFailure.closeDidNotTerminateSender
        }

        var closePlaintext = ContiguousArray<UInt8>(
            repeating: 0,
            count: try TLSRecordSizing.maximumInnerPlaintextByteCount(
                recordByteCount: closeByteCount
            )
        )
        let closeResult = try closePlaintext.withUnsafeMutableBufferPointer { buffer in
            var destination = MutableSpan(
                _unsafeStart: buffer.baseAddress!,
                count: buffer.count
            )
            return try client.receive(
                closeRecord.span,
                applicationDataInto: &destination
            )
        }
        guard closeResult.applicationDataByteCount == 0,
              closeResult.output.peerClosed,
              closeResult.output.bytesToSendByteCount
                  == TLSRecordSizing.closeNotifyRecordByteCount,
              !client.isEstablished else {
            throw ValidationFailure.closeDidNotTerminateReceiver
        }
    }
}

private enum ValidationFailure: Error {
    case emptyClientHello
    case malformedRecordAccepted
    case handshakeDidNotEstablish
    case unexpectedCapabilityRequest
    case handshakeStalled
    case undersizedRecordAccepted
    case unexpectedRecordDestinationError
    case failedRecordDestinationMutated
    case recordByteCountMismatch
    case applicationDataMismatch
    case undersizedCloseAccepted
    case unexpectedCloseDestinationError
    case failedCloseDestinationMutated
    case closeDidNotTerminateSender
    case closeDidNotTerminateReceiver
}

private func completeRawHandshake(
    client: TLSClient,
    server: TLSServer
) throws {
    var clientToServer = try splitTLSRecords(
        ContiguousArray(try client.startHandshake())
    )
    var serverToClient: [ContiguousArray<UInt8>] = []
    var iterations = 0
    while !client.isEstablished || !server.isEstablished {
        iterations += 1
        guard iterations < 64 else {
            throw ValidationFailure.handshakeStalled
        }
        if !clientToServer.isEmpty {
            let record = clientToServer.removeFirst()
            let output = try server.receiveStep(record.span)
            guard output.capabilityRequest == nil else {
                throw ValidationFailure.unexpectedCapabilityRequest
            }
            serverToClient.append(contentsOf: try splitTLSRecords(
                ContiguousArray(output.bytesToSend)
            ))
        } else if !serverToClient.isEmpty {
            let record = serverToClient.removeFirst()
            let output = try client.receiveStep(record.span)
            guard output.capabilityRequest == nil else {
                throw ValidationFailure.unexpectedCapabilityRequest
            }
            clientToServer.append(contentsOf: try splitTLSRecords(
                ContiguousArray(output.bytesToSend)
            ))
        } else {
            throw ValidationFailure.handshakeStalled
        }
    }
}

private func splitTLSRecords(
    _ bytes: ContiguousArray<UInt8>
) throws -> [ContiguousArray<UInt8>] {
    var result: [ContiguousArray<UInt8>] = []
    var offset = 0
    while offset < bytes.count {
        guard bytes.count - offset >= 5 else {
            throw ValidationFailure.handshakeStalled
        }
        let payloadByteCount =
            (Int(bytes[offset + 3]) << 8) | Int(bytes[offset + 4])
        let recordByteCount = 5 + payloadByteCount
        guard recordByteCount <= bytes.count - offset else {
            throw ValidationFailure.handshakeStalled
        }
        var record = ContiguousArray<UInt8>()
        record.reserveCapacity(recordByteCount)
        for index in offset..<(offset + recordByteCount) {
            record.append(bytes[index])
        }
        result.append(record)
        offset += recordByteCount
    }
    return result
}

private func validRawIdentity() -> TLSIdentity {
    TLSIdentity(
        privateKey: [
            0x9D, 0x61, 0xB1, 0x9D, 0xEF, 0xFD, 0x5A, 0x60,
            0xBA, 0x84, 0x4A, 0xF4, 0x92, 0xEC, 0x2C, 0xC4,
            0x44, 0x49, 0xC5, 0x69, 0x7B, 0x32, 0x69, 0x19,
            0x70, 0x3B, 0xAC, 0x03, 0x1C, 0xAE, 0x7F, 0x60,
        ],
        keyType: .ed25519,
        certificateChain: [],
        rawPublicKey: Certificate(der: [
            0x30, 0x2A,
            0x30, 0x05, 0x06, 0x03, 0x2B, 0x65, 0x70,
            0x03, 0x21, 0x00,
            0xD7, 0x5A, 0x98, 0x01, 0x82, 0xB1, 0x0A, 0xB7,
            0xD5, 0x4B, 0xFE, 0xD3, 0xC9, 0x64, 0x07, 0x3A,
            0x0E, 0xE1, 0x72, 0xF3, 0xDA, 0xA6, 0x23, 0x25,
            0xAF, 0x02, 0x1A, 0x68, 0xF7, 0x07, 0x51, 0x1A,
        ])
    )
}
