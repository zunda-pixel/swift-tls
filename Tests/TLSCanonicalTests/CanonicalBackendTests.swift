import Testing
import TLS
import DTLSWireCore
import SSLCrypto
import Synchronization

@Test
func dtlsFacadeTransfersApplicationDataInBothDirections() throws {
    let identity = validP256Identity()
    let configuration = DTLSConfiguration(identity: identity)
    let client = try DTLSClient(configuration: configuration)
    let server = try DTLSServer(configuration: configuration)
    let remoteAddress = ContiguousArray<UInt8>([127, 0, 0, 1, 0x1F, 0x90])
    try completeDTLSHandshake(
        client: client,
        server: server,
        remoteAddress: remoteAddress
    )

    let clientPayload = ContiguousArray("client DTLS payload".utf8)
    let clientDatagram = try client.send(clientPayload.span)
    #expect(clientDatagram.count == clientPayload.count + 37)
    let serverOutput = try server.receive(
        clientDatagram.span,
        from: remoteAddress.span
    )
    #expect(serverOutput.applicationData == Array(clientPayload))
    #expect(serverOutput.datagramsToSend.isEmpty)
    #expect(serverOutput.anomalies.isEmpty)

    let serverPayload = ContiguousArray("server DTLS payload".utf8)
    let serverDatagram = try server.send(serverPayload.span)
    #expect(serverDatagram.count == serverPayload.count + 37)
    let clientOutput = try client.receive(serverDatagram.span)
    #expect(clientOutput.applicationData == Array(serverPayload))
    #expect(clientOutput.datagramsToSend.isEmpty)
    #expect(clientOutput.anomalies.isEmpty)
}

@Test
func dtlsFacadeRejectsTamperedApplicationData() throws {
    let identity = validP256Identity()
    let configuration = DTLSConfiguration(identity: identity)
    let client = try DTLSClient(configuration: configuration)
    let server = try DTLSServer(configuration: configuration)
    let remoteAddress = ContiguousArray<UInt8>([127, 0, 0, 1, 0x1F, 0x90])
    try completeDTLSHandshake(
        client: client,
        server: server,
        remoteAddress: remoteAddress
    )

    let payload = ContiguousArray("authenticated payload".utf8)
    var tampered = ContiguousArray(try client.send(payload.span))
    tampered[tampered.index(before: tampered.endIndex)] ^= 0x01

    let output = try server.receive(tampered.span, from: remoteAddress.span)
    #expect(output.applicationData.isEmpty)
    #expect(output.datagramsToSend.isEmpty)
    #expect(output.anomalies == [.authenticationFailed])
}

@Test
func dtlsCookieRetryKeepsHandshakeMessageSequenceMonotonic() throws {
    let identity = validP256Identity()
    let client = try DTLSClient(configuration: DTLSConfiguration(identity: identity))
    let server = try DTLSServer(configuration: DTLSConfiguration(identity: identity))
    let remoteAddress = ContiguousArray<UInt8>([127, 0, 0, 1, 0x1F, 0x90])

    #expect(try server.startHandshake().isEmpty)
    let initialClientHello = try #require(client.startHandshake().first)
    let initialMessage = try decodeDTLSHandshakeDatagram(initialClientHello)
    #expect(initialMessage.header.messageType == .clientHello)
    #expect(initialMessage.header.messageSeq == 0)

    let helloVerifyOutput = try server.receive(
        ContiguousArray(initialClientHello).span,
        from: remoteAddress.span
    )
    let helloVerifyDatagram = try #require(helloVerifyOutput.datagramsToSend.first)
    let helloVerifyMessage = try decodeDTLSHandshakeDatagram(helloVerifyDatagram)
    #expect(helloVerifyMessage.header.messageType == .helloVerifyRequest)
    #expect(helloVerifyMessage.header.messageSeq == 0)
    let helloVerifyCookie = try decodeHelloVerifyRequestCookie(helloVerifyMessage.body)

    let retryOutput = try client.receive(ContiguousArray(helloVerifyDatagram).span)
    let retryDatagram = try #require(retryOutput.datagramsToSend.first)
    let retryMessage = try decodeDTLSHandshakeDatagram(retryDatagram)
    #expect(retryMessage.header.messageType == .clientHello)
    #expect(retryMessage.header.messageSeq == 1)
    #expect(try DTLSClientHello.decode(from: retryMessage.body).cookie == helloVerifyCookie)

    let serverFlight = try server.receive(
        ContiguousArray(retryDatagram).span,
        from: remoteAddress.span
    )
    let firstServerFlightDatagram = try #require(serverFlight.datagramsToSend.first)
    let firstServerFlightMessage = try decodeDTLSHandshakeDatagram(firstServerFlightDatagram)
    #expect(firstServerFlightMessage.header.messageType == .serverHello)
    #expect(firstServerFlightMessage.header.messageSeq == 1)

    var clientToServer: [[UInt8]] = []
    var serverToClient = serverFlight.datagramsToSend
    var iterations = 0
    while !client.isEstablished || !server.isEstablished {
        iterations += 1
        guard iterations < 64 else {
            throw TLSError.protocolFailure(reason: "DTLS handshake exceeded the test flight limit")
        }
        if !serverToClient.isEmpty {
            let datagram = serverToClient.removeFirst()
            let output = try client.receive(ContiguousArray(datagram).span)
            clientToServer.append(contentsOf: output.datagramsToSend)
        } else if !clientToServer.isEmpty {
            let datagram = clientToServer.removeFirst()
            let output = try server.receive(
                ContiguousArray(datagram).span,
                from: remoteAddress.span
            )
            serverToClient.append(contentsOf: output.datagramsToSend)
        } else {
            throw TLSError.protocolFailure(reason: "DTLS handshake stalled before establishment")
        }
    }
}

@Test
func rawPublicKeyTrustRootsAreValidatedAtTheFacadeBoundary() throws {
    let rawPublicKey = deterministicEd25519SubjectPublicKeyInfo()
    let configuration = TLSConfiguration(
        verifyPeer: true,
        trustRoots: TLSTrustRoots(
            rawPublicKeys: [Certificate(der: rawPublicKey)]
        ),
        certificateTypes: .rawPublicKey
    )
    _ = try TLSClient(configuration: configuration)
}

@Test
func streamRejectsApplicationDataBeforeHandshake() throws {
    let client = try TLSClient(configuration: TLSConfiguration(
        verifyPeer: false,
        certificateTypes: TLSCertificateTypes(
            local: [.x509],
            peer: [.rawPublicKey]
        )
    ))
    do {
        _ = try client.send(ContiguousArray<UInt8>().span)
        Issue.record("send unexpectedly succeeded before handshake")
    } catch let error {
        #expect(error == .handshakeNotComplete)
    }
}

@Test
func malformedRawPublicKeyTrustRootFailsClosed() {
    let configuration = TLSConfiguration(
        verifyPeer: true,
        trustRoots: TLSTrustRoots(
            rawPublicKeys: [Certificate(der: [0x30, 0x00])]
        ),
        certificateTypes: .rawPublicKey
    )
    #expect(throws: TLSError.self) {
        _ = try TLSClient(configuration: configuration)
    }
}

@Test
func rawIdentityPrivateKeyMismatchFailsBeforeHandshake() {
    let identity = TLSIdentity(
        privateKey: [UInt8](repeating: 0, count: 32),
        keyType: .ed25519,
        certificateChain: [],
        rawPublicKey: Certificate(der: deterministicEd25519SubjectPublicKeyInfo())
    )
    let configuration = TLSConfiguration(
        verifyPeer: false,
        identity: identity,
        certificateTypes: .rawPublicKey,
        requireClientCertificate: true
    )
    #expect(throws: TLSError.self) {
        _ = try TLSServer(configuration: configuration)
    }
}

@Test
func rawServerIdentityCanAuthenticateAnX509Peer() throws {
    let identity = validRawIdentity()
    let configuration = TLSConfiguration(
        verifyPeer: false,
        identity: identity,
        certificateTypes: TLSCertificateTypes(
            local: [.rawPublicKey],
            peer: [.x509]
        )
    )
    _ = try TLSServer(configuration: configuration)
}

@Test
func validRawServerIdentityInitializes() throws {
    _ = try TLSServer(configuration: TLSConfiguration(
        verifyPeer: false,
        identity: validRawIdentity(),
        certificateTypes: .rawPublicKey
    ))
}

@Test
func deterministicEd25519FixtureMatchesCanonicalPrimitive() throws {
    let seed = validRawIdentity().privateKey
    #expect(seed == [
        0x9D, 0x61, 0xB1, 0x9D, 0xEF, 0xFD, 0x5A, 0x60,
        0xBA, 0x84, 0x4A, 0xF4, 0x92, 0xEC, 0x2C, 0xC4,
        0x44, 0x49, 0xC5, 0x69, 0x7B, 0x32, 0x69, 0x19,
        0x70, 0x3B, 0xAC, 0x03, 0x1C, 0xAE, 0x7F, 0x60,
    ])
    let ownedSeed = ContiguousArray(seed)
    let directKey = try Ed25519PrivateKey(seed: ownedSeed.span)
    let derived = try directKey.publicKey()
    #expect(Array(derived) == Array(deterministicEd25519SubjectPublicKeyInfo().dropFirst(12)))
}

@Test
func x509PeerAuthenticationCannotBeEnabledWithoutTrustPolicy() {
    let configuration = TLSConfiguration(
        verifyPeer: true,
        identity: validRawIdentity(),
        certificateTypes: TLSCertificateTypes(
            local: [.rawPublicKey],
            peer: [.x509]
        ),
        requireClientCertificate: true
    )
    #expect(throws: TLSError.self) {
        _ = try TLSServer(configuration: configuration)
    }
}

@Test
func streamFacadeCompletesRawKeyHandshakeAndTransfersApplicationData() throws {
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
    #expect(client.isEstablished)
    #expect(server.isEstablished)

    let plaintext = ContiguousArray("swift-tls application data".utf8)
    let encrypted = try client.send(plaintext.span)
    let received = try server.receive(ContiguousArray(encrypted).span)
    #expect(received.applicationData == Array(plaintext))
}

@Test
func streamFacadeResumesExternalCredentialAndSignatureCapabilities() throws {
    let identity = validRawIdentity()
    let server = try TLSServer(configuration: TLSConfiguration(
        alpnProtocols: ["http/1.1"],
        verifyPeer: false,
        identity: nil,
        certificateTypes: .rawPublicKey
    ))
    let client = try TLSClient(configuration: TLSConfiguration(
        alpnProtocols: ["http/1.1"],
        verifyPeer: false,
        identity: identity,
        certificateTypes: .rawPublicKey
    ))

    var clientToServer = try splitTLSRecords(
        ContiguousArray(try client.startHandshake())
    )
    let clientHello = try #require(clientToServer.first)
    clientToServer.removeFirst()
    let credentialOutput = try server.receiveStep(clientHello.span)
    guard case .credentialSelection(let credentialRequest)? =
        credentialOutput.capabilityRequest
    else {
        throw TLSError.protocolFailure(
            reason: "external server did not request a credential"
        )
    }

    let credential = TLSCredential(
        identifier: identity.credentialIdentifier,
        rawPublicKey: identity.rawPublicKey,
        certificateType: .rawPublicKey,
        signatureScheme: .ed25519
    )
    let signatureOutput = try server.resume(
        .credentialSelected(credentialRequest.token, credential)
    )
    guard case .signature(let signatureRequest)? =
        signatureOutput.capabilityRequest
    else {
        throw TLSError.protocolFailure(
            reason: "external server did not request a signature"
        )
    }

    let seed = ContiguousArray(identity.privateKey)
    let privateKey = try Ed25519PrivateKey(seed: seed.span)
    let message = ContiguousArray(signatureRequest.message)
    let signature = try privateKey.sign(message: message.span)
    let resumedOutput = try server.resume(
        .signature(signatureRequest.token, Array(signature))
    )

    var serverToClient = try splitTLSRecords(
        ContiguousArray(resumedOutput.bytesToSend)
    )
    var iterations = 0
    while !client.isEstablished || !server.isEstablished {
        iterations += 1
        guard iterations < 64 else {
            throw TLSError.protocolFailure(
                reason: "external capability handshake exceeded the test flight limit"
            )
        }
        if !serverToClient.isEmpty {
            let record = serverToClient.removeFirst()
            let output = try client.receiveStep(record.span)
            #expect(output.capabilityRequest == nil)
            clientToServer.append(contentsOf: try splitTLSRecords(
                ContiguousArray(output.bytesToSend)
            ))
        } else if !clientToServer.isEmpty {
            let record = clientToServer.removeFirst()
            let output = try server.receiveStep(record.span)
            #expect(output.capabilityRequest == nil)
            serverToClient.append(contentsOf: try splitTLSRecords(
                ContiguousArray(output.bytesToSend)
            ))
        } else {
            throw TLSError.protocolFailure(
                reason: "external capability handshake stalled"
            )
        }
    }

    #expect(client.isEstablished)
    #expect(server.isEstablished)
}

@Test
func streamDirectDestinationsAreTransactionalAndRetryable() throws {
    let identity = validRawIdentity()
    let server = try TLSServer(configuration: TLSConfiguration(
        verifyPeer: false,
        identity: identity,
        certificateTypes: .rawPublicKey
    ))
    let client = try TLSClient(configuration: TLSConfiguration(
        verifyPeer: false,
        identity: identity,
        certificateTypes: .rawPublicKey
    ))
    try completeRawHandshake(client: client, server: server)

    let plaintext = ContiguousArray("direct destination".utf8)
    let recordByteCount = try TLSRecordSizing.encryptedApplicationRecordByteCount(
        plaintextByteCount: plaintext.count
    )
    var undersizedRecord = ContiguousArray<UInt8>(
        repeating: 0xA5,
        count: recordByteCount - 1
    )
    do {
        try undersizedRecord.withUnsafeMutableBufferPointer { buffer in
            var destination = MutableSpan(
                _unsafeStart: buffer.baseAddress!,
                count: buffer.count
            )
            _ = try client.send(plaintext.span, into: &destination)
        }
        Issue.record("an undersized record destination was accepted")
    } catch let error as TLSError {
        #expect(error == .outputBufferTooSmall(
            required: recordByteCount,
            actual: recordByteCount - 1
        ))
    } catch {
        Issue.record("unexpected record destination error: \(error)")
    }
    #expect(client.isEstablished)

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
    #expect(writtenByteCount == recordByteCount)

    let innerByteCount = try TLSRecordSizing.maximumInnerPlaintextByteCount(
        recordByteCount: recordByteCount
    )
    var undersizedPlaintext = ContiguousArray<UInt8>(
        repeating: 0xA5,
        count: innerByteCount - 1
    )
    do {
        try undersizedPlaintext.withUnsafeMutableBufferPointer { buffer in
            var destination = MutableSpan(
                _unsafeStart: buffer.baseAddress!,
                count: buffer.count
            )
            _ = try server.receive(
                encrypted.span,
                applicationDataInto: &destination
            )
        }
        Issue.record("an undersized plaintext destination was accepted")
    } catch let error as TLSError {
        #expect(error == .outputBufferTooSmall(
            required: innerByteCount,
            actual: innerByteCount - 1
        ))
    } catch {
        Issue.record("unexpected plaintext destination error: \(error)")
    }
    #expect(server.isEstablished)
    #expect(undersizedPlaintext.allSatisfy { $0 == 0xA5 })

    var opened = ContiguousArray<UInt8>(repeating: 0, count: innerByteCount)
    let result = try opened.withUnsafeMutableBufferPointer { buffer in
        var destination = MutableSpan(
            _unsafeStart: buffer.baseAddress!,
            count: buffer.count
        )
        return try server.receive(
            encrypted.span,
            applicationDataInto: &destination
        )
    }
    #expect(result.applicationDataByteCount == plaintext.count)
    #expect(Array(opened.prefix(plaintext.count)) == Array(plaintext))
    #expect(server.isEstablished)

    var undersizedClose = ContiguousArray<UInt8>(
        repeating: 0xA5,
        count: TLSRecordSizing.closeNotifyRecordByteCount - 1
    )
    do {
        try undersizedClose.withUnsafeMutableBufferPointer { buffer in
            var destination = MutableSpan(
                _unsafeStart: buffer.baseAddress!,
                count: buffer.count
            )
            _ = try server.close(into: &destination)
        }
        Issue.record("an undersized close_notify destination was accepted")
    } catch let error as TLSError {
        #expect(error == .outputBufferTooSmall(
            required: TLSRecordSizing.closeNotifyRecordByteCount,
            actual: TLSRecordSizing.closeNotifyRecordByteCount - 1
        ))
    } catch {
        Issue.record("unexpected close_notify destination error: \(error)")
    }
    #expect(server.isEstablished)

    var closeNotify = ContiguousArray<UInt8>(
        repeating: 0,
        count: TLSRecordSizing.closeNotifyRecordByteCount
    )
    let closeByteCount = try closeNotify.withUnsafeMutableBufferPointer { buffer in
        var destination = MutableSpan(
            _unsafeStart: buffer.baseAddress!,
            count: buffer.count
        )
        return try server.close(into: &destination)
    }
    #expect(closeByteCount == TLSRecordSizing.closeNotifyRecordByteCount)
    #expect(!server.isEstablished)

    let closeInnerByteCount = try TLSRecordSizing.maximumInnerPlaintextByteCount(
        recordByteCount: closeByteCount
    )
    var closePlaintext = ContiguousArray<UInt8>(
        repeating: 0,
        count: closeInnerByteCount
    )
    let closeResult = try closePlaintext.withUnsafeMutableBufferPointer { buffer in
        var destination = MutableSpan(
            _unsafeStart: buffer.baseAddress!,
            count: buffer.count
        )
        return try client.receive(
            closeNotify.span,
            applicationDataInto: &destination
        )
    }
    #expect(closeResult.applicationDataByteCount == 0)
    #expect(closeResult.output.peerClosed)
    #expect(
        closeResult.output.bytesToSendByteCount
            == TLSRecordSizing.closeNotifyRecordByteCount
    )
    #expect(closePlaintext.allSatisfy { $0 == 0 })
    #expect(!client.isEstablished)
}

@Test
func streamOutputRetainsCanonicalOwnerForScopedBorrows() throws {
    let client = try TLSClient(configuration: TLSConfiguration(
        verifyPeer: false,
        certificateTypes: .rawPublicKey
    ))
    let output = try client.startHandshakeOutput()
    #expect(output.bytesToSendByteCount > 0)

    var firstBorrowedAddress: UInt?
    var firstBorrowedByteCount = 0
    output.forEachBytesToSend { bytes in
        firstBorrowedByteCount += bytes.count
        bytes.bytes.withUnsafeBytes { rawBytes in
            firstBorrowedAddress = UInt(bitPattern: rawBytes.baseAddress)
        }
    }
    var secondBorrowedAddress: UInt?
    output.forEachBytesToSend { bytes in
        bytes.bytes.withUnsafeBytes { rawBytes in
            secondBorrowedAddress = UInt(bitPattern: rawBytes.baseAddress)
        }
    }
    #expect(firstBorrowedByteCount == output.bytesToSendByteCount)
    #expect(firstBorrowedAddress == secondBorrowedAddress)

    let compatibilityBytes = output.bytesToSend
    let compatibilityAddress = compatibilityBytes.withUnsafeBytes { bytes in
        UInt(bitPattern: bytes.baseAddress)
    }
    #expect(compatibilityBytes.count == output.bytesToSendByteCount)
    #expect(compatibilityAddress != firstBorrowedAddress)
}

@Test
func streamRecordSizingDerivesDirectDestinationsFromCanonicalTLSLimits() throws {
    #expect(
        try TLSRecordSizing.encryptedApplicationRecordByteCount(
            plaintextByteCount: 0
        ) == TLSRecordSizing.recordHeaderByteCount
            + TLSRecordSizing.innerContentTypeByteCount
            + TLSRecordSizing.authenticationTagByteCount
    )
    #expect(
        try TLSRecordSizing.encryptedApplicationRecordByteCount(
            plaintextByteCount: TLSRecordSizing.maximumApplicationDataByteCount
        ) == TLSRecordSizing.recordHeaderByteCount
            + TLSRecordSizing.maximumApplicationDataByteCount
            + TLSRecordSizing.innerContentTypeByteCount
            + TLSRecordSizing.authenticationTagByteCount
    )

    var encryptedRecord = ContiguousArray<UInt8>([
        0x17, 0x03, 0x03, 0x00, 0x11,
    ])
    encryptedRecord.append(contentsOf: repeatElement(0, count: 17))
    #expect(
        try TLSRecordSizing.plaintextDestinationByteCount(
            forRecord: encryptedRecord.span
        ) == 1
    )

    let plaintextHandshake = ContiguousArray<UInt8>([
        0x16, 0x03, 0x03, 0x00, 0x04, 0x01, 0x00, 0x00, 0x00,
    ])
    #expect(
        try TLSRecordSizing.plaintextDestinationByteCount(
            forRecord: plaintextHandshake.span
        ) == 0
    )

    let malformedLength = ContiguousArray<UInt8>([
        0x17, 0x03, 0x03, 0x00, 0x11, 0x00,
    ])
    do {
        _ = try TLSRecordSizing.plaintextDestinationByteCount(
            forRecord: malformedLength.span
        )
        Issue.record("a record with a mismatched declared length was accepted")
    } catch let error {
        #expect(
            error == .protocolFailure(
                reason: "TLS record length does not match its header"
            )
        )
    }
}

@Test
func streamPeerCloseNotifyIsTerminalAndPostCloseDataIsRejected() throws {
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
    let encryptedBeforeClose = try client.send(
        ContiguousArray<UInt8>([0xA5]).span
    )
    let closeBytes = try server.close()
    let closeRecords = try splitTLSRecords(ContiguousArray(closeBytes))
    #expect(closeRecords.count == 1)

    var closeOutput = TLSOutput()
    for record in closeRecords {
        closeOutput = try client.receive(record.span)
    }
    #expect(closeOutput.peerClosed)
    let responseRecords = try splitTLSRecords(
        ContiguousArray(closeOutput.bytesToSend)
    )
    #expect(responseRecords.count == 1)
    #expect(!client.isEstablished)
    #expect(!server.isEstablished)

    do {
        _ = try client.receive(ContiguousArray(encryptedBeforeClose).span)
        Issue.record("receive unexpectedly succeeded after peer close_notify")
    } catch let error {
        #expect(error == .connectionClosed)
    }
    do {
        _ = try client.send(ContiguousArray<UInt8>().span)
        Issue.record("send unexpectedly succeeded after peer close_notify")
    } catch let error {
        #expect(error == .connectionClosed)
    }
}

@Test
func streamPeerCloseNotifyGeneratesValidResponse() throws {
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
    let serverCloseRecords = try splitTLSRecords(
        ContiguousArray(try server.close())
    )
    #expect(serverCloseRecords.count == 1)

    var clientOutput = TLSOutput()
    for record in serverCloseRecords {
        clientOutput = try client.receive(record.span)
    }
    #expect(clientOutput.peerClosed)

    let responseRecords = try splitTLSRecords(
        ContiguousArray(clientOutput.bytesToSend)
    )
    #expect(responseRecords.count == 1)
    var serverOutput = TLSOutput()
    for record in responseRecords {
        serverOutput = try server.receive(record.span)
    }
    #expect(serverOutput.peerClosed)
    #expect(serverOutput.bytesToSend.isEmpty)
}

@Test
func streamLocalCloseStillAcceptsPeerCloseNotify() throws {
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
    let clientClose = try client.close()
    let serverClose = try server.close()

    let clientCloseRecords = try splitTLSRecords(ContiguousArray(clientClose))
    let serverCloseRecords = try splitTLSRecords(ContiguousArray(serverClose))
    #expect(clientCloseRecords.count == 1)
    #expect(serverCloseRecords.count == 1)

    var clientOutput = TLSOutput()
    for record in serverCloseRecords {
        clientOutput = try client.receive(record.span)
    }
    var serverOutput = TLSOutput()
    for record in clientCloseRecords {
        serverOutput = try server.receive(record.span)
    }

    #expect(clientOutput.peerClosed)
    #expect(serverOutput.peerClosed)
    #expect(clientOutput.bytesToSend.isEmpty)
    #expect(serverOutput.bytesToSend.isEmpty)
}

@Test
func streamKeyUpdateRotatesBothApplicationTrafficDirections() throws {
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

    let update = try server.requestKeyUpdate(requestPeerUpdate: true)
    var responseRecords: [ContiguousArray<UInt8>] = []
    for record in try splitTLSRecords(ContiguousArray(update)) {
        let output = try client.receive(record.span)
        responseRecords.append(contentsOf: try splitTLSRecords(
            ContiguousArray(output.bytesToSend)
        ))
    }
    #expect(!responseRecords.isEmpty)
    for record in responseRecords {
        let output = try server.receive(record.span)
        #expect(output.applicationData.isEmpty)
    }

    let clientPayload = ContiguousArray("client after key update".utf8)
    let serverReceived = try server.receive(
        ContiguousArray(try client.send(clientPayload.span)).span
    )
    #expect(serverReceived.applicationData == Array(clientPayload))

    let serverPayload = ContiguousArray("server after key update".utf8)
    let clientReceived = try client.receive(
        ContiguousArray(try server.send(serverPayload.span)).span
    )
    #expect(clientReceived.applicationData == Array(serverPayload))
}

@Test
func streamNewSessionTicketResumesWithClientAndServerState() throws {
    let identity = validRawIdentity()
    let serverConfiguration = TLSConfiguration(
        verifyPeer: false,
        identity: identity,
        certificateTypes: .rawPublicKey
    )
    let clientConfiguration = TLSConfiguration(
        verifyPeer: false,
        certificateTypes: TLSCertificateTypes(
            local: [.x509],
            peer: [.rawPublicKey]
        )
    )
    let firstServer = try TLSServer(configuration: serverConfiguration)
    let firstClient = try TLSClient(configuration: clientConfiguration)
    try completeRawHandshake(client: firstClient, server: firstServer)

    let issued = try firstServer.sendNewSessionTicket(
        lifetime: 60,
        ageAdd: 7,
        ticketNonce: ContiguousArray([0x01, 0x02]).span,
        ticket: ContiguousArray([0xA0, 0xA1, 0xA2]).span
    )
    let ticketOutput = try firstClient.receive(
        ContiguousArray(issued.bytesToSend).span
    )
    #expect(ticketOutput.sessionTicketReceived)
    let clientState = firstClient.takeResumptionState()
    #expect(clientState != nil)
    #expect(firstClient.takeResumptionState() == nil)

    let resumedServer = try TLSServer(
        configuration: serverConfiguration,
        resumptionState: issued.resumptionState
    )
    #expect(throws: TLSError.self) {
        _ = try TLSServer(
            configuration: serverConfiguration,
            resumptionState: issued.resumptionState
        )
    }
    let resumedClient = try TLSClient(
        configuration: clientConfiguration,
        resumptionState: clientState
    )
    try completeRawHandshake(client: resumedClient, server: resumedServer)
    #expect(resumedClient.isEstablished)
    #expect(resumedServer.isEstablished)
}

@Test
func streamExternalX509PolicyCallbackAuthenticatesPeer() throws {
    let callbackInvocations = Mutex(0)
    let client = try TLSClient(configuration: TLSConfiguration(
        verifyPeer: false,
        certificateTypes: .x509,
        certificateValidator: { certificates in
            callbackInvocations.withLock { $0 += 1 }
            return PeerIdentity(identifier: [0xA5], certificates: certificates)
        }
    ))
    let server = try TLSServer(configuration: TLSConfiguration(
        verifyPeer: false,
        identity: validP256Identity()
    ))

    try completeAutomaticHandshake(client: client, server: server)
    #expect(callbackInvocations.withLock { $0 == 1 })
    #expect(client.peerIdentity?.identifier == [0xA5])
}

private func completeRawHandshake(
    client: TLSClient,
    server: TLSServer
) throws(TLSError) {
    var clientToServer = try splitTLSRecords(ContiguousArray(try client.startHandshake()))
    var serverToClient: [ContiguousArray<UInt8>] = []
    var iterations = 0
    while (!client.isEstablished || !server.isEstablished) &&
        (!clientToServer.isEmpty || !serverToClient.isEmpty) {
        iterations += 1
        guard iterations < 64 else {
            throw .protocolFailure(reason: "TLS handshake exceeded the test flight limit")
        }
        if !clientToServer.isEmpty {
            let record = clientToServer.removeFirst()
            let output: TLSOutput
            do {
                output = try server.receiveStep(record.span)
            } catch let error {
                throw .protocolFailure(reason: "server receive failed: \(error)")
            }
            guard output.capabilityRequest == nil else {
                throw .protocolFailure(reason: "unexpected capability request in raw-key fixture")
            }
            serverToClient.append(contentsOf: try splitTLSRecords(ContiguousArray(output.bytesToSend)))
        } else if !serverToClient.isEmpty {
            let record = serverToClient.removeFirst()
            let output: TLSOutput
            do {
                output = try client.receiveStep(record.span)
            } catch let error {
                throw .protocolFailure(reason: "client receive failed: \(error)")
            }
            guard output.capabilityRequest == nil else {
                throw .protocolFailure(reason: "unexpected capability request in raw-key fixture")
            }
            clientToServer.append(contentsOf: try splitTLSRecords(ContiguousArray(output.bytesToSend)))
        }
    }
    guard client.isEstablished, server.isEstablished else {
        throw .protocolFailure(reason: "TLS handshake stalled before establishment")
    }
}

private func completeAutomaticHandshake(
    client: TLSClient,
    server: TLSServer
) throws(TLSError) {
    var clientToServer = try splitTLSRecords(ContiguousArray(try client.startHandshake()))
    var serverToClient: [ContiguousArray<UInt8>] = []
    var iterations = 0
    while (!client.isEstablished || !server.isEstablished) &&
        (!clientToServer.isEmpty || !serverToClient.isEmpty) {
        iterations += 1
        guard iterations < 64 else {
            throw .protocolFailure(reason: "TLS handshake exceeded the test flight limit")
        }
        if !clientToServer.isEmpty {
            let record = clientToServer.removeFirst()
            let output = try server.receive(record.span)
            serverToClient.append(contentsOf: try splitTLSRecords(ContiguousArray(output.bytesToSend)))
        } else if !serverToClient.isEmpty {
            let record = serverToClient.removeFirst()
            let output = try client.receive(record.span)
            clientToServer.append(contentsOf: try splitTLSRecords(ContiguousArray(output.bytesToSend)))
        }
    }
    guard client.isEstablished, server.isEstablished else {
        throw .protocolFailure(reason: "TLS handshake stalled before establishment")
    }
}

private func completeDTLSHandshake(
    client: DTLSClient,
    server: DTLSServer,
    remoteAddress: ContiguousArray<UInt8>
) throws(TLSError) {
    _ = try server.startHandshake()
    var clientToServer = try client.startHandshake()
    var serverToClient: [[UInt8]] = []
    var iterations = 0
    while !client.isEstablished || !server.isEstablished {
        iterations += 1
        guard iterations < 64 else {
            throw .protocolFailure(reason: "DTLS handshake exceeded the test flight limit")
        }
        if !clientToServer.isEmpty {
            let datagram = clientToServer.removeFirst()
            let output = try server.receive(datagram.span, from: remoteAddress.span)
            serverToClient.append(contentsOf: output.datagramsToSend)
        } else if !serverToClient.isEmpty {
            let datagram = serverToClient.removeFirst()
            let output = try client.receive(datagram.span)
            clientToServer.append(contentsOf: output.datagramsToSend)
        } else {
            throw .protocolFailure(reason: "DTLS handshake stalled before establishment")
        }
    }
}

private func splitTLSRecords(
    _ bytes: ContiguousArray<UInt8>
) throws(TLSError) -> [ContiguousArray<UInt8>] {
    var result: [ContiguousArray<UInt8>] = []
    var offset = 0
    while offset < bytes.count {
        guard bytes.count - offset >= 5 else {
            throw .protocolFailure(reason: "test fixture emitted a truncated TLS record")
        }
        let length = (Int(bytes[offset + 3]) << 8) | Int(bytes[offset + 4])
        let recordCount = 5 + length
        guard recordCount <= bytes.count - offset else {
            throw .protocolFailure(reason: "test fixture emitted an incomplete TLS record")
        }
        var record = ContiguousArray<UInt8>()
        record.reserveCapacity(recordCount)
        for index in offset..<(offset + recordCount) {
            record.append(bytes[index])
        }
        result.append(record)
        offset += recordCount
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
        rawPublicKey: Certificate(der: deterministicEd25519SubjectPublicKeyInfo())
    )
}

private func validP256Identity() -> TLSIdentity {
    TLSIdentity(
        privateKey: [UInt8](repeating: 0, count: 31) + [0x01],
        keyType: .ecdsaP256,
        certificateChain: [Certificate(der: p256Certificate())]
    )
}

private func p256Certificate() -> [UInt8] {
    let encoded = "3082016930820110a003020102020107300a06082a8648ce3d04030230223120301e"
        + "06035504030c1773776966742d73736c2d65636473612e6578616d706c65301e170d"
        + "3235303130313030303030305a170d3335303130313030303030305a30223120301e"
        + "06035504030c1773776966742d73736c2d65636473612e6578616d706c6530593013"
        + "06072a8648ce3d020106082a8648ce3d030107034200046b17d1f2e12c4247f8bce6e"
        + "563a440f277037d812deb33a0f4a13945d898c2964fe342e2fe1a7f9b8ee7eb4a7c0f"
        + "9e162bce33576b315ececbb6406837bf51f5a3373035300f0603551d130101ff0405"
        + "30030101ff30220603551d11041b3019821773776966742d73736c2d65636473612e"
        + "6578616d706c65300a06082a8648ce3d040302034700304402207d64b4f0d8d41a49"
        + "720e591dc1844556462cd8beb44558fa9f63156a76f2c6cc022063756eb89655ab0b"
        + "0b04032d184382dd99e0be5ce5cacc66374a36dc83f7ac23"
    var result: [UInt8] = []
    result.reserveCapacity(encoded.count / 2)
    var index = encoded.startIndex
    while index < encoded.endIndex {
        let next = encoded.index(index, offsetBy: 2)
        result.append(UInt8(encoded[index..<next], radix: 16)!)
        index = next
    }
    return result
}

private func decodeDTLSHandshakeDatagram(
    _ datagram: [UInt8]
) throws -> (header: DTLSHandshakeHeader, body: [UInt8]) {
    let recordHeaderSize = 13
    let handshakeHeaderSize = DTLSHandshakeHeader.headerSize
    guard datagram.count >= recordHeaderSize + handshakeHeaderSize,
          datagram[0] == 22 else {
        throw TLSError.protocolFailure(reason: "Expected a DTLS handshake record")
    }

    let recordLength = (Int(datagram[11]) << 8) | Int(datagram[12])
    guard recordLength >= handshakeHeaderSize,
          recordHeaderSize + recordLength <= datagram.count,
          let messageType = DTLSHandshakeType(rawValue: datagram[recordHeaderSize]) else {
        throw TLSError.protocolFailure(reason: "Malformed DTLS record framing")
    }

    let handshakeLength =
        (Int(datagram[recordHeaderSize + 1]) << 16) |
        (Int(datagram[recordHeaderSize + 2]) << 8) |
        Int(datagram[recordHeaderSize + 3])
    let messageSequence =
        (UInt16(datagram[recordHeaderSize + 4]) << 8) |
        UInt16(datagram[recordHeaderSize + 5])
    let fragmentOffset =
        (Int(datagram[recordHeaderSize + 6]) << 16) |
        (Int(datagram[recordHeaderSize + 7]) << 8) |
        Int(datagram[recordHeaderSize + 8])
    let fragmentLength =
        (Int(datagram[recordHeaderSize + 9]) << 16) |
        (Int(datagram[recordHeaderSize + 10]) << 8) |
        Int(datagram[recordHeaderSize + 11])
    guard fragmentOffset == 0,
          fragmentLength == handshakeLength,
          recordLength >= handshakeHeaderSize + handshakeLength else {
        throw TLSError.protocolFailure(reason: "Expected one complete DTLS handshake message")
    }

    let bodyStart = recordHeaderSize + handshakeHeaderSize
    let body = Array(datagram[bodyStart..<(bodyStart + handshakeLength)])
    return (
        DTLSHandshakeHeader(
            messageType: messageType,
            length: UInt32(handshakeLength),
            messageSeq: messageSequence
        ),
        body
    )
}

private func decodeHelloVerifyRequestCookie(_ body: [UInt8]) throws -> [UInt8] {
    guard body.count >= 3 else {
        throw TLSError.protocolFailure(reason: "Truncated HelloVerifyRequest")
    }
    let cookieLength = Int(body[2])
    guard body.count == 3 + cookieLength else {
        throw TLSError.protocolFailure(reason: "Malformed HelloVerifyRequest cookie")
    }
    return Array(body[3...])
}

private func deterministicEd25519SubjectPublicKeyInfo() -> [UInt8] {
    [
        0x30, 0x2A,
        0x30, 0x05, 0x06, 0x03, 0x2B, 0x65, 0x70,
        0x03, 0x21, 0x00,
        0xD7, 0x5A, 0x98, 0x01, 0x82, 0xB1, 0x0A, 0xB7,
        0xD5, 0x4B, 0xFE, 0xD3, 0xC9, 0x64, 0x07, 0x3A,
        0x0E, 0xE1, 0x72, 0xF3, 0xDA, 0xA6, 0x23, 0x25,
        0xAF, 0x02, 0x1A, 0x68, 0xF7, 0x07, 0x51, 0x1A,
    ]
}
