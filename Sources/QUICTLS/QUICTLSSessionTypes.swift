import NetworkingCore
import SSLQUIC
import SSLTLS
import TLSTypes

/// The only input levels accepted by the QUIC TLS session boundary.
public enum QUICTLSHandshakeInputLevel: Sendable, Hashable {
    case initial
    case handshake

    var mechanismValue: SSLQUIC.QUICTLSHandshakeInputLevel {
        switch self {
        case .initial: .initial
        case .handshake: .handshake
        }
    }
}

public enum QUICHandshakeEncryptionLevel: Sendable, Hashable {
    case initial
    case handshake
    case oneRTT

    init(_ value: SSLQUIC.QUICHandshakeEncryptionLevel) {
        switch value {
        case .initial: self = .initial
        case .handshake: self = .handshake
        case .oneRTT: self = .oneRTT
        }
    }
}

public enum QUICSecretDirection: Sendable, Hashable {
    case read
    case write

    var mechanismValue: SSLQUIC.QUICSecretDirection {
        switch self {
        case .read: .read
        case .write: .write
        }
    }

    init(_ value: SSLQUIC.QUICSecretDirection) {
        switch value {
        case .read: self = .read
        case .write: self = .write
        }
    }
}

public enum QUICTrafficSecretLevel: Sendable, Hashable {
    case zeroRTT
    case handshake
    case oneRTT

    init(_ value: SSLQUIC.QUICTrafficSecretLevel) {
        switch value {
        case .zeroRTT: self = .zeroRTT
        case .handshake: self = .handshake
        case .oneRTT: self = .oneRTT
        }
    }
}

public struct QUICTrafficSecretEvent: ~Copyable, Sendable {
    private let mechanism: SSLQUIC.QUICTrafficSecretEvent

    init(_ mechanism: consuming SSLQUIC.QUICTrafficSecretEvent) {
        self.mechanism = consume mechanism
    }

    public var direction: QUICSecretDirection {
        QUICSecretDirection(mechanism.direction)
    }

    public var level: QUICTrafficSecretLevel {
        QUICTrafficSecretLevel(mechanism.level)
    }

    public var cipherSuite: TLSCipherSuite { mechanism.cipherSuite }

    public borrowing func withBorrowedSecret<Result, Failure: Error>(
        _ body: (Span<UInt8>) throws(Failure) -> Result
    ) throws(Failure) -> Result {
        try mechanism.withBorrowedSecret(body)
    }
}

public enum QUICTLSAction: Sendable, Hashable {
    case emitHandshakeBytes(level: QUICHandshakeEncryptionLevel, bytes: ByteRange)
    case sendAlert(level: QUICHandshakeEncryptionLevel, alertCode: UInt8)
    case earlyDataAccepted
    case earlyDataRejected
    case handshakeComplete
    case handshakeConfirmed

    init(_ value: SSLQUIC.QUICTLSAction) {
        switch value {
        case .emitHandshakeBytes(let level, let bytes):
            self = .emitHandshakeBytes(level: QUICHandshakeEncryptionLevel(level), bytes: bytes)
        case .sendAlert(let level, let alert):
            self = .sendAlert(
                level: QUICHandshakeEncryptionLevel(level),
                alertCode: alert.rawValue
            )
        case .earlyDataAccepted: self = .earlyDataAccepted
        case .earlyDataRejected: self = .earlyDataRejected
        case .handshakeComplete: self = .handshakeComplete
        case .handshakeConfirmed: self = .handshakeConfirmed
        }
    }
}

public enum QUICTLSEffect: ~Copyable, Sendable {
    case action(QUICTLSAction)
    case trafficSecret(QUICTrafficSecretEvent)
}

public enum QUICTLSStepOutputError: Error, Sendable, Equatable {
    case actionIndexOutOfBounds(index: Int, actionCount: Int)
    case duplicateAction(index: Int)
    case unreferencedAction(index: Int)
    case duplicateTrafficSecret(direction: QUICSecretDirection, level: QUICTrafficSecretLevel)
    case duplicateTrafficSecretStorage(
        direction: QUICSecretDirection,
        level: QUICTrafficSecretLevel
    )
    case missingTrafficSecretStorage(
        direction: QUICSecretDirection,
        level: QUICTrafficSecretLevel
    )
    case unreferencedTrafficSecret(
        direction: QUICSecretDirection,
        level: QUICTrafficSecretLevel
    )

    init(_ error: SSLQUIC.QUICTLSStepOutputError) {
        switch error {
        case .actionIndexOutOfBounds(let index, let actionCount):
            self = .actionIndexOutOfBounds(index: index, actionCount: actionCount)
        case .duplicateAction(let index): self = .duplicateAction(index: index)
        case .unreferencedAction(let index): self = .unreferencedAction(index: index)
        case .duplicateTrafficSecret(let direction, let level):
            self = .duplicateTrafficSecret(
                direction: QUICSecretDirection(direction),
                level: QUICTrafficSecretLevel(level)
            )
        case .duplicateTrafficSecretStorage(let direction, let level):
            self = .duplicateTrafficSecretStorage(
                direction: QUICSecretDirection(direction),
                level: QUICTrafficSecretLevel(level)
            )
        case .missingTrafficSecretStorage(let direction, let level):
            self = .missingTrafficSecretStorage(
                direction: QUICSecretDirection(direction),
                level: QUICTrafficSecretLevel(level)
            )
        case .unreferencedTrafficSecret(let direction, let level):
            self = .unreferencedTrafficSecret(
                direction: QUICSecretDirection(direction),
                level: QUICTrafficSecretLevel(level)
            )
        }
    }
}

/// A scoped, consuming facade over one swift-ssl QUIC TLS output batch.
public struct QUICTLSStepOutput: ~Copyable, Sendable {
    private var mechanism: SSLQUIC.QUICTLSStepOutput

    init(_ mechanism: consuming SSLQUIC.QUICTLSStepOutput) {
        self.mechanism = consume mechanism
    }

    public borrowing func withBorrowedBytes<Result, Failure: Error>(
        _ body: (Span<UInt8>) throws(Failure) -> Result
    ) throws(Failure) -> Result {
        try mechanism.withBorrowedBytes(body)
    }

    public mutating func nextEffect() throws(QUICTLSStepOutputError) -> QUICTLSEffect? {
        let effect: SSLQUIC.QUICTLSEffect?
        do throws(SSLQUIC.QUICTLSStepOutputError) {
            effect = try mechanism.nextEffect()
        } catch let error {
            throw QUICTLSStepOutputError(error)
        }
        guard let effect else { return nil }
        switch consume effect {
        case .action(let action): return .action(QUICTLSAction(action))
        case .trafficSecret(let event):
            return .trafficSecret(QUICTrafficSecretEvent(consume event))
        }
    }
}

/// One terminal QUIC TLS step: protocol output or an external capability request.
public enum QUICTLSHandshakeTransition: ~Copyable, Sendable {
    case output(QUICTLSStepOutput)
    case suspended(TLS13CapabilityRequest)

    init(_ transition: consuming SSLQUIC.QUICTLSHandshakeTransition) {
        switch consume transition {
        case .output(let output): self = .output(QUICTLSStepOutput(consume output))
        case .suspended(let request): self = .suspended(request)
        }
    }
}

public enum QUICTLSHandshakeError: Error, Sendable, Equatable {
    case handshake
    case coreOutput
    case stepOutput(QUICTLSStepOutputError)
    case byteOutput
    case unsupportedEpoch
    case invalidState

    init(_ error: SSLQUIC.QUICTLSHandshakeError) {
        switch error {
        case .handshake: self = .handshake
        case .coreOutput: self = .coreOutput
        case .stepOutput(let error): self = .stepOutput(QUICTLSStepOutputError(error))
        case .byteOutput: self = .byteOutput
        case .unsupportedEpoch: self = .unsupportedEpoch
        case .invalidState: self = .invalidState
        }
    }
}

public enum QUICTLSCapabilityCorrelation {
    public static func matches(
        response: TLS13CapabilityResponse,
        request: TLS13CapabilityRequest
    ) -> Bool {
        response.token == request.token
    }
}

public typealias TLS13ApplicationProtocol = SSLTLS.TLS13ApplicationProtocol
public typealias TLSCipherSuite = TLSTypes.TLSCipherSuite
public typealias TLS13SigningKey = SSLTLS.TLS13SigningKey
public typealias TLS13ClientIdentity = SSLTLS.TLS13ClientIdentity
public typealias TLS13CertificateEntry = SSLTLS.TLS13CertificateEntry
public typealias TLS13ApplicationProtocolSelecting = SSLTLS.TLS13ApplicationProtocolSelecting
public typealias ServerPreferredTLS13ApplicationProtocolSelector =
    SSLTLS.ServerPreferredTLS13ApplicationProtocolSelector
public typealias TLS13ClientAuthenticationConfiguration =
    SSLTLS.TLS13ClientAuthenticationConfiguration
public typealias TLS13ServerCertificateValidating = SSLTLS.TLS13ServerCertificateValidating
public typealias RFC5280TLS13ServerCertificateValidator =
    SSLTLS.RFC5280TLS13ServerCertificateValidator
public typealias TLS13ClientCertificateValidating = SSLTLS.TLS13ClientCertificateValidating
public typealias TLS13CertificateMessage = SSLTLS.TLS13CertificateMessage
public typealias TLS13ServerCertificateValidationError =
    SSLTLS.TLS13ServerCertificateValidationError
public typealias TLS13ClientCertificateValidationError =
    SSLTLS.TLS13ClientCertificateValidationError
public typealias TLS13ValidatedClientCertificate = SSLTLS.TLS13ValidatedClientCertificate
public typealias TLS13HandshakeError = SSLTLS.TLS13HandshakeError
public typealias TLS13ApplicationProtocolError = SSLTLS.TLS13ApplicationProtocolError
public typealias TLS13CapabilityRequest = SSLTLS.TLS13CapabilityRequest
public typealias TLS13CapabilityResponse = SSLTLS.TLS13CapabilityResponse
