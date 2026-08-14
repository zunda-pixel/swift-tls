import SSLCore
import SSLCrypto
import SSLQUIC
import SSLTLS
import TLSTypes

/// Public QUIC TLS client session boundary.
///
/// QUIC owns CRYPTO offsets and reassembly. This value receives one complete
/// handshake message at a time and delegates all TLS semantics to swift-ssl.
public struct QUICTLSClientSession: ~Copyable, Sendable {
    private var handshake: SSLQUIC.QUICTLSClientHandshake

    private init(handshake: consuming SSLQUIC.QUICTLSClientHandshake) {
        self.handshake = consume handshake
    }

    /// Creates the canonical QUIC TLS client session.
    ///
    /// The caller supplies credentials and policy while swift-tls owns the
    /// construction of the swift-ssl QUIC handshake mechanism.
    public static func make(
        random: Span<UInt8>,
        ephemeralKey: consuming X25519PrivateKey,
        certificateValidator: any TLS13ServerCertificateValidating,
        clientIdentity: consuming TLS13ClientIdentity? = nil,
        applicationProtocols: ContiguousArray<TLS13ApplicationProtocol>,
        transportParameters: Span<UInt8>,
        serverName: Span<UInt8>? = nil,
        verificationInstant: VerificationInstant,
        cipherSuite: TLSCipherSuite = .aes128GCM_SHA256
    ) throws(QUICTLSHandshakeError) -> Self {
        do throws(SSLQUIC.QUICTLSHandshakeError) {
            let handshake = try SSLQUIC.QUICTLSClientHandshake.make(
                random: random,
                ephemeralKey: ephemeralKey,
                certificateValidator: certificateValidator,
                clientIdentity: consume clientIdentity,
                applicationProtocols: applicationProtocols,
                transportParameters: transportParameters,
                serverName: serverName,
                verificationInstant: verificationInstant,
                cipherSuite: cipherSuite
            )
            return Self(handshake: consume handshake)
        } catch let error {
            throw QUICTLSHandshakeError(error)
        }
    }

    public var isEstablished: Bool { handshake.isEstablished }

    public var negotiatedApplicationProtocol: TLS13ApplicationProtocol? {
        handshake.negotiatedApplicationProtocol
    }

    public var receivedTransportParameters: OwnedBytes? {
        handshake.receivedTransportParameters
    }

    public mutating func configureTransportParameters(
        _ parameters: Span<UInt8>
    ) throws(QUICTLSHandshakeError) {
        do throws(SSLQUIC.QUICTLSHandshakeError) {
            try handshake.configureTransportParameters(parameters)
        } catch let error {
            throw QUICTLSHandshakeError(error)
        }
    }

    public mutating func start() throws(QUICTLSHandshakeError) -> QUICTLSStepOutput {
        do throws(SSLQUIC.QUICTLSHandshakeError) {
            return QUICTLSStepOutput(try handshake.start())
        } catch let error {
            throw QUICTLSHandshakeError(error)
        }
    }

    public mutating func receive(
        _ message: Span<UInt8>,
        at level: QUICTLSHandshakeInputLevel
    ) throws(QUICTLSHandshakeError) -> QUICTLSStepOutput {
        do throws(SSLQUIC.QUICTLSHandshakeError) {
            return QUICTLSStepOutput(
                try handshake.processHandshakeMessage(message, at: level.mechanismValue)
            )
        } catch let error {
            throw QUICTLSHandshakeError(error)
        }
    }

    public mutating func receiveStep(
        _ message: Span<UInt8>,
        at level: QUICTLSHandshakeInputLevel
    ) throws(QUICTLSHandshakeError) -> QUICTLSHandshakeTransition {
        do throws(SSLQUIC.QUICTLSHandshakeError) {
            return QUICTLSHandshakeTransition(
                try handshake.processHandshakeMessageStep(message, at: level.mechanismValue)
            )
        } catch let error {
            throw QUICTLSHandshakeError(error)
        }
    }

    public mutating func resume(
        _ response: TLS13CapabilityResponse
    ) throws(QUICTLSHandshakeError) -> QUICTLSHandshakeTransition {
        do throws(SSLQUIC.QUICTLSHandshakeError) {
            return QUICTLSHandshakeTransition(try handshake.resume(response))
        } catch let error {
            throw QUICTLSHandshakeError(error)
        }
    }

    public mutating func updateOneRTTTrafficSecret(
        for direction: QUICSecretDirection
    ) throws(QUICTLSHandshakeError) -> QUICTrafficSecretEvent {
        do throws(SSLQUIC.QUICTLSHandshakeError) {
            return QUICTrafficSecretEvent(
                try handshake.updateOneRTTTrafficSecret(for: direction.mechanismValue)
            )
        } catch let error {
            throw QUICTLSHandshakeError(error)
        }
    }
}
