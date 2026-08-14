import SSLCore
import SSLCrypto
import SSLQUIC
import SSLTLS
import TLSTypes

/// Public QUIC TLS server session boundary.
///
/// QUIC owns CRYPTO offsets and reassembly. This value receives one complete
/// handshake message at a time and delegates all TLS semantics to swift-ssl.
public struct QUICTLSServerSession: ~Copyable, Sendable {
    private var handshake: SSLQUIC.QUICTLSServerHandshake

    private init(handshake: consuming SSLQUIC.QUICTLSServerHandshake) {
        self.handshake = consume handshake
    }

    /// Creates the canonical QUIC TLS server session.
    ///
    /// The caller supplies credentials and policy while swift-tls owns the
    /// construction of the swift-ssl QUIC handshake mechanism.
    public static func make(
        random: Span<UInt8>,
        ephemeralKey: consuming X25519PrivateKey,
        certificateEntries: consuming ContiguousArray<TLS13CertificateEntry>,
        signingKey: consuming TLS13SigningKey,
        verificationInstant: VerificationInstant,
        applicationProtocolSelector: any TLS13ApplicationProtocolSelecting,
        clientAuthentication: TLS13ClientAuthenticationConfiguration? = nil,
        transportParameters: Span<UInt8>
    ) throws(QUICTLSHandshakeError) -> Self {
        do throws(SSLQUIC.QUICTLSHandshakeError) {
            let handshake = try SSLQUIC.QUICTLSServerHandshake.make(
                random: random,
                ephemeralKey: ephemeralKey,
                certificateEntries: certificateEntries,
                signingKey: signingKey,
                verificationInstant: verificationInstant,
                applicationProtocolSelector: applicationProtocolSelector,
                clientAuthentication: clientAuthentication,
                transportParameters: transportParameters
            )
            return Self(handshake: consume handshake)
        } catch let error {
            throw QUICTLSHandshakeError(error)
        }
    }

    /// Creates a server session from one DER-encoded leaf certificate.
    public static func make(
        random: Span<UInt8>,
        ephemeralKey: consuming X25519PrivateKey,
        certificateDER: Span<UInt8>,
        signingKey: consuming TLS13SigningKey,
        verificationInstant: VerificationInstant,
        applicationProtocolSelector: any TLS13ApplicationProtocolSelecting,
        clientAuthentication: TLS13ClientAuthenticationConfiguration? = nil,
        transportParameters: Span<UInt8>
    ) throws(QUICTLSHandshakeError) -> Self {
        do throws(SSLQUIC.QUICTLSHandshakeError) {
            let handshake = try SSLQUIC.QUICTLSServerHandshake.make(
                random: random,
                ephemeralKey: ephemeralKey,
                certificateDER: certificateDER,
                signingKey: signingKey,
                verificationInstant: verificationInstant,
                applicationProtocolSelector: applicationProtocolSelector,
                clientAuthentication: clientAuthentication,
                transportParameters: transportParameters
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
