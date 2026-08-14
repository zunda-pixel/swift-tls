import NetworkingCore
import SSLCore
import SSLCrypto
import SSLTLS
import SSLX509

public enum QUICTLSCertificateValidationError: Error, Sendable, Equatable {
    case missingLeafCertificate
    case rejectedCertificate
    case invalidSubjectPublicKeyInfo
}

/// Validates one peer leaf certificate without exposing swift-ssl TLS mechanism types.
public protocol QUICTLSCertificateValidating: Sendable {
    func validateLeafCertificate(
        _ certificateDER: Span<UInt8>,
        serverName: Span<UInt8>?,
        at instant: VerificationInstant
    ) throws(QUICTLSCertificateValidationError) -> OwnedBytes
}

public enum QUICTLSSessionConfigurationError: Error, Sendable, Equatable {
    case invalidCertificate
    case invalidIdentity
    case invalidApplicationProtocol
    case handshake(QUICTLSHandshakeError)
}

extension QUICTLSClientSession {
    /// Creates a mutually authenticated QUIC TLS client using a P-256 identity.
    public static func makeMutuallyAuthenticatedP256(
        random: Span<UInt8>,
        ephemeralKey: consuming X25519PrivateKey,
        certificateDER: Span<UInt8>,
        signingKey: consuming P256PrivateKey,
        certificateValidator: any QUICTLSCertificateValidating,
        applicationProtocols: consuming ContiguousArray<TLSApplicationProtocol>,
        transportParameters: Span<UInt8>,
        serverName: Span<UInt8>? = nil,
        verificationInstant: VerificationInstant,
        cipherSuite: TLSCipherSuite = .aes128GCM_SHA256
    ) throws(QUICTLSSessionConfigurationError) -> Self {
        let entries: ContiguousArray<SSLTLS.TLS13CertificateEntry>
        do {
            entries = ContiguousArray([
                try SSLTLS.TLS13CertificateEntry(certificateDER: certificateDER),
            ])
        } catch {
            throw .invalidCertificate
        }
        let identity: SSLTLS.TLS13ClientIdentity
        do {
            identity = try SSLTLS.TLS13ClientIdentity(
                certificateEntries: entries,
                signingKey: SSLTLS.TLS13SigningKey(p256: signingKey),
                verificationInstant: verificationInstant
            )
        } catch {
            throw .invalidIdentity
        }
        do throws(QUICTLSHandshakeError) {
            return try make(
                random: random,
                ephemeralKey: ephemeralKey,
                certificateValidator: QUICServerCertificateValidator(
                    validator: certificateValidator
                ),
                clientIdentity: identity,
                applicationProtocols: applicationProtocols,
                transportParameters: transportParameters,
                serverName: serverName,
                verificationInstant: verificationInstant,
                cipherSuite: cipherSuite
            )
        } catch let error {
            throw .handshake(error)
        }
    }
}

extension QUICTLSServerSession {
    /// Creates a mutually authenticated QUIC TLS server using a P-256 identity.
    public static func makeMutuallyAuthenticatedP256(
        random: Span<UInt8>,
        ephemeralKey: consuming X25519PrivateKey,
        certificateDER: Span<UInt8>,
        signingKey: consuming P256PrivateKey,
        certificateValidator: any QUICTLSCertificateValidating,
        applicationProtocols: consuming ContiguousArray<TLSApplicationProtocol>,
        transportParameters: Span<UInt8>,
        verificationInstant: VerificationInstant
    ) throws(QUICTLSSessionConfigurationError) -> Self {
        let selector: SSLTLS.ServerPreferredTLS13ApplicationProtocolSelector
        do {
            selector = try SSLTLS.ServerPreferredTLS13ApplicationProtocolSelector(
                supportedProtocols: applicationProtocols
            )
        } catch {
            throw .invalidApplicationProtocol
        }
        let authentication = SSLTLS.TLS13ClientAuthenticationConfiguration(
            requirement: .required,
            validator: QUICClientCertificateValidator(validator: certificateValidator)
        )
        do throws(QUICTLSHandshakeError) {
            return try make(
                random: random,
                ephemeralKey: ephemeralKey,
                certificateDER: certificateDER,
                signingKey: SSLTLS.TLS13SigningKey(p256: signingKey),
                verificationInstant: verificationInstant,
                applicationProtocolSelector: selector,
                clientAuthentication: authentication,
                transportParameters: transportParameters
            )
        } catch let error {
            throw .handshake(error)
        }
    }
}

private struct QUICServerCertificateValidator: SSLTLS.TLS13ServerCertificateValidating {
    let validator: any QUICTLSCertificateValidating

    func validate(
        _ message: borrowing SSLTLS.TLS13CertificateMessage,
        serverName: Span<UInt8>?,
        at instant: VerificationInstant
    ) throws(SSLTLS.TLS13ServerCertificateValidationError) -> SubjectPublicKeyInfo {
        guard let leaf = message.entries.first else {
            throw .invalidCertificateMessage
        }
        do {
            let encoded = try validator.validateLeafCertificate(
                leaf.certificate.span,
                serverName: serverName,
                at: instant
            )
            return try SubjectPublicKeyInfo(der: encoded.span)
        } catch {
            throw .invalidCertificateMessage
        }
    }
}

private struct QUICClientCertificateValidator: SSLTLS.TLS13ClientCertificateValidating {
    let validator: any QUICTLSCertificateValidating

    func validate(
        _ message: borrowing SSLTLS.TLS13CertificateMessage,
        at instant: VerificationInstant
    ) throws(SSLTLS.TLS13ClientCertificateValidationError)
        -> SSLTLS.TLS13ValidatedClientCertificate
    {
        guard let leaf = message.entries.first else {
            throw .invalidCertificateMessage
        }
        do {
            let encoded = try validator.validateLeafCertificate(
                leaf.certificate.span,
                serverName: nil,
                at: instant
            )
            return SSLTLS.TLS13ValidatedClientCertificate(
                certificateMessage: SSLTLS.TLS13CertificateMessage(copying: message),
                leafSubjectPublicKeyInfo: try SubjectPublicKeyInfo(der: encoded.span)
            )
        } catch {
            throw .invalidCertificateMessage
        }
    }
}
