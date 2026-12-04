import NetworkingCore
import SSLCrypto
import SSLASN1
import SSLX509
import SSLDTLS
import TLSWireCore

enum DTLSSignatureOperations {
    static func validatePrivateKey(_ bytes: [UInt8]) throws(TLSError) {
        do {
            _ = try P256PrivateKey(bytes: bytes.span)
        } catch {
            throw .invalidConfiguration(reason: "invalid DTLS signing key")
        }
    }

    static func sign(
        data: [UInt8],
        privateKey: [UInt8]
    ) throws(DTLSEngineError) -> [UInt8] {
        do {
            let key = try P256PrivateKey(bytes: privateKey.span)
            let digest = try sha256(data)
            let raw = try P256ECDSA.sign(messageHash: digest.span, using: key)
            let encoded = try DERECDSASignatureCodec.encode(
                rawSignature: raw.span,
                scalarByteCount: P256PrivateKey.byteCount
            )
            return encoded.withBorrowedBytes { $0.copiedArray() }
        } catch {
            throw .verificationFailed(reason: "DTLS signing failed")
        }
    }

    static func verifyPeerSignature(
        certificateChain: [[UInt8]],
        signature: [UInt8],
        data: [UInt8],
        scheme: SignatureScheme = .ecdsa_secp256r1_sha256
    ) throws(DTLSEngineError) -> Bool {
        guard let leaf = certificateChain.first else {
            throw .verificationFailed(reason: "DTLS peer presented no certificate")
        }
        let subjectPublicKeyInfo = try parseCertificateEntry(leaf)
        if scheme == .rsa_pkcs1_sha256 {
            guard subjectPublicKeyInfo.isRSA else {
                throw .verificationFailed(reason: "RSA signature requires an RSA peer key")
            }
            do {
                let digest = try sha256(data)
                return try subjectPublicKeyInfo.withPublicKeyBytes { bytes throws(CryptoInputError) in
                    let key = try RSAPublicKey(pkcs1DER: bytes)
                    return try RSAPKCS1v15.verify(
                        signature: signature.span, messageHash: digest.span,
                        publicKey: key, hash: .sha256
                    )
                }
            } catch {
                throw .verificationFailed(reason: "DTLS RSA peer signature verification failed")
            }
        }
        guard scheme == .ecdsa_secp256r1_sha256, subjectPublicKeyInfo.isP256 else {
            throw .verificationFailed(reason: "DTLS peer key is not ECDSA P-256")
        }
        do {
            let rawSignature = try DERECDSASignatureCodec.decode(
                derSignature: signature.span,
                scalarByteCount: P256PrivateKey.byteCount
            )
            let digest = try sha256(data)
            return try subjectPublicKeyInfo.withPublicKeyBytes { bytes throws(CryptoInputError) in
                let publicKey = try P256PublicKey(bytes: bytes)
                return try P256ECDSA.verify(
                    signature: rawSignature.span,
                    messageHash: digest.span,
                    using: publicKey
                )
            }
        } catch {
            throw .verificationFailed(reason: "DTLS peer signature verification failed")
        }
    }

    private static func parseCertificateEntry(
        _ leaf: [UInt8]
    ) throws(DTLSEngineError) -> SubjectPublicKeyInfo {
        do {
            return try X509Certificate(der: leaf.span).subjectPublicKeyInfo
        } catch {
            do {
                return try SubjectPublicKeyInfo(der: leaf.span)
            } catch {
                throw .verificationFailed(
                    reason: "DTLS peer certificate is neither strict X.509 nor RFC-7250 SPKI"
                )
            }
        }
    }

    private static func sha256(
        _ message: [UInt8]
    ) throws(CryptoInputError) -> ContiguousArray<UInt8> {
        var output = ContiguousArray<UInt8>(
            repeating: 0,
            count: SHA256.digestByteCount
        )
        var destination = output.mutableSpan
        try SHA256.hash(message.span, into: &destination)
        return output
    }
}
