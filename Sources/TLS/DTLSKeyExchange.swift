import NetworkingCore
import SSLCrypto
import TLSWireCore
import SSLDTLS

enum DTLSKeyExchange {
    static func generate(
        group: NamedGroup
    ) throws(DTLSEngineError) -> (publicKey: [UInt8], privateHandle: [UInt8]) {
        guard group == .secp256r1 else {
            throw .protocolFailure(reason: "DTLS key exchange group is unsupported")
        }
        do {
            let privateKey = try P256PrivateKey.generate()
            let publicKey = privateKey.publicKey()
            return (
                publicKey: publicKey.span.copiedArray(),
                privateHandle: privateKey.withBorrowedBytes { $0.copiedArray() }
            )
        } catch {
            throw .protocolFailure(reason: "DTLS P-256 key generation failed")
        }
    }

    static func agree(
        group: NamedGroup,
        privateHandle: [UInt8],
        peerPublicKey: [UInt8]
    ) throws(DTLSEngineError) -> [UInt8] {
        guard group == .secp256r1 else {
            throw .protocolFailure(reason: "DTLS key exchange group is unsupported")
        }
        do {
            let privateKey = try P256PrivateKey(bytes: privateHandle.span)
            var output = [UInt8](
                repeating: 0,
                count: P256KeyAgreement.sharedSecretByteCount
            )
            try output.withUnsafeMutableBufferPointer { buffer throws(CryptoInputError) in
                var destination = MutableSpan(_unsafeElements: buffer)
                try P256KeyAgreement.sharedSecret(
                    privateKey: privateKey,
                    peerPublicKeyBytes: peerPublicKey.span,
                    into: &destination
                )
            }
            return output
        } catch {
            throw .protocolFailure(reason: "DTLS P-256 key agreement failed")
        }
    }
}
