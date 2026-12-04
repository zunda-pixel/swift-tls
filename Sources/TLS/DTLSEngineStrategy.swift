/// Portable crypto and certificate strategy for the swift-ssl DTLS engine.
///
/// The session layer selects the concrete algorithms required by its DTLS 1.2
/// profile and injects scoped operations into the sans-I/O mechanism. Primitive
/// implementations and ASN.1/X.509 parsing remain owned by swift-ssl.
import DTLSWireCore
import TLSWireCore
import DTLSHandshakeCore
import DTLSRecordCore
import SSLDTLS

extension DTLSConfiguration {
    func makeDTLSEngineConfiguration(isClient: Bool = false) throws(TLSError) -> DTLSEngineConfiguration {
        guard identity.keyType == .ecdsaP256 else {
            throw .invalidConfiguration(reason: "DTLS requires an ECDSA P-256 identity")
        }
        guard let leaf = identity.certificateChain.first else {
            throw .invalidConfiguration(reason: "DTLS identity has no certificate")
        }
        let privateKey = identity.privateKey
        try DTLSSignatureOperations.validatePrivateKey(privateKey)

        var engine = DTLSEngineConfiguration(
            supportedCipherSuites: isClient
                ? [.ecdheEcdsaWithAes128GcmSha256, .ecdheRsaWithAes128GcmSha256]
                : [.ecdheEcdsaWithAes128GcmSha256],
            srtpProtectionProfiles: srtp?.wireProtectionProfiles,
            requireClientCertificate: requireClientCertificate,
            certificateChainDER: [leaf.der],
            signingScheme: .ecdsa_secp256r1_sha256
        )
        engine.prfContext = DTLSHandshakeCryptoFactory.makePRFContext()
        engine.transcriptContext = DTLSHandshakeCryptoFactory.makeTranscriptContext()
        engine.randomBytes = { @Sendable (
            count: Int
        ) throws(DTLSEngineError) -> [UInt8] in
            try DTLSEntropy.randomBytes(count: count)
        }
        engine.ecdheGenerate = { @Sendable (
            group: NamedGroup
        ) throws(DTLSEngineError) -> (publicKey: [UInt8], privateHandle: [UInt8]) in
            try DTLSKeyExchange.generate(group: group)
        }
        engine.ecdheAgree = { @Sendable (
            group: NamedGroup,
            handle: [UInt8],
            peerPublicKey: [UInt8]
        ) throws(DTLSEngineError) -> [UInt8] in
            try DTLSKeyExchange.agree(
                group: group,
                privateHandle: handle,
                peerPublicKey: peerPublicKey
            )
        }
        engine.sign = { @Sendable (
            data: [UInt8]
        ) throws(DTLSEngineError) -> [UInt8] in
            try DTLSSignatureOperations.sign(data: data, privateKey: privateKey)
        }
        engine.supportedPeerSignatureSchemes = isClient
            ? [.ecdsa_secp256r1_sha256, .rsa_pkcs1_sha256]
            : [.ecdsa_secp256r1_sha256]
        engine.verifyPeerSignatureWithScheme = { @Sendable (
            chain: [[UInt8]],
            signature: [UInt8],
            data: [UInt8],
            scheme: SignatureScheme
        ) throws(DTLSEngineError) -> Bool in
            try DTLSSignatureOperations.verifyPeerSignature(
                certificateChain: chain,
                signature: signature,
                data: data,
                scheme: scheme
            )
        }

        let cookieSecret: [UInt8]
        do {
            cookieSecret = try DTLSEntropy.randomBytes(count: 32)
        } catch {
            throw .invalidConfiguration(reason: "DTLS cookie entropy is unavailable")
        }
        engine.makeCookie = { material in
            DTLSHandshakeCryptoFactory.cookieAuthenticationCode(
                for: material,
                key: cookieSecret
            )
        }
        engine.verifyCookie = { cookie, material in
            DTLSHandshakeCryptoFactory.isValidCookieAuthenticationCode(
                cookie,
                for: material,
                key: cookieSecret
            )
        }
        engine.recordProtectorFactory = { @Sendable (
            cipherSuite: DTLSCipherSuite,
            key: [UInt8],
            fixedIV: [UInt8]
        ) throws(DTLSRecordProtectionError) -> DTLSRecordProtectionContext in
            switch cipherSuite {
            case .ecdheEcdsaWithAes128GcmSha256,
                 .ecdheRsaWithAes128GcmSha256,
                 .ecdheEcdsaWithAes256GcmSha384:
                return try DTLSRecordProtectionFactory.make(
                    key: key,
                    fixedIV: fixedIV
                )
            }
        }
        return engine
    }
}
