import NetworkingCore
import SSLDTLS
import SSLCryptoContracts
import DTLSRecordCore

enum DTLSRecordProtectionFactory {
    static func make(
        key: [UInt8],
        fixedIV: [UInt8]
    ) throws(DTLSRecordProtectionError) -> DTLSRecordProtectionContext {
        guard key.count == 16 || key.count == 32 else {
            throw .invalidKeyLength(expected: [16, 32], actual: key.count)
        }
        guard fixedIV.count == DTLS12AESGCMRecordProtector.fixedIVByteCount else {
            throw .invalidFixedIVLength(
                expected: DTLS12AESGCMRecordProtector.fixedIVByteCount,
                actual: fixedIV.count
            )
        }
        let protector: DTLS12AESGCMRecordProtector
        do {
            protector = try DTLS12AESGCMRecordProtector(
                key: key.span,
                fixedIV: fixedIV.span,
                epoch: 0
            )
        } catch {
            throw mapSealError(error)
        }
        return DTLSRecordProtectionContext(
            recordOverhead: DTLS12AESGCMRecordProtector.explicitNonceByteCount
                + DTLS12AESGCMRecordProtector.tagByteCount,
            seal: { @Sendable (
                plaintext: Span<UInt8>,
                explicitNonce: [UInt8],
                aad: [UInt8],
                output: inout MutableSpan<UInt8>
            ) throws(DTLSRecordProtectionError) -> Void in
                try seal(
                    protector,
                    plaintext: plaintext,
                    explicitNonce: explicitNonce,
                    authenticatedData: aad,
                    into: &output
                )
            },
            open: { @Sendable (
                ciphertext: Span<UInt8>,
                aad: [UInt8],
                output: inout MutableSpan<UInt8>
            ) throws(DTLSRecordProtectionError) -> Void in
                try open(
                    protector,
                    recordFragment: ciphertext,
                    authenticatedData: aad,
                    into: &output
                )
            }
        )
    }

    private static func seal(
        _ protector: DTLS12AESGCMRecordProtector,
        plaintext: Span<UInt8>,
        explicitNonce: [UInt8],
        authenticatedData: [UInt8],
        into output: inout MutableSpan<UInt8>
    ) throws(DTLSRecordProtectionError) {
        do {
            try protector.sealRaw(
                plaintext: plaintext,
                explicitNonce: explicitNonce.span,
                authenticatedData: authenticatedData.span,
                into: &output
            )
        } catch let error {
            throw mapSealError(error)
        }
    }

    private static func open(
        _ protector: DTLS12AESGCMRecordProtector,
        recordFragment: Span<UInt8>,
        authenticatedData: [UInt8],
        into output: inout MutableSpan<UInt8>
    ) throws(DTLSRecordProtectionError) {
        do {
            try protector.openRaw(
                recordFragment: recordFragment,
                authenticatedData: authenticatedData.span,
                into: &output
            )
        } catch let error {
            throw mapOpenError(error)
        }
    }

    private static func mapSealError(
        _ error: DTLS12RecordError
    ) -> DTLSRecordProtectionError {
        switch error {
        case .invalidKeyLength(let actual):
            return .invalidKeyLength(expected: [16, 32], actual: actual)
        case .invalidFixedIVLength(let actual):
            return .invalidFixedIVLength(expected: 4, actual: actual)
        case .invalidExplicitNonceLength(let actual):
            return .invalidExplicitNonceLength(expected: 8, actual: actual)
        case .aead(let error):
            return .encryptionFailed(error)
        case .recordTooLarge(let actual):
            return .invalidPlaintextLength(actual: actual)
        default:
            return .encryptionFailed(.authenticationFailed)
        }
    }

    private static func mapOpenError(
        _ error: DTLS12RecordError
    ) -> DTLSRecordProtectionError {
        switch error {
        case .ciphertextTooShort(let actual):
            return .ciphertextTooShort(minimum: 24, actual: actual)
        case .invalidExplicitNonceLength(let actual):
            return .invalidExplicitNonceLength(expected: 8, actual: actual)
        default:
            return .decryptionFailed
        }
    }
}
