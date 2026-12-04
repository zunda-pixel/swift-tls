import Testing
import TLSWireCore
import SSLDTLS
@testable import TLS

@Suite("DTLS RSA server authentication")
struct DTLSRSAServerAuthenticationTests {
    @Test("RSA SHA-256 signatures verify and tampered messages fail")
    func verifiesRSAPKCS1SHA256() throws {
        let certificate = decodeHex(rsaCertificate)
        let signature = decodeHex(rsaSignature)
        let message = Array("DTLS server key exchange verification fixture".utf8)
        #expect(try DTLSSignatureOperations.verifyPeerSignature(
            certificateChain: [certificate], signature: signature, data: message,
            scheme: .rsa_pkcs1_sha256
        ))
        #expect(try !DTLSSignatureOperations.verifyPeerSignature(
            certificateChain: [certificate], signature: signature, data: message + [0],
            scheme: .rsa_pkcs1_sha256
        ))
    }

    @Test("Signature schemes cannot be reinterpreted for another key family")
    func rejectsMismatchedKeyFamily() {
        #expect(throws: DTLSEngineError.self) {
            try DTLSSignatureOperations.verifyPeerSignature(
                certificateChain: [decodeHex(rsaCertificate)], signature: decodeHex(rsaSignature),
                data: [1, 2, 3], scheme: .ecdsa_secp256r1_sha256
            )
        }
        #expect(throws: DTLSEngineError.self) {
            try DTLSSignatureOperations.verifyPeerSignature(
                certificateChain: [decodeHex(ecCertificate)], signature: decodeHex(rsaSignature),
                data: [1, 2, 3], scheme: .rsa_pkcs1_sha256
            )
        }
        #expect(throws: DTLSEngineError.self) {
            try DTLSSignatureOperations.verifyPeerSignature(
                certificateChain: [decodeHex(rsaCertificate)], signature: decodeHex(rsaSignature),
                data: [1, 2, 3], scheme: .rsa_pkcs1_sha384
            )
        }
    }
}

private func decodeHex(_ value: String) -> [UInt8] {
    stride(from: 0, to: value.utf8.count, by: 2).map { offset in
        let start = value.index(value.startIndex, offsetBy: offset)
        return UInt8(value[start..<value.index(start, offsetBy: 2)], radix: 16)!
    }
}

// Public certificates and an OpenSSL-generated signature only; no private key fixture.
private let rsaCertificate = "308202e8308201d0a003020102021457228cfca61e555901d94ccc3c84a4615bbb50c6300d06092a864886f70d01010b050030143112301006035504030c096c6f63616c686f7374301e170d3236313230343134353930335a170d3236313230353134353930335a30143112301006035504030c096c6f63616c686f737430820122300d06092a864886f70d01010105000382010f003082010a0282010100c6aefb7fe75d0a36b1099a279b896764749c8522a017f1b95698e1ccc0678254cc803e2cd02e2ba8172a7ad5a851a5655e1ef7cb61b3312a1dd1e329bc0f133741e7b963f67bd1bbf6b83646a8047697d2188faca7624765c8793cf1fedad90eefb432e8d5208b4e64eda36da228438e97df82725186bab47e974056ca7a3fde80029f58095faa7258613bfaf40eec725dea23917c0696d0774e4f9f2c3c8157a73e06e0982210c4d776ed825af0ff292b12cf021c2ce71f02a8dc8bc119b607d50903d50ec396a09e3e05e172cd6dd4374502e431cdb601030cc2e2e0e7d2e7739b3fad28334399c6e9945567348869695e33aef713b7e2b70d5d0b22cb72fb0203010001a3323030301d0603551d0e0416041427a687d165bbb18ea8abbae2e1a2c4c78f9063bc300f0603551d130101ff040530030101ff300d06092a864886f70d01010b050003820101002bfd54d794c93f73c092056204db497ab532dc0a1bc51fd675681242571eee6337e2663e29b1c6b51e0231c4e8224f7fd375481d78fac2ee5f5899b3c2981e5cd5d488860934c5b39ff7284993ea2b872f4bd4e37b399e9a239e36ac732f15a2db91c3363fa20d34b07026426d106894841124e68f55de36b1505dd0906d37f24cd043eec443bbdd082b3c3ed1c9b05727f5c1115735933d4d31ffc23c6386d2277216a2ca19f57fd107f178ed5febac164523ee64e417504d5b68b8697ea14d2aa2fb92c54a16cb222be4c265327ac1a70d771bc9e77640ae85e2b967d7a630be8d52b39bbdf987ea2abc17f53b42707214d189d1474072d55f9266aafa35e3"
private let ecCertificate = "3082015c30820102a00302010202143fd72f12300b617932c6d762038811f1a763a587300a06082a8648ce3d04030230143112301006035504030c096c6f63616c686f7374301e170d3236313230343134353831335a170d3236313230353134353831335a30143112301006035504030c096c6f63616c686f73743059301306072a8648ce3d020106082a8648ce3d030107034200047363138d31c7f4de6f2c659e03224abad280982c4b77416caab476ab16656477fabdc89bf05efb803ef88f31805079f145021ef279bdc28af9eb14f750f93a39a3323030301d0603551d0e04160414bc52dd9c8aed8ef9be0399d5a9ddeca63a3f8a47300f0603551d130101ff040530030101ff300a06082a8648ce3d0403020348003045022100f76adaf89497597274f4a1802d969ae87e0344eea02363527f5f0fe1e907ea1d022075a978a46941332266270bb98e956c4a4a6bb38c0dbfec80976d81ab349063c6"
private let rsaSignature = "917e8dae50640016dab0c23cbfe1e97a1a824c2908beeca3192eefa709adeb5186530598e8866848eec6e6262af95939b4fea21be3a2eb2052a5898b59222deebdbe71a5b1f5a78ca91e42df5d8f2107ba32d15099e53eae2fb1b23d727c6a79a958bccdd51ad5ef782546c9c5487d2f733335b7eb0f4b1e94917a2b710438a73b3b1649213eb0750e4e0dd073eedb12022ef8887066046bd4f79f94ceb24d541d2e6c496f73f9e9271cd058f95d96215522d81d2e011efc2bfbd6baeb35a7336779f0d9e3044346a9680ca9198f5df24430f3998bd239ebbaac915d0490a663f99dac630034507aa79a7e724f3fd608a7387da0c55613cd5842d644e5f17b97"
