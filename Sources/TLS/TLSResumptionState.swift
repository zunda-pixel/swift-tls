import SSLCore
import SSLTLS
import Synchronization

/// A sendable, one-shot owner for TLS 1.3 resumption state.
public final class TLSResumptionState: Sendable {
    private struct Storage: ~Copyable, Sendable {
        var core: TLS13ResumptionState?
    }

    private let storage: Mutex<Storage>
    public let cipherSuite: TLSCipherSuite
    public let issuedAt: VerificationInstant
    public let lifetime: UInt32
    public let ageAdd: UInt32
    public let maximumEarlyDataByteCount: UInt32
    public let applicationProtocol: TLS13ApplicationProtocol?
    public let peerCertificateAuthenticated: Bool
    public let authenticatedPeerCertificates: [Certificate]
    public let authenticatedPeerIdentity: PeerIdentity?

    init(
        core: consuming TLS13ResumptionState,
        authenticatedPeerCertificates: [Certificate],
        authenticatedPeerIdentity: PeerIdentity?
    ) {
        cipherSuite = core.cipherSuite
        issuedAt = core.issuedAt
        lifetime = core.lifetime
        ageAdd = core.ageAdd
        maximumEarlyDataByteCount = core.maximumEarlyDataByteCount
        applicationProtocol = core.applicationProtocol
        peerCertificateAuthenticated = core.peerCertificateAuthenticated
        self.authenticatedPeerCertificates = authenticatedPeerCertificates
        self.authenticatedPeerIdentity = authenticatedPeerIdentity
        storage = Mutex(Storage(core: consume core))
    }

    func takeCore() throws(TLSError) -> TLS13ResumptionState {
        let result: Result<TLS13ResumptionState, TLSError> = storage.withLock { state in
            guard let core = state.core.take() else {
                return .failure(.invalidConfiguration(reason: "TLS resumption state was consumed"))
            }
            return .success(consume core)
        }
        return try result.get()
    }

}
