/// Tracks the two independent halves of a TLS stream shutdown.
///
/// Sending `close_notify` closes only the local write direction. The session
/// must continue accepting records until the peer's `close_notify` arrives.
/// A fatal protocol or engine failure closes both directions immediately.
struct TLSStreamClosureState: Sendable {
    private(set) var localCloseSent = false
    private(set) var peerCloseReceived = false
    private(set) var failed = false

    var canSendApplicationData: Bool {
        !localCloseSent && !peerCloseReceived && !failed
    }

    var canReceiveRecords: Bool {
        !peerCloseReceived && !failed
    }

    var isOpen: Bool {
        canSendApplicationData && canReceiveRecords
    }

    mutating func markLocalCloseSent() {
        localCloseSent = true
    }

    mutating func markPeerCloseReceived() {
        peerCloseReceived = true
    }

    mutating func markFailed() {
        failed = true
    }
}
