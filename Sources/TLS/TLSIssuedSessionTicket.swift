/// A server-emitted TLS 1.3 NewSessionTicket and the state needed to accept it.
public struct TLSIssuedSessionTicket: Sendable {
    public let output: TLSOutput
    public let resumptionState: TLSResumptionState

    public var bytesToSend: [UInt8] {
        output.bytesToSend
    }

    init(output: TLSOutput, resumptionState: TLSResumptionState) {
        self.output = output
        self.resumptionState = resumptionState
    }
}
