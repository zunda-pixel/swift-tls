/// Result of opening one application-era TLS record into caller-owned storage.
public struct TLSRecordDestinationResult: Sendable {
    /// Protocol output produced while processing the record.
    public let output: TLSOutput

    /// Number of authenticated application bytes initialized at the beginning
    /// of the caller's destination. Zero for control records.
    public let applicationDataByteCount: Int

    init(output: TLSOutput, applicationDataByteCount: Int = 0) {
        self.output = output
        self.applicationDataByteCount = applicationDataByteCount
    }
}
