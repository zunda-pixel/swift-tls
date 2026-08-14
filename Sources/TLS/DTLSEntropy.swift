import NetworkingCore
import SSLCore
import SSLDTLS

enum DTLSEntropy {
    static func randomBytes(count: Int) throws(DTLSEngineError) -> [UInt8] {
        guard count >= 0 else {
            throw .invalidConfiguration(reason: "DTLS entropy byte count must be nonnegative")
        }
        var output = [UInt8](repeating: 0, count: count)
        do {
            try output.withUnsafeMutableBufferPointer { buffer throws(EntropyError) in
                var destination = MutableSpan(_unsafeElements: buffer)
                try SystemEntropySource().fill(&destination)
            }
        } catch {
            throw .internalError(reason: "DTLS entropy source failed")
        }
        return output
    }
}
