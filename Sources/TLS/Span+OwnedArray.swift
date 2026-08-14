import NetworkingCore

extension Span where Element == UInt8 {
    /// Materializes a borrowed view when a mechanism must retain the bytes.
    func copiedArray() -> [UInt8] {
        var output = [UInt8](repeating: 0, count: count)
        var index = 0
        while index < count {
            output[index] = self[index]
            index += 1
        }
        return output
    }
}
