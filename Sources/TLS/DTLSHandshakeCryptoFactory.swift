import NetworkingCore
import SSLCrypto
import DTLSHandshakeCore

enum DTLSHandshakeCryptoFactory {
    static func makePRFContext() -> DTLSPRFContext {
        DTLSPRFContext(
            hmacSHA256: { first, second, key in
                authenticateSHA256(first: first, second: second, key: key)
            },
            hmacSHA384: { first, second, key in
                authenticateSHA384(first: first, second: second, key: key)
            }
        )
    }

    static func makeTranscriptContext() -> DTLSTranscriptContext {
        DTLSTranscriptContext(
            sha256: { hashSHA256($0) },
            sha384: { hashSHA384($0) }
        )
    }

    static func cookieAuthenticationCode(
        for message: [UInt8],
        key: [UInt8]
    ) -> [UInt8] {
        var output = [UInt8](repeating: 0, count: HMACSHA256.tagByteCount)
        do {
            var destination = output.mutableSpan
            try HMACSHA256.authenticate(
                message.span,
                using: key.span,
                into: &destination
            )
        } catch {
            preconditionFailure("DTLS cookie HMAC uses validated output storage")
        }
        return output
    }

    static func isValidCookieAuthenticationCode(
        _ authenticationCode: [UInt8],
        for message: [UInt8],
        key: [UInt8]
    ) -> Bool {
        do {
            return try HMACSHA256.isValidAuthenticationCode(
                authenticationCode.span,
                authenticating: message.span,
                using: key.span
            )
        } catch {
            return false
        }
    }

    private static func authenticateSHA256(
        first: [UInt8],
        second: [UInt8]?,
        key: [UInt8]
    ) -> [UInt8] {
        var context: HMACSHA256Context
        do {
            context = try HMACSHA256.makeContext(authenticatingWith: key.span)
            try context.update(first.span)
            if let second { try context.update(second.span) }
            var output = [UInt8](repeating: 0, count: HMACSHA256.tagByteCount)
            var destination = output.mutableSpan
            try context.finalize(into: &destination)
            return output
        } catch {
            preconditionFailure("DTLS PRF SHA-256 uses validated output storage")
        }
    }

    private static func authenticateSHA384(
        first: [UInt8],
        second: [UInt8]?,
        key: [UInt8]
    ) -> [UInt8] {
        var context: HMACSHA384Context
        do {
            context = try HMACSHA384.makeContext(authenticatingWith: key.span)
            try context.update(first.span)
            if let second { try context.update(second.span) }
            var output = [UInt8](repeating: 0, count: HMACSHA384.tagByteCount)
            var destination = output.mutableSpan
            try context.finalize(into: &destination)
            return output
        } catch {
            preconditionFailure("DTLS PRF SHA-384 uses validated output storage")
        }
    }

    private static func hashSHA256(_ message: [UInt8]) -> [UInt8] {
        hash(
            message,
            byteCount: SHA256.digestByteCount,
            operation: { (
                input: Span<UInt8>,
                output: inout MutableSpan<UInt8>
            ) throws(CryptoInputError) -> Void in
                try SHA256.hash(input, into: &output)
            }
        )
    }

    private static func hashSHA384(_ message: [UInt8]) -> [UInt8] {
        hash(
            message,
            byteCount: SHA384.digestByteCount,
            operation: { (
                input: Span<UInt8>,
                output: inout MutableSpan<UInt8>
            ) throws(CryptoInputError) -> Void in
                try SHA384.hash(input, into: &output)
            }
        )
    }

    private static func hash(
        _ message: [UInt8],
        byteCount: Int,
        operation: (Span<UInt8>, inout MutableSpan<UInt8>) throws(CryptoInputError) -> Void
    ) -> [UInt8] {
        var output = [UInt8](repeating: 0, count: byteCount)
        do {
            var destination = output.mutableSpan
            try operation(message.span, &destination)
        } catch {
            preconditionFailure("DTLS transcript hash uses validated output storage")
        }
        return output
    }
}
