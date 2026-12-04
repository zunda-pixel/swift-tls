// swift-tools-version: 6.4
import PackageDescription

// Embedded toggle controls the experimental Embedded feature + WMO for the
// portable session layer. Lifetimes is enabled in both modes because the public
// byte boundary uses scoped Span borrows from swift-networking.
let embeddedEnabled = Context.environment["SWIFT_NETWORKING_EMBEDDED"] == "1"

let coreSettings: [SwiftSetting] = {
    var s: [SwiftSetting] = [.enableExperimentalFeature("Lifetimes")]
    if embeddedEnabled {
        s += [.enableExperimentalFeature("Embedded"), .unsafeFlags(["-wmo"])]
    }
    return s
}()

// The Tier-1 facade's dependencies are the same on Native, WASM, and Embedded.
// Stream TLS and DTLS 1.2 both use swift-ssl-owned mechanisms; this package only
// supplies session configuration, the concrete crypto strategy, and the
// caller-side Mutex.
let facadeDependencies: [Target.Dependency] = {
    var d: [Target.Dependency] = [
        .product(name: "NetworkingCore", package: "swift-networking"),
        .product(name: "NetworkingPOSIX", package: "swift-networking"),
        .product(name: "NetworkingWASI", package: "swift-networking"),
        .product(name: "TLSTypes", package: "swift-networking"),
        .product(name: "TLSWire", package: "swift-ssl"),
        .product(name: "DTLSWire", package: "swift-ssl"),
        .product(name: "DTLSHandshake", package: "swift-ssl"),
        .product(name: "DTLSRecord", package: "swift-ssl"),
        .product(name: "SSLDTLS", package: "swift-ssl"),
    ]
    d += [
        .product(name: "SSLCore", package: "swift-ssl"),
        .product(name: "SSLCryptoContracts", package: "swift-ssl"),
        .product(name: "SSLCrypto", package: "swift-ssl"),
        .product(name: "SSLASN1", package: "swift-ssl"),
        .product(name: "SSLX509", package: "swift-ssl"),
        .product(name: "SSLTLS", package: "swift-ssl"),
        .product(name: "SSLQUIC", package: "swift-ssl"),
    ]
    return d
}()

var packageProducts: [Product] = [
    // ---- Tier-1 facade (the default `import TLS`) ----
    .library(name: "TLS", targets: ["TLS"]),
    // ---- QUIC TLS session boundary ----
    .library(name: "QUICTLS", targets: ["QUICTLS"]),
]

var packageTargets: [Target] = [
        // ---- Tier-1 facade: TLSClient/TLSServer/DTLSClient/DTLSServer ----
        // The only public-facing stream/DTLS module a normal user imports. It
        // uses owned values and scoped Span borrows at the boundary, and exposes
        // one typed error family.
        // All targets use the same swift-ssl certificate and signing path. The
        // platform implementation may specialize allocation or synchronization,
        // but the session contract and ownership semantics do not change.
        .target(
            name: "TLS",
            dependencies: facadeDependencies,
            path: "Sources/TLS",
            exclude: [
                "CONTEXT.md",
            ],
            swiftSettings: coreSettings
        ),
        .target(
            name: "QUICTLS",
            dependencies: [
                .product(name: "SSLCore", package: "swift-ssl"),
                .product(name: "SSLCrypto", package: "swift-ssl"),
                .product(name: "SSLQUIC", package: "swift-ssl"),
                .product(name: "SSLTLS", package: "swift-ssl"),
                .product(name: "SSLX509", package: "swift-ssl"),
                .product(name: "TLSTypes", package: "swift-networking"),
            ],
            path: "Sources/QUICTLS",
            swiftSettings: coreSettings
        ),
        .executableTarget(
            name: "swift-tls-facade-validation",
            dependencies: [
                "TLS",
                .product(name: "NetworkingCore", package: "swift-networking"),
                .product(name: "SSLCrypto", package: "swift-ssl"),
            ],
            path: "Validation/Targets/FacadeValidation",
            swiftSettings: coreSettings
        ),
        .testTarget(
            name: "TLSCanonicalTests",
            dependencies: [
                "TLS",
                .product(name: "NetworkingCore", package: "swift-networking"),
                .product(name: "SSLCrypto", package: "swift-ssl"),
                .product(name: "SSLDTLS", package: "swift-ssl"),
                .product(name: "DTLSWire", package: "swift-ssl"),
                .product(name: "DTLSRecord", package: "swift-ssl"),
            ],
            path: "Tests/TLSCanonicalTests"
        ),
]

if Context.environment["SWIFT_TLS_ENABLE_BENCHMARKS"] == "1" {
    packageProducts.append(
        .executable(
            name: "swift-tls-dtls-copy-budget-benchmark",
            targets: ["TLSDTLSCopyBudgetBenchmark"]
        )
    )
    packageTargets.append(
        .executableTarget(
            name: "TLSDTLSCopyBudgetBenchmark",
            dependencies: ["TLS"],
            path: "Benchmarks/DTLSCopyBudget/SwiftWorker",
            swiftSettings: coreSettings
        )
    )
}

let package = Package(
    // This package owns the public TLS-family session contracts above swift-ssl.
    name: "swift-tls",
    platforms: [
        .macOS(.v26), .iOS(.v26), .tvOS(.v26),
        .watchOS(.v26), .visionOS(.v26),
    ],
    products: packageProducts,
    dependencies: [
        .package(
            url: "https://github.com/zunda-pixel/swift-ssl.git",
            revision: "86d5ce7b65180bccb1c84cc51c8d496bbe6e47e6"
        ),
        .package(
            url: "https://github.com/1amageek/swift-networking.git",
            .upToNextMinor(from: "0.1.0")
        ),
    ],
    targets: packageTargets
)
