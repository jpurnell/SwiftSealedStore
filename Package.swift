// swift-tools-version: 6.2
// legibility:description: Seals values and files at rest with AES-256-GCM, a versioned header, key IDs and a derived key per seal.
//
// 6.2, not the local toolchain's default (6.4): a deploy host one release behind cannot resolve a newer
// manifest, and every sibling package in this portfolio declares 6.2 for that reason.

import PackageDescription

let package = Package(
    name: "SwiftSealedStore",
    // The five Apple platforms and Linux, by the owner's decision of 2026-12-21. SwiftSecureFileStore 1.1.0
    // was the first release to declare tvOS and watchOS; 1.2.0 adds the streamed read and replace that
    // SealedFile's streams need (design revision 4, section 9).
    platforms: [
        .macOS(.v14),
        .iOS(.v17),
        .tvOS(.v17),
        .watchOS(.v10),
        .visionOS(.v1),
    ],
    products: [
        .library(
            name: "SwiftSealedStore",
            targets: ["SwiftSealedStore"]
        ),
    ],
    dependencies: [
        // File locking, atomic and streamed replace, and permission checks for SealedFile.
        .package(url: "https://github.com/jpurnell/SwiftSecureFileStore.git", from: "1.2.0"),
        // `import Crypto` is the API (post-quantum proposal, rule 5): no algorithm is implemented here.
        .package(url: "https://github.com/apple/swift-crypto.git", from: "5.2.0"),
        .package(url: "https://github.com/swiftlang/swift-docc-plugin", from: "1.4.3"),
    ],
    targets: [
        .target(
            name: "SwiftSealedStore",
            dependencies: [
                .product(name: "SwiftSecureFileStore", package: "SwiftSecureFileStore"),
                .product(name: "Crypto", package: "swift-crypto"),
            ],
            swiftSettings: [
                .enableUpcomingFeature("ApproachableConcurrency"),
            ]
        ),
        .testTarget(
            name: "SwiftSealedStoreTests",
            dependencies: ["SwiftSealedStore"],
            // Reference vectors and the Python oracle that made them (Fixtures/README.md).
            resources: [.copy("Fixtures")],
            swiftSettings: [
                .enableUpcomingFeature("ApproachableConcurrency"),
            ]
        ),
    ]
)
