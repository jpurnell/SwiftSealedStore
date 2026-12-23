// swift-tools-version: 6.2
// Generates the legacy-format test fixtures with each deployed consumer's own sealing code.
// Not part of SwiftSealedStore's build; run by hand (see README.md beside this file).

import PackageDescription

let package = Package(
    name: "LegacyFixtures",
    platforms: [.macOS(.v15)],  // InboxKit needs macOS 15
    dependencies: [
        // The same URL SwiftMCPClient uses, so one swift-oauth resolves for both (a path here
        // would be a second identity for the same package). The resolved version is recorded.
        .package(url: "https://github.com/jpurnell/swift-oauth", from: "1.1.0"),
        .package(path: "../../../SwiftMCPClient"),
        .package(path: "../../../SwiftPushInbox"),
    ],
    targets: [
        .executableTarget(
            name: "LegacyFixtures",
            dependencies: [
                .product(name: "SwiftOAuthClient", package: "swift-oauth"),
                .product(name: "MCPClient", package: "SwiftMCPClient"),
                .product(name: "InboxKit", package: "SwiftPushInbox"),
            ]
        ),
    ]
)
