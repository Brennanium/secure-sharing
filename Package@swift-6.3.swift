// swift-tools-version: 6.3

import PackageDescription

let package = Package(
  name: "SecureSharing",
  platforms: [
    .iOS(.v16),
    .macOS(.v12),
    .tvOS(.v16),
    .visionOS(.v1),
  ],
  products: [
    .library(name: "SecureSharing", targets: ["SecureSharing"]),
    .library(name: "SecureCrypto", targets: ["SecureCrypto"]),
  ],
  dependencies: [
    .package(url: "https://github.com/pointfreeco/swift-concurrency-extras", from: "1.3.0"),
    .package(url: "https://github.com/pointfreeco/swift-dependencies", from: "1.5.1"),
    .package(url: "https://github.com/pointfreeco/xctest-dynamic-overlay", from: "1.13.0"),
    .package(url: "https://github.com/pointfreeco/swift-sharing", from: "2.0.0"),
  ],
  targets: [
    .target(
      name: "SecureCrypto",
      dependencies: [
        .product(name: "ConcurrencyExtras", package: "swift-concurrency-extras")
      ],
      swiftSettings: [.enableUpcomingFeature("NonisolatedNonsendingByDefault")]
    ),
    .target(
      name: "SecureSharing",
      dependencies: [
        "SecureCrypto",
        .product(name: "ConcurrencyExtras", package: "swift-concurrency-extras"),
        .product(name: "Dependencies", package: "swift-dependencies"),
        .product(name: "IssueReporting", package: "xctest-dynamic-overlay"),
        .product(name: "Sharing", package: "swift-sharing"),
      ],
      resources: [.process("PrivacyInfo.xcprivacy")],
      swiftSettings: [.enableUpcomingFeature("NonisolatedNonsendingByDefault")]
    ),
    .testTarget(
      name: "SecureCryptoTests",
      dependencies: ["SecureCrypto"]
    ),
    .testTarget(
      name: "SecureSharingTests",
      dependencies: [
        "SecureSharing",
        .product(name: "DependenciesTestSupport", package: "swift-dependencies"),
      ]
    ),
  ]
)
