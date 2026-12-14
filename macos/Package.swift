// swift-tools-version: 5.10
import PackageDescription

let package = Package(
    name: "JimmyProof",
    platforms: [.macOS(.v14)],
    products: [
        .library(name: "JimmyProofCore", targets: ["JimmyProofCore"]),
        .executable(name: "JimmyProofApp", targets: ["JimmyProofApp"]),
    ],
    targets: [
        .target(name: "JimmyProofCore", path: "Sources/JimmyProofCore"),
        .executableTarget(name: "JimmyProofApp", dependencies: ["JimmyProofCore"], path: "Sources/JimmyProofApp"),
        .testTarget(name: "JimmyProofCoreTests", dependencies: ["JimmyProofCore"], path: "Tests/JimmyProofCoreTests"),
    ]
)
