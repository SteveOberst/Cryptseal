#if !CRYPTSEAL_MACOS_SIMULATION
#error("SimulatedAppleAPI.swift belongs only in the isolated macOS simulation target")
#endif

import CryptoKit
import Foundation
import LocalAuthentication
import Security

// Test-module declarations shadow the imported SDK types. NativeKeys.swift and
// every other production file compile unchanged against this used API subset.
// The production module never includes this file and resolves the real SDK types.
typealias SecureEnclave = SimulatedSecureEnclaveAPI
typealias LAContext = SimulatedLAContextAPI

// Software secrets are deliberately persisted here. This is a behavioral test
// model, never a Secure Enclave implementation or a production storage provider.
private enum Simulation {
    static let marker = "CRYPTSEAL_TEST_FIXTURE_DO_NOT_DISTRIBUTE"
    static let referencePrefix = Data("Cryptseal simulated enclave\0".utf8)
    static func setting(_ name: String, _ fallback: String) -> String {
        ProcessInfo.processInfo.environment["CRYPTSEAL_TEST_MACOS_" + name] ?? fallback
    }
    static func root() throws -> URL {
        guard let path = ProcessInfo.processInfo.environment["CRYPTSEAL_TEST_MACOS_STATE"],
              path.hasPrefix("/") else {
            throw NSError(domain: "CryptsealSimulation", code: 1)
        }
        let directory = URL(fileURLWithPath: path, isDirectory: true)
        try FileManager.default.createDirectory(at: directory, withIntermediateDirectories: true,
                                               attributes: [.posixPermissions: 0o700])
        return directory
    }
    static func error(_ code: OSStatus) -> NSError {
        NSError(domain: NSOSStatusErrorDomain, code: Int(code))
    }
    static func authError(_ code: LAError.Code) -> NSError {
        NSError(domain: LAError.errorDomain, code: code.rawValue)
    }
    static func record(_ operation: String, context: LAContext? = nil, result: String = "ok") throws {
        var event: [String: Any] = ["operation": operation, "result": result, "marker": marker]
        if let context {
            event["silent"] = context.interactionNotAllowed
            event["reason"] = context.localizedReason
            event["fallback"] = context.localizedFallbackTitle ?? ""
            event["reuse"] = context.touchIDAuthenticationAllowableReuseDuration
        }
        let path = try root().appendingPathComponent("events.jsonl")
        if !FileManager.default.fileExists(atPath: path.path) {
            guard FileManager.default.createFile(atPath: path.path, contents: nil,
                                                attributes: [.posixPermissions: 0o600]) else {
                throw error(errSecIO)
            }
        }
        let handle = try FileHandle(forWritingTo: path)
        defer { try? handle.close() }
        _ = try handle.seekToEnd()
        try handle.write(contentsOf: JSONSerialization.data(withJSONObject: event) + Data([10]))
    }
    static func authorize(_ operation: String, context: LAContext) throws {
        guard !context.invalidated else { throw authError(.invalidContext) }
        let mode = setting("AUTH", "allow")
        // Silent probes must fail even after an earlier successful interaction.
        // The explicit bad-provider mode tests the production gate's refusal.
        if context.interactionNotAllowed && mode != "silent-success" {
            try record(operation + "-auth", context: context, result: "silent-denied")
            throw error(errSecInteractionNotAllowed)
        }
        try record(operation + "-auth", context: context, result: mode)
        switch mode {
        case "allow", "silent-success": return
        case "cancel": throw authError(.userCancel)
        case "system-cancel": throw authError(.systemCancel)
        case "deny": throw authError(.authenticationFailed)
        case "lockout": throw authError(.biometryLockout)
        case "unavailable": throw authError(.biometryNotAvailable)
        case "not-enrolled": throw authError(.biometryNotEnrolled)
        case "unknown": throw NSError(domain: "CryptsealSimulation", code: 2)
        default: throw NSError(domain: "CryptsealSimulation", code: 3)
        }
    }

    struct StoredKey: Codable {
        let marker: String
        let kind: String
        let device: String
        let biometry: String
        let secret: Data
    }
    static func create(_ secret: Data, kind: String, context: LAContext) throws -> Data {
        if setting("CREATE_ERROR", "none") == "cancel" { throw authError(.userCancel) }
        let identifier = UUID().uuidString.lowercased()
        let key = StoredKey(marker: marker, kind: kind, device: setting("DEVICE", "device-a"),
                            biometry: setting("BIOMETRY_SET", "set-a"), secret: secret)
        let path = try root().appendingPathComponent(identifier + ".simkey")
        try JSONEncoder().encode(key).write(to: path, options: .atomic)
        try FileManager.default.setAttributes([.posixPermissions: 0o600], ofItemAtPath: path.path)
        try record("api-create-" + kind, context: context)
        return referencePrefix + Data(identifier.utf8)
    }
    static func load(_ reference: Data, kind: String) throws -> Data {
        guard reference.starts(with: referencePrefix),
              let name = String(data: reference.dropFirst(referencePrefix.count), encoding: .utf8),
              name.count == 36, let identifier = UUID(uuidString: name) else {
            throw error(errSecDecode)
        }
        let path = try root().appendingPathComponent(identifier.uuidString.lowercased() + ".simkey")
        guard let bytes = try? Data(contentsOf: path),
              let key = try? JSONDecoder().decode(StoredKey.self, from: bytes),
              key.marker == marker, key.kind == kind,
              key.device == setting("DEVICE", "device-a"),
              (kind == "agreement-silent" || key.biometry == setting("BIOMETRY_SET", "set-a")) else {
            throw error(errSecItemNotFound)
        }
        return key.secret
    }
}

final class SimulatedLAContextAPI {
    var localizedReason = ""
    var localizedFallbackTitle: String?
    var touchIDAuthenticationAllowableReuseDuration: TimeInterval = 0
    var interactionNotAllowed = false
    private(set) var invalidated = false
    var biometryType: LABiometryType {
        Simulation.setting("AVAILABILITY", "available") == "available" ? .touchID : .none
    }
    func invalidate() { invalidated = true }
    func canEvaluatePolicy(_ policy: LAPolicy, error: UnsafeMutablePointer<NSError?>?) -> Bool {
        do {
            try Simulation.record("api-can-evaluate-policy", context: self, result: String(policy.rawValue))
            guard !invalidated else { throw Simulation.authError(.invalidContext) }
            guard policy == .deviceOwnerAuthenticationWithBiometrics else {
                throw Simulation.authError(.invalidContext)
            }
            switch Simulation.setting("AVAILABILITY", "available") {
            case "available", "no-touch-id": return true
            case "not-enrolled": throw Simulation.authError(.biometryNotEnrolled)
            case "lockout": throw Simulation.authError(.biometryLockout)
            default: throw Simulation.authError(.biometryNotAvailable)
            }
        } catch let failure {
            error?.pointee = failure as NSError
            return false
        }
    }
}

enum SimulatedSecureEnclaveAPI {
    static var isAvailable: Bool {
        ProcessInfo.processInfo.environment["CRYPTSEAL_TEST_MACOS_STATE"] != nil
            && Simulation.setting("AVAILABILITY", "available") != "no-enclave"
    }
    enum P256 {
        enum KeyAgreement {
            struct PrivateKey {
                let dataRepresentation: Data
                private let key: CryptoKit.P256.KeyAgreement.PrivateKey
                private let context: LAContext
                private let kind: String
                var publicKey: CryptoKit.P256.KeyAgreement.PublicKey { key.publicKey }

                init(compactRepresentable: Bool, accessControl: SecAccessControl,
                     authenticationContext: LAContext?) throws {
                    context = authenticationContext ?? LAContext()
                    kind = context.interactionNotAllowed ? "agreement-silent" : "agreement"
                    key = CryptoKit.P256.KeyAgreement.PrivateKey(compactRepresentable: compactRepresentable)
                    dataRepresentation = try Simulation.create(
                        key.rawRepresentation, kind: kind, context: context)
                }
                init(dataRepresentation: Data, authenticationContext: LAContext?) throws {
                    context = authenticationContext ?? LAContext()
                    try Simulation.record("api-load-agreement", context: context)
                    if let silentKey = try? Simulation.load(dataRepresentation, kind: "agreement-silent") {
                        kind = "agreement-silent"
                        key = try CryptoKit.P256.KeyAgreement.PrivateKey(rawRepresentation: silentKey)
                    } else {
                        kind = "agreement"
                        key = try CryptoKit.P256.KeyAgreement.PrivateKey(
                            rawRepresentation: Simulation.load(dataRepresentation, kind: kind))
                    }
                    self.dataRepresentation = dataRepresentation
                }
                func sharedSecretFromKeyAgreement(with peer: CryptoKit.P256.KeyAgreement.PublicKey) throws
                    -> SharedSecret {
                    _ = try Simulation.load(dataRepresentation, kind: kind)
                    if kind == "agreement" {
                        try Simulation.authorize("agreement", context: context)
                    }
                    try Simulation.record("private-agreement", context: context)
                    return try key.sharedSecretFromKeyAgreement(with: peer)
                }
            }
        }
        enum Signing {
            struct PrivateKey {
                let dataRepresentation: Data
                private let key: CryptoKit.P256.Signing.PrivateKey
                private let context: LAContext
                var publicKey: CryptoKit.P256.Signing.PublicKey { key.publicKey }

                init(compactRepresentable: Bool, accessControl: SecAccessControl,
                     authenticationContext: LAContext?) throws {
                    context = authenticationContext ?? LAContext()
                    key = CryptoKit.P256.Signing.PrivateKey(compactRepresentable: compactRepresentable)
                    dataRepresentation = try Simulation.create(
                        key.rawRepresentation, kind: "signing", context: context)
                }
                init(dataRepresentation: Data, authenticationContext: LAContext?) throws {
                    context = authenticationContext ?? LAContext()
                    try Simulation.record("api-load-signing", context: context)
                    key = try CryptoKit.P256.Signing.PrivateKey(
                        rawRepresentation: Simulation.load(dataRepresentation, kind: "signing"))
                    self.dataRepresentation = dataRepresentation
                }
                func signature<D: DataProtocol>(for message: D) throws -> CryptoKit.P256.Signing.ECDSASignature {
                    _ = try Simulation.load(dataRepresentation, kind: "signing")
                    try Simulation.authorize("sign", context: context)
                    try Simulation.record("private-sign", context: context)
                    return try key.signature(for: message)
                }
            }
        }
    }
}
