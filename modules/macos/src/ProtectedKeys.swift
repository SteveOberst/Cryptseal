import CryptoKit
import Foundation
import LocalAuthentication
import Security

// Only the key-provider boundary is substituted in the simulated test target.
// Capsule construction, authentication contexts and bridge functions are shared.
protocol ProtectedAgreementKey {
    var dataRepresentation: Data { get }
    var publicKey: P256.KeyAgreement.PublicKey { get }
    func sharedSecretFromKeyAgreement(with peer: P256.KeyAgreement.PublicKey) throws -> SharedSecret
}

protocol ProtectedSigningKey {
    var dataRepresentation: Data { get }
    var publicKey: P256.Signing.PublicKey { get }
    func signature(for message: Data) throws -> P256.Signing.ECDSASignature
}

enum EnclaveKeyPolicy {
    static let flags: SecAccessControlCreateFlags = [.privateKeyUsage, .biometryCurrentSet]

    static func accessControl(silent: Bool = false) throws -> SecAccessControl {
        var error: Unmanaged<CFError>?
        guard let access = SecAccessControlCreateWithFlags(
            nil, kSecAttrAccessibleWhenUnlockedThisDeviceOnly,
            silent ? [.privateKeyUsage] : flags, &error) else {
            if let error { throw error.takeRetainedValue() as Error }
            throw NSError(domain: NSOSStatusErrorDomain, code: Int(errSecParam))
        }
        return access
    }
}
