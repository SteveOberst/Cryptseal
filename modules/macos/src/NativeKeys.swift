import CryptoKit
import Foundation
import LocalAuthentication
import Security

private struct NativeAgreementKey: ProtectedAgreementKey {
    let key: SecureEnclave.P256.KeyAgreement.PrivateKey
    var dataRepresentation: Data { key.dataRepresentation }
    var publicKey: P256.KeyAgreement.PublicKey { key.publicKey }
    func sharedSecretFromKeyAgreement(with peer: P256.KeyAgreement.PublicKey) throws -> SharedSecret {
        try key.sharedSecretFromKeyAgreement(with: peer)
    }
}

private struct NativeSigningKey: ProtectedSigningKey {
    let key: SecureEnclave.P256.Signing.PrivateKey
    var dataRepresentation: Data { key.dataRepresentation }
    var publicKey: P256.Signing.PublicKey { key.publicKey }
    func signature(for message: Data) throws -> P256.Signing.ECDSASignature {
        try key.signature(for: message)
    }
}

// Production has no runtime provider selector or simulation environment switch.
enum PlatformKeys {
    static var isAvailable: Bool { SecureEnclave.isAvailable }

    static func canUseBiometrics(_ context: LAContext, error: inout NSError?) -> Bool {
        context.canEvaluatePolicy(.deviceOwnerAuthenticationWithBiometrics, error: &error)
            && context.biometryType == .touchID
    }

    static func createAgreement(access: SecAccessControl, context: LAContext) throws -> any ProtectedAgreementKey {
        NativeAgreementKey(key: try SecureEnclave.P256.KeyAgreement.PrivateKey(
            compactRepresentable: false, accessControl: access, authenticationContext: context))
    }

    static func loadAgreement(_ data: Data, context: LAContext) throws -> any ProtectedAgreementKey {
        NativeAgreementKey(key: try SecureEnclave.P256.KeyAgreement.PrivateKey(
            dataRepresentation: data, authenticationContext: context))
    }

    static func createSigning(access: SecAccessControl, context: LAContext) throws -> any ProtectedSigningKey {
        NativeSigningKey(key: try SecureEnclave.P256.Signing.PrivateKey(
            compactRepresentable: false, accessControl: access, authenticationContext: context))
    }

    static func loadSigning(_ data: Data, context: LAContext) throws -> any ProtectedSigningKey {
        NativeSigningKey(key: try SecureEnclave.P256.Signing.PrivateKey(
            dataRepresentation: data, authenticationContext: context))
    }
}
