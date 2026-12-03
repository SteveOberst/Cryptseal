import CryptoKit
import Foundation

// The same capsule implementation serves Secure Enclave keys and unattended
// protocol tests using software P-256 keys. It never selects a key provider.
enum KeyCapsule {
    static let keySize = 32
    static let pointSize = 65
    static let nonceSize = 12
    static let tagSize = 16
    static let size = pointSize + nonceSize + keySize + tagSize
    private static let domain = Data("Cryptseal v1 macOS DEK wrapping".utf8)

    struct Parsed {
        let point: Data
        let ephemeral: P256.KeyAgreement.PublicKey
        let sealed: AES.GCM.SealedBox
    }

    enum Failure: Error {
        case invalidSize
    }

    private static func wrappingKey(
        _ secret: SharedSecret, recipient: Data, ephemeral: Data
    ) -> SymmetricKey {
        secret.hkdfDerivedSymmetricKey(
            using: SHA256.self, salt: domain, sharedInfo: recipient + ephemeral,
            outputByteCount: keySize)
    }

    static func parse(_ bytes: Data) throws -> Parsed {
        guard bytes.count == size else { throw Failure.invalidSize }
        let point = Data(bytes.prefix(pointSize))
        return Parsed(
            point: point,
            ephemeral: try P256.KeyAgreement.PublicKey(x963Representation: point),
            sealed: try AES.GCM.SealedBox(combined: bytes.dropFirst(pointSize)))
    }

    static func seal(
        _ dataKey: Data, recipient: P256.KeyAgreement.PublicKey
    ) throws -> Data {
        guard dataKey.count == keySize else { throw Failure.invalidSize }
        let ephemeral = P256.KeyAgreement.PrivateKey(compactRepresentable: false)
        let point = ephemeral.publicKey.x963Representation
        let secret = try ephemeral.sharedSecretFromKeyAgreement(with: recipient)
        let key = wrappingKey(
            secret, recipient: recipient.x963Representation, ephemeral: point)
        let sealed = try AES.GCM.seal(dataKey, using: key, authenticating: point)
        guard let combined = sealed.combined,
              point.count == pointSize, combined.count == size - pointSize else {
            throw Failure.invalidSize
        }
        return point + combined
    }

    static func open(
        _ capsule: Parsed, secret: SharedSecret, recipient: Data
    ) throws -> Data {
        let key = wrappingKey(secret, recipient: recipient, ephemeral: capsule.point)
        var plain = try AES.GCM.open(
            capsule.sealed, using: key, authenticating: capsule.point)
        guard plain.count == keySize else {
            plain.resetBytes(in: 0..<plain.count)
            throw Failure.invalidSize
        }
        return plain
    }
}
