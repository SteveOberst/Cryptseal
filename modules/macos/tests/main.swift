import CryptoKit
import Foundation
import LocalAuthentication
import Security

private var checks = 0

private func check(_ condition: @autoclosure () -> Bool, _ message: String) {
    guard condition() else { fatalError("FAIL: \(message)") }
    checks += 1
}

private func rejects(_ message: String, _ operation: () throws -> Void) {
    do {
        try operation()
        fatalError("FAIL: \(message)")
    } catch { checks += 1 }
}

private func capsuleChecks() throws {
    let recipient = P256.KeyAgreement.PrivateKey(compactRepresentable: false)
    let other = P256.KeyAgreement.PrivateKey(compactRepresentable: false)
    var dataKey = Data((0..<KeyCapsule.keySize).map(UInt8.init))
    defer { dataKey.resetBytes(in: 0..<dataKey.count) }
    let encoded = try KeyCapsule.seal(dataKey, recipient: recipient.publicKey)
    check(encoded.count == 125, "wire capsule is exactly 125 bytes")
    check(encoded[0] == 4, "capsule begins with an uncompressed X9.63 point")
    let anotherCapsule = try KeyCapsule.seal(dataKey, recipient: recipient.publicKey)
    check(anotherCapsule != encoded,
          "ephemeral key and nonce randomize wrapping")
    let parsed = try KeyCapsule.parse(encoded)
    let shared = try recipient.sharedSecretFromKeyAgreement(with: parsed.ephemeral)
    var plain = try KeyCapsule.open(
        parsed, secret: shared, recipient: recipient.publicKey.x963Representation)
    defer { plain.resetBytes(in: 0..<plain.count) }
    check(plain == dataKey, "production HKDF and AES-GCM recover the DEK")

    for size in 0..<KeyCapsule.size {
        rejects("reject truncated capsule \(size)") {
            _ = try KeyCapsule.parse(Data(encoded.prefix(size)))
        }
    }
    rejects("reject trailing capsule bytes") {
        _ = try KeyCapsule.parse(encoded + Data([0]))
    }
    for size in [0, 31, 33] {
        rejects("seal only accepts 32-byte DEKs") {
            _ = try KeyCapsule.seal(Data(repeating: 0, count: size),
                                    recipient: recipient.publicKey)
        }
    }
    var invalidPoint = encoded
    invalidPoint.replaceSubrange(0..<KeyCapsule.pointSize,
                                with: Data(repeating: 0, count: KeyCapsule.pointSize))
    rejects("reject invalid elliptic-curve point before key access") {
        _ = try KeyCapsule.parse(invalidPoint)
    }
    for offset in KeyCapsule.pointSize..<KeyCapsule.size {
        var changed = encoded
        changed[offset] ^= 1
        let changedCapsule = try KeyCapsule.parse(changed)
        rejects("reject altered nonce, ciphertext, or tag at \(offset)") {
            _ = try KeyCapsule.open(changedCapsule, secret: shared,
                                   recipient: recipient.publicKey.x963Representation)
        }
    }
    let wrongShared = try other.sharedSecretFromKeyAgreement(with: parsed.ephemeral)
    rejects("another recipient cannot recover the DEK") {
        _ = try KeyCapsule.open(parsed, secret: wrongShared,
                               recipient: other.publicKey.x963Representation)
    }
    rejects("HKDF binds the recipient public key independently of ECDH") {
        _ = try KeyCapsule.open(parsed, secret: shared,
                               recipient: other.publicKey.x963Representation)
    }
    var changedPoint = encoded
    changedPoint.replaceSubrange(0..<KeyCapsule.pointSize,
                                  with: other.publicKey.x963Representation)
    let changedCapsule = try KeyCapsule.parse(changedPoint)
    let changedShared = try recipient.sharedSecretFromKeyAgreement(
        with: changedCapsule.ephemeral)
    rejects("a substituted valid point cannot authenticate the capsule") {
        _ = try KeyCapsule.open(changedCapsule, secret: changedShared,
                               recipient: recipient.publicKey.x963Representation)
    }

    // Independent wire construction verifies HKDF parameters and the 32-byte
    // payload invariant, rather than only testing seal against its own open.
    let ephemeral = P256.KeyAgreement.PrivateKey(compactRepresentable: false)
    let point = ephemeral.publicKey.x963Representation
    let independentSecret = try ephemeral.sharedSecretFromKeyAgreement(
        with: recipient.publicKey)
    let key = independentSecret.hkdfDerivedSymmetricKey(
        using: SHA256.self, salt: Data("Cryptseal v1 macOS DEK wrapping".utf8),
        sharedInfo: recipient.publicKey.x963Representation + point,
        outputByteCount: 32)
    let independent = try AES.GCM.seal(dataKey, using: key, authenticating: point)
    let independentCapsule = try KeyCapsule.parse(point + independent.combined!)
    let recipientSecret = try recipient.sharedSecretFromKeyAgreement(
        with: independentCapsule.ephemeral)
    var recovered = try KeyCapsule.open(independentCapsule, secret: recipientSecret,
                                        recipient: recipient.publicKey.x963Representation)
    defer { recovered.resetBytes(in: 0..<recovered.count) }
    check(recovered == dataKey, "independent CryptoKit capsule interoperates")
}

private func aead(
    encrypt: Bool, key: [UInt8], nonce: [UInt8], aad: [UInt8], input: [UInt8],
    output: inout [UInt8], tag: inout [UInt8]
) -> UInt32 {
    key.withUnsafeBufferPointer { keyBytes in
        nonce.withUnsafeBufferPointer { nonceBytes in
            aad.withUnsafeBufferPointer { aadBytes in
                input.withUnsafeBufferPointer { inputBytes in
                    output.withUnsafeMutableBufferPointer { outputBytes in
                        tag.withUnsafeMutableBufferPointer { tagBytes in
                            macAead(encrypt ? 1 : 0, keyBytes.baseAddress!,
                                    nonceBytes.baseAddress!, aadBytes.baseAddress,
                                    aadBytes.count, inputBytes.baseAddress,
                                    inputBytes.count, outputBytes.baseAddress,
                                    tagBytes.baseAddress!)
                        }
                    }
                }
            }
        }
    }
}

private func bridgeChecks() {
    var digest = [UInt8](repeating: 0, count: 32)
    digest.withUnsafeMutableBufferPointer { macSha256(nil, 0, $0.baseAddress!) }
    check(Data(digest).map { String(format: "%02x", $0) }.joined() ==
          "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855",
          "actual Swift SHA-256 bridge matches the empty-message vector")

    let key = [UInt8](repeating: 0, count: 32)
    let nonce = [UInt8](repeating: 0, count: 12)
    var tag = [UInt8](repeating: 0, count: 16)
    var empty = [UInt8]()
    check(aead(encrypt: true, key: key, nonce: nonce, aad: [], input: [],
               output: &empty, tag: &tag) == UInt32(CS_OK), "empty AEAD bridge input")
    check(tag == [0x53,0x0f,0x8a,0xfb,0xc7,0x45,0x36,0xb9,
                  0xa9,0x63,0xb4,0xf1,0xc4,0xcb,0x73,0x8b],
          "actual Swift AES-256-GCM bridge matches the NIST vector")
    let message: [UInt8] = [0, 1, 255, 0]
    var encrypted = [UInt8](repeating: 0, count: message.count)
    check(aead(encrypt: true, key: key, nonce: nonce, aad: [1, 2], input: message,
               output: &encrypted, tag: &tag) == UInt32(CS_OK), "binary AEAD encryption")
    var plain = [UInt8](repeating: 0xa5, count: message.count)
    check(aead(encrypt: false, key: key, nonce: nonce, aad: [1, 2], input: encrypted,
               output: &plain, tag: &tag) == UInt32(CS_OK) && plain == message,
          "binary AEAD decryption and AAD")
    plain = [UInt8](repeating: 0xa5, count: message.count)
    tag[0] ^= 1
    check(aead(encrypt: false, key: key, nonce: nonce, aad: [1, 2], input: encrypted,
               output: &plain, tag: &tag) == UInt32(CS_INVALID_CIPHERTEXT),
          "bad tag returns the ABI ciphertext status")
    check(plain == [UInt8](repeating: 0xa5, count: message.count),
          "failed bridge authentication leaves output untouched")

    let invalidLabel: [UInt8] = [0xff]
    var output = [UInt8](repeating: 0xa5, count: 256)
    var written = 99
    invalidLabel.withUnsafeBufferPointer { label in
        output.withUnsafeMutableBufferPointer { destination in
            check(macCreate(label.baseAddress, label.count, destination.baseAddress!,
                            destination.count, &written, nil) == UInt32(CS_INVALID_ARGUMENT),
                  "storage rejects invalid UTF-8 before enrollment")
            check(written == 0, "storage initializes its length output on failure")
            written = 99
            check(macSigningCreate(label.baseAddress, label.count,
                                   destination.baseAddress!, destination.count,
                                   &written, nil) == UInt32(CS_INVALID_ARGUMENT),
                  "signing rejects invalid UTF-8 before enrollment")
            check(written == 0, "signing initializes its length output on failure")
        }
    }
    check(output.allSatisfy { $0 == 0xa5 }, "invalid enrollment writes no reference")
    let invalidReference: [UInt8] = [1, 2, 3]
    invalidReference.withUnsafeBufferPointer { reference in
        output.withUnsafeMutableBufferPointer { destination in
            written = 99
            check(macSigningPublic(reference.baseAddress!, reference.count,
                                   destination.baseAddress!, destination.count,
                                   &written) == UInt32(CS_KEY_INACCESSIBLE),
                  "invalid signing marker fails before Secure Enclave access")
            check(written == 0, "failed public-key lookup initializes its length")
        }
    }
    check(output.allSatisfy { $0 == 0xa5 }, "failed public-key lookup writes no key")
}

private func authenticationChecks() {
    check(EnclaveKeyPolicy.flags == [.privateKeyUsage, .biometryCurrentSet],
          "storage and signing request the same current-biometry private-key policy")
    let silent = authenticationContext(reason: "Cryptseal test", silent: true)
    let interactive = authenticationContext(reason: "Cryptseal test", silent: false)
    defer { silent.invalidate(); interactive.invalidate() }
    check(silent !== interactive, "each call has an independent authentication context")
    check(silent.localizedReason == "Cryptseal test", "authentication reason is preserved")
    check(silent.localizedFallbackTitle == "", "password fallback title is suppressed")
    check(silent.touchIDAuthenticationAllowableReuseDuration == 0 &&
          interactive.touchIDAuthenticationAllowableReuseDuration == 0,
          "contexts request zero Touch ID reuse duration")
    check(silent.interactionNotAllowed && !interactive.interactionNotAllowed,
          "silent and interactive contexts request their intended policy")
    for code in [LAError.Code.userCancel, .systemCancel, .appCancel, .userFallback] {
        check(operationStatus(NSError(domain: LAError.errorDomain, code: code.rawValue),
                              fallback: .platformError) == .cancelled,
              "native cancellation maps to CANCELLED")
    }
    for code in [LAError.Code.authenticationFailed, .notInteractive] {
        check(operationStatus(NSError(domain: LAError.errorDomain, code: code.rawValue),
                              fallback: .platformError) == .authFailed,
              "native authentication denial maps to AUTH_FAILED")
    }
    let unavailable: [(LAError.Code, Status)] = [
        (.biometryNotAvailable, .unavailable),
        (.biometryNotEnrolled, .biometryNotEnrolled),
        (.biometryLockout, .authenticatorLocked)
    ]
    for (code, status) in unavailable {
        check(operationStatus(NSError(domain: LAError.errorDomain, code: code.rawValue),
                              fallback: .platformError) == status,
              "native biometric failures retain their distinct meanings")
    }
    for code in [errSecUserCanceled] {
        check(operationStatus(NSError(domain: NSOSStatusErrorDomain, code: Int(code)),
                              fallback: .platformError) == .cancelled,
              "Security cancellation maps to CANCELLED")
    }
    for code in [errSecInteractionNotAllowed, errSecAuthFailed] {
        check(operationStatus(NSError(domain: NSOSStatusErrorDomain, code: Int(code)),
                              fallback: .platformError) == .authFailed,
              "Security authentication failure maps to AUTH_FAILED")
    }
    for code in [errSecItemNotFound, errSecDecode] {
        check(operationStatus(NSError(domain: NSOSStatusErrorDomain, code: Int(code)),
                              fallback: .platformError) == .keyInaccessible,
              "Security credential failure maps to KEY_INACCESSIBLE")
    }
    check(operationStatus(NSError(domain: "CryptsealUnknown", code: 123),
                          fallback: .inconclusive) == .inconclusive,
          "unknown errors preserve the operation's fallback")
}

print("CRYPTSEAL_TEST_FIXTURE_DO_NOT_DISTRIBUTE")
do {
    try capsuleChecks()
    bridgeChecks()
    authenticationChecks()
    print("PASS: \(checks) macOS software cryptography and policy checks; no Secure Enclave key or Touch ID prompt")
} catch {
    fatalError("FAIL: unexpected macOS software test error: \(error)")
}
