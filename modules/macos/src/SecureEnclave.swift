import CryptoKit
import Foundation
import LocalAuthentication
import Security


private let keySize = 32
private let nonceSize = 12
private let tagSize = 16



private func data(_ pointer: UnsafePointer<UInt8>?, _ count: Int) -> Data {
    guard let pointer, count > 0 else { return Data() }
    return Data(bytes: pointer, count: count)
}

private func copy(_ source: Data, to destination: UnsafeMutablePointer<UInt8>?) {
    if let destination, !source.isEmpty {
        source.copyBytes(to: destination, count: source.count)
    }
}

private func load(_ reference: UnsafePointer<UInt8>, _ size: Int, _ auth: LAContext) throws
    -> any ProtectedAgreementKey {
    try PlatformKeys.loadAgreement(data(reference, size), context: auth)
}

@_cdecl("cs_mac_probe")
func macProbe(_ detail: UnsafeMutablePointer<UInt32>) -> UInt32 {
    detail.pointee = 0
    guard PlatformKeys.isAvailable else { return Status.enclaveMissing.rawValue }
    let auth = authenticationContext(reason: "Unlock data protected by Cryptseal", silent: true)
    defer { auth.invalidate() }
    var error: NSError?
    guard PlatformKeys.canUseBiometrics(auth, error: &error) else {
        detail.pointee = UInt32(truncatingIfNeeded: error?.code ?? 0)
        return error.map { operationStatus($0, fallback: .unavailable) }?.rawValue
            ?? Status.unavailable.rawValue
    }
    return Status.ok.rawValue
}

@_cdecl("cs_mac_create")
func macCreate(_ label: UnsafePointer<UInt8>?, _ labelSize: Int, _ out: UnsafeMutablePointer<UInt8>, _ capacity: Int,
               _ written: UnsafeMutablePointer<Int>, _ promptReason: UnsafePointer<CChar>?) -> UInt32 {
    createAgreement(label, labelSize, out, capacity, written, silent: false, promptReason: promptReason)
}

@_cdecl("cs_mac_create_silent")
func macCreateSilent(_ out: UnsafeMutablePointer<UInt8>, _ capacity: Int,
                     _ written: UnsafeMutablePointer<Int>) -> UInt32 {
    createAgreement(nil, 0, out, capacity, written, silent: true)
}

private func createAgreement(_ label: UnsafePointer<UInt8>?, _ labelSize: Int,
                             _ out: UnsafeMutablePointer<UInt8>, _ capacity: Int,
                             _ written: UnsafeMutablePointer<Int>, silent: Bool,
                             promptReason: UnsafePointer<CChar>? = nil) -> UInt32 {
    written.pointee = 0
    guard let name = String(data: data(label, labelSize), encoding: .utf8) else {
        return Status.invalidArgument.rawValue
    }
    guard let policy = try? EnclaveKeyPolicy.accessControl(silent: silent) else {
        return Status.securityPolicy.rawValue
    }
    let reason = name.isEmpty ? "Create a Cryptseal key" : "Create the Cryptseal key for \(name)"
    let auth = authenticationContext(reason: reason, silent: silent, promptReason: promptReason)
    defer { auth.invalidate() }
    do {
        let key = try PlatformKeys.createAgreement(access: policy, context: auth)
        let reference = key.dataRepresentation
        guard !reference.isEmpty, reference.count <= capacity else { return Status.platformError.rawValue }
        if silent {
            try checkSilentAgreement(key)
        }
        copy(reference, to: out)
        written.pointee = reference.count
        return Status.ok.rawValue
    } catch {
        return silent ? silentStatus(error) : operationStatus(error, fallback: .keyInaccessible).rawValue
    }
}

private func checkSilentAgreement(_ key: any ProtectedAgreementKey) throws {
    let peer = P256.KeyAgreement.PrivateKey().publicKey
    _ = try key.sharedSecretFromKeyAgreement(with: peer)
}

private func silentStatus(_ error: Error) -> UInt32 {
    let status = operationStatus(error, fallback: .keyInaccessible)
    return (status == .authFailed ? Status.interactionRequired : status).rawValue
}

@_cdecl("cs_mac_open_silent")
func macOpenSilent(_ reference: UnsafePointer<UInt8>, _ size: Int) -> UInt32 {
    let auth = authenticationContext(reason: "Unlock data protected by Cryptseal", silent: true)
    defer { auth.invalidate() }
    do {
        try checkSilentAgreement(load(reference, size, auth))
        return Status.ok.rawValue
    } catch { return silentStatus(error) }
}

@_cdecl("cs_mac_has_enclave")
func macHasEnclave() -> UInt32 {
    PlatformKeys.isAvailable ? Status.ok.rawValue : Status.enclaveMissing.rawValue
}

@_cdecl("cs_mac_open")
func macOpen(_ reference: UnsafePointer<UInt8>, _ size: Int) -> UInt32 {
    let auth = authenticationContext(reason: "Unlock data protected by Cryptseal", silent: true)
    defer { auth.invalidate() }
    do {
        let key = try load(reference, size, auth)
        let peer = P256.KeyAgreement.PrivateKey().publicKey
        do {
            _ = try key.sharedSecretFromKeyAgreement(with: peer)
            return Status.securityPolicy.rawValue
        } catch {
            let failure = operationStatus(error, fallback: .keyInaccessible)
            return failure == .authFailed ? Status.ok.rawValue : failure.rawValue
        }
    } catch { return operationStatus(error, fallback: .keyInaccessible).rawValue }
}

@_cdecl("cs_mac_wrap")
func macWrap(_ reference: UnsafePointer<UInt8>, _ size: Int,
             _ capsule: UnsafeMutablePointer<UInt8>, _ output: UnsafeMutablePointer<UInt8>) -> UInt32 {
    let auth = authenticationContext(reason: "Unlock data protected by Cryptseal", silent: true)
    defer { auth.invalidate() }
    do {
        let recipient = try load(reference, size, auth).publicKey
        let dataKey = SymmetricKey(size: .bits256)
        var plain = dataKey.withUnsafeBytes { Data($0) }
        defer { plain.resetBytes(in: 0..<plain.count) }
        let sealed = try KeyCapsule.seal(plain, recipient: recipient)
        copy(sealed, to: capsule)
        copy(plain, to: output)
        return Status.ok.rawValue
    } catch { return operationStatus(error, fallback: .keyInaccessible).rawValue }
}

@_cdecl("cs_mac_unwrap")
func macUnwrap(_ reference: UnsafePointer<UInt8>, _ size: Int,
               _ capsule: UnsafePointer<UInt8>, _ output: UnsafeMutablePointer<UInt8>,
               _ promptReason: UnsafePointer<CChar>?) -> UInt32 {
    unwrap(reference, size, capsule, output, silent: false, promptReason: promptReason)
}

@_cdecl("cs_mac_unwrap_silent")
func macUnwrapSilent(_ reference: UnsafePointer<UInt8>, _ size: Int,
                     _ capsule: UnsafePointer<UInt8>, _ output: UnsafeMutablePointer<UInt8>) -> UInt32 {
    unwrap(reference, size, capsule, output, silent: true)
}

private func unwrap(_ reference: UnsafePointer<UInt8>, _ size: Int,
                    _ capsule: UnsafePointer<UInt8>, _ output: UnsafeMutablePointer<UInt8>,
                    silent: Bool, promptReason: UnsafePointer<CChar>? = nil) -> UInt32 {
    guard let parsed = try? KeyCapsule.parse(data(capsule, KeyCapsule.size)) else {
        return Status.invalidCiphertext.rawValue
    }
    let auth = authenticationContext(reason: "Unlock data protected by Cryptseal", silent: silent,
                                     promptReason: promptReason)
    defer { auth.invalidate() }
    do {
        let recipient = try load(reference, size, auth)
        let secret = try recipient.sharedSecretFromKeyAgreement(with: parsed.ephemeral)
        guard var plain = try? KeyCapsule.open(
            parsed, secret: secret, recipient: recipient.publicKey.x963Representation) else {
            return Status.invalidCiphertext.rawValue
        }
        defer { plain.resetBytes(in: 0..<plain.count) }
        guard plain.count == keySize else { return Status.invalidCiphertext.rawValue }
        copy(plain, to: output)
        return Status.ok.rawValue
    } catch {
        return silent ? silentStatus(error) : operationStatus(error, fallback: .keyInaccessible).rawValue
    }
}

@_cdecl("cs_mac_check_gate")
func macCheckGate(_ reference: UnsafePointer<UInt8>, _ size: Int) -> UInt32 {
    let peer = P256.KeyAgreement.PrivateKey().publicKey
    let allowed = authenticationContext(reason: "Unlock data protected by Cryptseal", silent: false)
    do {
        defer { allowed.invalidate() }
        let key = try load(reference, size, allowed)
        _ = try key.sharedSecretFromKeyAgreement(with: peer)
    } catch { return operationStatus(error, fallback: .keyInaccessible).rawValue }
    let denied = authenticationContext(reason: "Unlock data protected by Cryptseal", silent: true)
    defer { denied.invalidate() }
    do {
        let key = try load(reference, size, denied)
        _ = try key.sharedSecretFromKeyAgreement(with: peer)
        return Status.securityPolicy.rawValue
    } catch {
        return (operationStatus(error, fallback: .inconclusive) == .authFailed ? Status.ok : .inconclusive).rawValue
    }
}

@_cdecl("cs_mac_random")
func macRandom(_ output: UnsafeMutablePointer<UInt8>, _ size: Int) -> UInt32 {
    SecRandomCopyBytes(kSecRandomDefault, size, output) == errSecSuccess
        ? Status.ok.rawValue : Status.platformError.rawValue
}

@_cdecl("cs_mac_sha256")
func macSha256(_ input: UnsafePointer<UInt8>?, _ size: Int, _ output: UnsafeMutablePointer<UInt8>) {
    copy(Data(SHA256.hash(data: data(input, size))), to: output)
}

@_cdecl("cs_mac_aead")
func macAead(_ encrypt: UInt8, _ key: UnsafePointer<UInt8>, _ nonce: UnsafePointer<UInt8>,
             _ aad: UnsafePointer<UInt8>?, _ aadSize: Int, _ input: UnsafePointer<UInt8>?, _ size: Int,
             _ output: UnsafeMutablePointer<UInt8>?, _ tag: UnsafeMutablePointer<UInt8>) -> UInt32 {
    let symmetric = SymmetricKey(data: UnsafeRawBufferPointer(start: key, count: keySize))
    let contextData = data(aad, aadSize)
    var content = data(input, size)
    if encrypt != 0 {
        defer { content.resetBytes(in: 0..<content.count) }
        do {
            let iv = try AES.GCM.Nonce(data: data(nonce, nonceSize))
            let sealed = try AES.GCM.seal(content, using: symmetric, nonce: iv, authenticating: contextData)
            copy(sealed.ciphertext, to: output)
            copy(sealed.tag, to: tag)
            return Status.ok.rawValue
        } catch { return Status.platformError.rawValue }
    }
    do {
        let iv = try AES.GCM.Nonce(data: data(nonce, nonceSize))
        let sealed = try AES.GCM.SealedBox(nonce: iv, ciphertext: content, tag: data(tag, tagSize))
        var plain = try AES.GCM.open(sealed, using: symmetric, authenticating: contextData)
        defer { plain.resetBytes(in: 0..<plain.count) }
        copy(plain, to: output)
        return Status.ok.rawValue
    } catch { return Status.invalidCiphertext.rawValue }
}
