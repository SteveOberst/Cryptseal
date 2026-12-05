import CryptoKit
import Foundation
import LocalAuthentication
import Security

private let signingMarker = Data("Cryptseal signing key\0".utf8)
private func signingData(_ pointer: UnsafePointer<UInt8>?, _ size: Int) -> Data {
    guard let pointer, size > 0 else { return Data() }
    return Data(bytes: pointer, count: size)
}


private func signingLoad(_ reference: UnsafePointer<UInt8>, _ size: Int, _ context: LAContext) throws
    -> any ProtectedSigningKey {
    let bytes = signingData(reference, size)
    guard bytes.starts(with: signingMarker), bytes.count > signingMarker.count else {
        throw NSError(domain: NSOSStatusErrorDomain, code: Int(errSecDecode))
    }
    return try PlatformKeys.loadSigning(
        Data(bytes.dropFirst(signingMarker.count)), context: context)
}

@_cdecl("cs_mac_signing_create")
func macSigningCreate(_ label: UnsafePointer<UInt8>?, _ labelSize: Int, _ output: UnsafeMutablePointer<UInt8>,
                      _ capacity: Int, _ written: UnsafeMutablePointer<Int>,
                      _ promptReason: UnsafePointer<CChar>?) -> UInt32 {
    written.pointee = 0
    guard let name = String(data: signingData(label, labelSize), encoding: .utf8) else { return UInt32(CS_INVALID_ARGUMENT) }
    guard let access = try? EnclaveKeyPolicy.accessControl() else {
        return UInt32(CS_SECURITY_POLICY)
    }
    let reason = name.isEmpty ? "Create a Cryptseal signing key" : "Create a signing key for \(name)"
    let context = authenticationContext(reason: reason, silent: false, promptReason: promptReason)
    defer { context.invalidate() }
    do {
        let key = try PlatformKeys.createSigning(access: access, context: context)
        let reference = signingMarker + key.dataRepresentation
        guard reference.count <= capacity else { return UInt32(CS_PLATFORM_ERROR) }
        reference.copyBytes(to: output, count: reference.count)
        written.pointee = reference.count
        return UInt32(CS_OK)
    } catch { return operationStatus(error, fallback: .keyInaccessible).rawValue }
}

@_cdecl("cs_mac_signing_public")
func macSigningPublic(_ reference: UnsafePointer<UInt8>, _ size: Int, _ output: UnsafeMutablePointer<UInt8>,
                      _ capacity: Int, _ written: UnsafeMutablePointer<Int>) -> UInt32 {
    written.pointee = 0
    let context = authenticationContext(reason: "Sign data with Cryptseal", silent: true)
    defer { context.invalidate() }
    do {
        let publicKey = try signingLoad(reference, size, context).publicKey.derRepresentation
        guard publicKey.count <= capacity else { return UInt32(CS_PLATFORM_ERROR) }
        publicKey.copyBytes(to: output, count: publicKey.count)
        written.pointee = publicKey.count
        return UInt32(CS_OK)
    } catch { return operationStatus(error, fallback: .keyInaccessible).rawValue }
}

@_cdecl("cs_mac_signing_open")
func macSigningOpen(_ reference: UnsafePointer<UInt8>, _ size: Int) -> UInt32 {
    let context = authenticationContext(reason: "Sign data with Cryptseal", silent: true)
    defer { context.invalidate() }
    do {
        let key = try signingLoad(reference, size, context)
        do {
            _ = try key.signature(for: Data("Cryptseal signing policy probe".utf8))
            return UInt32(CS_SECURITY_POLICY)
        } catch {
            let code = operationStatus(error, fallback: .keyInaccessible).rawValue
            return code == UInt32(CS_AUTH_FAILED) ? UInt32(CS_OK) : code
        }
    } catch { return operationStatus(error, fallback: .keyInaccessible).rawValue }
}

@_cdecl("cs_mac_signing_sign")
func macSigningSign(_ reference: UnsafePointer<UInt8>, _ size: Int, _ message: UnsafePointer<UInt8>?, _ messageSize: Int,
                    _ output: UnsafeMutablePointer<UInt8>, _ capacity: Int, _ written: UnsafeMutablePointer<Int>,
                    _ promptReason: UnsafePointer<CChar>?) -> UInt32 {
    written.pointee = 0
    let context = authenticationContext(reason: "Sign data with Cryptseal", silent: false,
                                         promptReason: promptReason)
    defer { context.invalidate() }
    do {
        let key = try signingLoad(reference, size, context)
        let signature = try key.signature(for: signingData(message, messageSize)).derRepresentation
        guard signature.count <= capacity else { return UInt32(CS_PLATFORM_ERROR) }
        signature.copyBytes(to: output, count: signature.count)
        written.pointee = signature.count
        return UInt32(CS_OK)
    } catch { return operationStatus(error, fallback: .keyInaccessible).rawValue }
}

@_cdecl("cs_mac_verify_signature")
func macVerifySignature(_ algorithm: UInt32, _ publicKey: UnsafePointer<UInt8>?, _ publicSize: Int,
                        _ message: UnsafePointer<UInt8>?, _ messageSize: Int,
                        _ signature: UnsafePointer<UInt8>?, _ signatureSize: Int) -> UInt32 {
    let bytes = signingData(publicKey, publicSize)
    let input = signingData(message, messageSize)
    let signed = signingData(signature, signatureSize)
    if algorithm == UInt32(CS_SIGNING_ECDSA_P256_SHA256) {
        guard let key = try? P256.Signing.PublicKey(derRepresentation: bytes) else { return UInt32(CS_INVALID_ARGUMENT) }
        guard let value = try? P256.Signing.ECDSASignature(derRepresentation: signed) else { return UInt32(CS_INVALID_SIGNATURE) }
        return key.isValidSignature(value, for: input) ? UInt32(CS_OK) : UInt32(CS_INVALID_SIGNATURE)
    }
    guard algorithm == UInt32(CS_SIGNING_RSA_PKCS1_SHA256) else { return UInt32(CS_UNSUPPORTED) }
    // Security imports RSA PKCS#1 public keys, so unwrap the SPKI BIT STRING.
    var offset = 0
    func field(_ expected: UInt8, _ limit: Int) -> Range<Int>? {
        guard offset + 2 <= limit, bytes[offset] == expected else { return nil }
        offset += 1
        var length = Int(bytes[offset]); offset += 1
        if length >= 128 {
            let count = length & 127
            guard count > 0, count <= 4, offset + count <= limit else { return nil }
            length = 0
            for _ in 0..<count { length = (length << 8) | Int(bytes[offset]); offset += 1 }
        }
        guard length <= limit - offset else { return nil }
        let range = offset..<(offset + length); offset += length
        return range
    }
    guard let sequence = field(0x30, bytes.count), sequence.upperBound == bytes.count else { return UInt32(CS_INVALID_ARGUMENT) }
    offset = sequence.lowerBound
    guard let identifier = field(0x30, sequence.upperBound),
          bytes.subdata(in: identifier) == Data([0x06,0x09,0x2a,0x86,0x48,0x86,0xf7,0x0d,0x01,0x01,0x01,0x05,0x00]),
          let bits = field(0x03, sequence.upperBound), offset == sequence.upperBound,
          bits.count > 1, bytes[bits.lowerBound] == 0 else { return UInt32(CS_INVALID_ARGUMENT) }
    let raw = bytes.subdata(in: (bits.lowerBound + 1)..<bits.upperBound)
    let options = [kSecAttrKeyType as String: kSecAttrKeyTypeRSA,
                   kSecAttrKeyClass as String: kSecAttrKeyClassPublic]
    var error: Unmanaged<CFError>?
    guard let key = SecKeyCreateWithData(raw as CFData, options as CFDictionary, &error) else {
        if let error { _ = error.takeRetainedValue() }
        return UInt32(CS_INVALID_ARGUMENT)
    }
    let valid = SecKeyVerifySignature(key, .rsaSignatureMessagePKCS1v15SHA256,
        input as CFData, signed as CFData, &error)
    if let error { _ = error.takeRetainedValue() }
    return valid ? UInt32(CS_OK) : UInt32(CS_INVALID_SIGNATURE)
}
