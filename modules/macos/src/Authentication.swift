import Foundation
import LocalAuthentication
import Security

struct Status: Equatable {
    let rawValue: UInt32
    static let ok = Status(rawValue: UInt32(CS_OK))
    static let unavailable = Status(rawValue: UInt32(CS_UNAVAILABLE))
    static let invalidArgument = Status(rawValue: UInt32(CS_INVALID_ARGUMENT))
    static let invalidCiphertext = Status(rawValue: UInt32(CS_INVALID_CIPHERTEXT))
    static let cancelled = Status(rawValue: UInt32(CS_CANCELLED))
    static let authFailed = Status(rawValue: UInt32(CS_AUTH_FAILED))
    static let keyInaccessible = Status(rawValue: UInt32(CS_KEY_INACCESSIBLE))
    static let securityPolicy = Status(rawValue: UInt32(CS_SECURITY_POLICY))
    static let platformError = Status(rawValue: UInt32(CS_PLATFORM_ERROR))
    static let inconclusive = Status(rawValue: UInt32(CS_INCONCLUSIVE))
    static let enclaveMissing = Status(rawValue: UInt32(CS_SECURE_ENCLAVE_MISSING))
    static let biometryNotEnrolled = Status(rawValue: UInt32(CS_BIOMETRY_NOT_ENROLLED))
    static let entitlementMissing = Status(rawValue: UInt32(CS_ENTITLEMENT_MISSING))
    static let authenticatorLocked = Status(rawValue: UInt32(CS_AUTHENTICATOR_LOCKED))
    static let interactionRequired = Status(rawValue: UInt32(CS_INTERACTION_REQUIRED))
}

func authenticationContext(reason: String, silent: Bool,
                           promptReason: UnsafePointer<CChar>? = nil) -> LAContext {
    let result = LAContext()
    result.localizedReason = promptReason.flatMap { String(validatingUTF8: $0) } ?? reason
    result.localizedFallbackTitle = ""
    result.touchIDAuthenticationAllowableReuseDuration = 0
    result.interactionNotAllowed = silent
    return result
}

func operationStatus(_ error: Error, fallback: Status) -> Status {
    let nsError = error as NSError
    if nsError.domain == LAError.errorDomain {
        switch LAError.Code(rawValue: nsError.code) {
        case .userCancel, .systemCancel, .appCancel, .userFallback: return .cancelled
        case .authenticationFailed, .notInteractive: return .authFailed
        case .biometryNotAvailable: return .unavailable
        case .biometryNotEnrolled: return .biometryNotEnrolled
        case .biometryLockout: return .authenticatorLocked
        default: break
        }
    }
    if nsError.domain == NSOSStatusErrorDomain {
        switch nsError.code {
        case Int(errSecUserCanceled): return .cancelled
        case Int(errSecInteractionNotAllowed), Int(errSecAuthFailed): return .authFailed
        case Int(errSecItemNotFound), Int(errSecDecode): return .keyInaccessible
        case Int(errSecNotAvailable): return .unavailable
        case Int(errSecMissingEntitlement): return .entitlementMissing
        default: break
        }
    }
    return fallback
}
