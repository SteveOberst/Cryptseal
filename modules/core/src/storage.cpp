#include "storage.h"
#include "policy.h"
#include <cryptseal/internal/fido_backend.h>
#include <cryptseal/internal/operation.h>
namespace cryptseal {
namespace {
constexpr std::array<Byte, 4> key_magic{'C', 'S', 'K', 1};
constexpr std::array<Byte, 4> data_magic{'C', 'S', 'E', 1};
constexpr size_t key_prefix = 5;
constexpr size_t data_prefix = 5 + key_size + nonce_size;
NativeCapabilities available(const Platform& selected, const uint32_t required) {
    validate_requirements(required);
    const auto report = selected.probe();
    require_candidate(report);
    require_policy(report, required, selected.assessable_capabilities);
    return report;
}
Bytes authenticated_data(const View header, const View aad) {
    Bytes result;
    result.reserve(header.size() + aad.size());
    result.insert(result.end(), header.begin(), header.end());
    if (!aad.empty())
        result.insert(result.end(), aad.begin(), aad.end());
    return result;
}

} // namespace
StorageKey StorageKey::create(const View display_name, const uint32_t required) {
    validate_requirements(required);
    require_label(display_name);
    StorageKey key;
    key.selected = &storage_platform(required);
    const auto& selected = *key.selected;
    key.session = selected.session != nullptr ? selected.session() : nullptr;
    auto capabilities = available(selected, required);
    key.reference.reserve(CS_MAX_REFERENCE);
    key.reference.insert(key.reference.end(), key_magic.begin(), key_magic.end());
    key.reference.push_back(selected.backend);
    const auto reference = selected.create(display_name, capabilities);
    try {
        checkpoint();
        require_policy(capabilities, required);
        require(!reference.empty() && reference.size() <= CS_MAX_REFERENCE - key_prefix,
                CS_PLATFORM_ERROR);
        key.reference.insert(key.reference.end(), reference.begin(), reference.end());
        sha256(key.reference, key.fingerprint);
    } catch (...) {
        try {
            selected.delete_key(reference);
        } catch (const Error& cleanup) {
            if (cleanup.status != CS_UNSUPPORTED || current_operation == nullptr ||
                current_operation->status() == CS_OK)
                throw Error{CS_PLATFORM_ERROR, cleanup.native_detail};
        } catch (...) {
            throw Error{CS_PLATFORM_ERROR};
        }
        throw;
    }
    key.capabilities = capabilities;
    return key;
}

StorageKey StorageKey::open(const View bytes, const uint32_t required) {
    validate_requirements(required);
    if (bytes.size() > key_prefix &&
        std::equal(key_magic.begin(), key_magic.end(), bytes.begin()) &&
        bytes[4] == CS_BACKEND_FIDO2)
        throw Error{CS_DEVICE_REQUIRED};
    require(bytes.size() > key_prefix &&
                std::equal(key_magic.begin(), key_magic.end(), bytes.begin()),
            CS_INVALID_REFERENCE);
    StorageKey key;
    key.selected = &storage_platform_for(bytes[4]);
    const auto& selected = *key.selected;
    // Reject an interactive reference before touching its provider.
    if ((required & CS_SILENT_OPERATIONS) != 0)
        require((selected.backend == CS_BACKEND_WINDOWS_TPM ||
                 selected.backend == CS_BACKEND_LINUX_TPM ||
                 selected.backend == CS_BACKEND_SECURE_ENCLAVE_SILENT), CS_SECURITY_POLICY);
    key.session = selected.session != nullptr ? selected.session() : nullptr;
    auto capabilities = available(selected, required);
    selected.open(bytes.subspan(key_prefix), capabilities);
    require_policy(capabilities, required);
    key.reference.assign(bytes.begin(), bytes.end());
    key.capabilities = capabilities;
    sha256(key.reference, key.fingerprint);
    return key;
}

NativeCapabilities StorageKey::probe_for_policy(const uint32_t required) {
    validate_requirements(required);
    const auto& selected = storage_platform(required);
    const auto session = selected.session != nullptr ? selected.session() : nullptr;
    return preflight(selected.probe(), required, selected.assessable_capabilities);
}

void StorageKey::delete_reference(const View bytes) {
    require(bytes.size() > key_prefix &&
                std::equal(key_magic.begin(), key_magic.end(), bytes.begin()),
            CS_INVALID_REFERENCE);
    require(bytes[4] != CS_BACKEND_FIDO2, CS_UNSUPPORTED);
    const auto& selected = storage_platform_for(bytes[4]);
    const auto session = selected.session != nullptr ? selected.session() : nullptr;
    selected.delete_key(bytes.subspan(key_prefix));
}

StorageKey StorageKey::create_fido(std::string path, const View name, const View password,
                                   const uint32_t required) {
    validate_requirements(required);
    require_label(name);
    StorageKey key;
    key.device_path = std::move(path);
    key.capabilities = fido::probe(key.device_path);
    require_candidate(key.capabilities);
    require_policy(key.capabilities, required);
    const auto reference = fido::create(key.device_path, name, password, key.capabilities);
    require_policy(key.capabilities, required);
    require(!reference.empty() && reference.size() <= CS_MAX_REFERENCE - key_prefix,
            CS_PLATFORM_ERROR);
    key.reference.reserve(reference.size() + key_prefix);
    key.reference.insert(key.reference.end(), key_magic.begin(), key_magic.end());
    key.reference.push_back(CS_BACKEND_FIDO2);
    key.reference.insert(key.reference.end(), reference.begin(), reference.end());
    sha256(key.reference, key.fingerprint);
    return key;
}

StorageKey StorageKey::open_fido(std::string path, const View bytes, const uint32_t required) {
    validate_requirements(required);
    require(bytes.size() > key_prefix &&
                std::equal(key_magic.begin(), key_magic.end(), bytes.begin()),
            CS_INVALID_REFERENCE);
    require(bytes[4] == CS_BACKEND_FIDO2, CS_WRONG_KEY);
    StorageKey key;
    key.device_path = std::move(path);
    key.capabilities = fido::probe(key.device_path);
    require_candidate(key.capabilities);
    require_policy(key.capabilities, required);
    fido::open(key.device_path, bytes.subspan(key_prefix));
    require_policy(key.capabilities, required);
    key.reference.assign(bytes.begin(), bytes.end());
    sha256(key.reference, key.fingerprint);
    return key;
}

OwnedBuffer StorageKey::protect(const View plain, const View context, const View password) const {
    require(external() || password.empty(), CS_INVALID_ARGUMENT);
    const auto capsule_size = this->capsule_size();
    const auto header_size = data_prefix + capsule_size;
    OwnedBuffer buffer(header_size + plain.size() + tag_size);
    const auto bytes = buffer.bytes();
    std::ranges::copy(data_magic, bytes.begin());
    bytes[4] = static_cast<Byte>(capabilities.backend);
    std::ranges::copy(fingerprint, bytes.begin() + 5);
    const auto nonce = bytes.subspan(5 + key_size, nonce_size);
    random(nonce);
    Secret<key_size> data_key;
    const auto capsule = bytes.subspan(data_prefix, capsule_size);
    if (external()) {
        random(capsule);
        fido::evaluate(device_path, platform_reference(), capsule, password, data_key.bytes);
    } else {
        selected->protect_key(platform_reference(), capsule, data_key.bytes);
    }
    const auto auth = authenticated_data(bytes.first(header_size), context);
    aead(true, data_key.bytes, nonce, auth, plain, bytes.subspan(header_size, plain.size()),
         bytes.last(tag_size));
    return buffer;
}

OwnedBuffer StorageKey::unprotect(const View bytes, const View context, const View password) const {
    require(external() || password.empty(), CS_INVALID_ARGUMENT);
    const auto capsule_size = this->capsule_size();
    const auto header_size = data_prefix + capsule_size;
    require(bytes.size() >= header_size + tag_size &&
                std::equal(data_magic.begin(), data_magic.end(), bytes.begin()),
            CS_INVALID_CIPHERTEXT);
    require(bytes[4] == capabilities.backend &&
                std::equal(fingerprint.begin(), fingerprint.end(), bytes.begin() + 5),
            CS_WRONG_KEY);
    const auto payload_size = bytes.size() - header_size - tag_size;
    require(payload_size <= CS_MAX_PAYLOAD, CS_LIMIT_EXCEEDED);
    OwnedBuffer buffer(payload_size);
    const auto auth = authenticated_data(bytes.first(header_size), context);
    Secret<key_size> data_key;
    const auto capsule = bytes.subspan(data_prefix, capsule_size);
    if (external()) {
        fido::evaluate(device_path, platform_reference(), capsule, password, data_key.bytes);
    } else {
        selected->unprotect_key(platform_reference(), capsule, data_key.bytes);
    }
    std::array<Byte, tag_size> tag{};
    std::ranges::copy(bytes.last(tag_size), tag.begin());
    aead(false, data_key.bytes, bytes.subspan(5 + key_size, nonce_size), auth,
         bytes.subspan(header_size, payload_size), buffer.bytes(), tag);
    return buffer;
}

void StorageKey::check_gate() const {
    require(!external(), CS_UNSUPPORTED);
    const auto status = selected->check_gate(platform_reference());
    require(status == CS_OK, status);
}
void StorageKey::delete_credential() const {
    require(!external(), CS_UNSUPPORTED);
    selected->delete_key(platform_reference());
}
} // namespace cryptseal
