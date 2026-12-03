#include <cryptseal/internal/fido_backend.h>

#include <fido.h>
#include <fido/es256.h>
#include <fido/err.h>

#include <cstring>
#include <memory>
#include <mutex>
#include <string_view>

namespace cryptseal::fido {
namespace {
constexpr char rp[] = "cryptseal.localhost";
constexpr size_t pubkey_size = 64;
constexpr size_t reference_prefix = 1 + pubkey_size;
constexpr uint8_t expected_flags = 0x05;
constexpr uint8_t backup_flags = 0x18;

template <class T, void (*Free)(T**)>
struct Deleter { void operator()(T* value) const { Free(&value); } };
template <class T, void (*Free)(T**)>
using Handle = std::unique_ptr<T, Deleter<T, Free>>;
using Credential = Handle<fido_cred_t, fido_cred_free>;
using Assertion = Handle<fido_assert_t, fido_assert_free>;
using Info = Handle<fido_cbor_info_t, fido_cbor_info_free>;
using PublicKey = Handle<es256_pk_t, es256_pk_free>;

void initialize() {
    static std::once_flag once;
    std::call_once(once, [] { fido_init(0); });
}

void check(int result) {
    if (result == FIDO_OK) return;
    cs_status code = CS_PLATFORM_ERROR;
    switch (result) {
        case FIDO_ERR_PIN_REQUIRED: case FIDO_ERR_PIN_NOT_SET: code = CS_PIN_REQUIRED; break;
        case FIDO_ERR_PIN_INVALID: code = CS_PIN_INVALID; break;
        case FIDO_ERR_PIN_BLOCKED: case FIDO_ERR_PIN_AUTH_BLOCKED: code = CS_PIN_BLOCKED; break;
        case FIDO_ERR_UV_INVALID: case FIDO_ERR_UV_BLOCKED: code = CS_AUTH_FAILED; break;
        case FIDO_ERR_NO_CREDENTIALS: case FIDO_ERR_INVALID_CREDENTIAL: code = CS_KEY_NOT_FOUND; break;
        case FIDO_ERR_KEEPALIVE_CANCEL: case FIDO_ERR_USER_ACTION_TIMEOUT: case FIDO_ERR_ACTION_TIMEOUT:
        case FIDO_ERR_TIMEOUT: case FIDO_ERR_OPERATION_DENIED: code = CS_CANCELLED; break;
        case FIDO_ERR_UNSUPPORTED_EXTENSION: case FIDO_ERR_UNSUPPORTED_OPTION:
        case FIDO_ERR_UNSUPPORTED_ALGORITHM: code = CS_UNSUPPORTED; break;
        case FIDO_ERR_INVALID_SIG: code = CS_SECURITY_POLICY; break;
    }
    throw Error{code, static_cast<uint32_t>(result)};
}

struct Device {
    fido_dev_t* value = nullptr;
    explicit Device(const std::string& path) {
        initialize();
        require(!path.empty() && path.size() <= CS_MAX_DEVICE_PATH && path != "windows://hello", CS_INVALID_ARGUMENT);
        value = fido_dev_new();
        require(value != nullptr, CS_OUT_OF_MEMORY);
        const auto result = fido_dev_open(value, path.c_str());
        if (result != FIDO_OK) {
            fido_dev_free(&value);
            throw Error{CS_UNAVAILABLE, static_cast<uint32_t>(result)};
        }
        if (!fido_dev_is_fido2(value) || fido_dev_is_winhello(value)) {
            fido_dev_close(value);
            fido_dev_free(&value);
            throw Error{CS_UNSUPPORTED};
        }
        fido_dev_set_timeout(value, 120000);
    }
    ~Device() { if (value) { fido_dev_close(value); fido_dev_free(&value); } }
    Device(const Device&) = delete;
    Device& operator=(const Device&) = delete;
};

Info information(const Device& device) {
    Info info(fido_cbor_info_new());
    require(info != nullptr, CS_OUT_OF_MEMORY);
    check(fido_dev_get_cbor_info(device.value, info.get()));
    return info;
}

bool extension(const Info& info, std::string_view wanted) {
    auto** names = fido_cbor_info_extensions_ptr(info.get());
    for (size_t i = 0; names && i < fido_cbor_info_extensions_len(info.get()); ++i) {
        if (names[i] && wanted == names[i]) return true;
    }
    return false;
}

NativeCapabilities capabilities(const Device& device) {
    auto info = information(device);
    NativeCapabilities report{CS_BACKEND_FIDO2, CS_AVAILABILITY_UNAVAILABLE, CS_UNSUPPORTED, 0, 0,
                        CS_ENCRYPTION_WITHOUT_AUTHENTICATION | CS_DELETE_CREDENTIAL, 0};
    if (!extension(info, "hmac-secret") || !fido_dev_supports_cred_prot(device.value)) return report;
    if (!fido_dev_has_pin(device.value) && !fido_dev_has_uv(device.value)) {
        report.reason = CS_PIN_REQUIRED;
        return report;
    }
    report.availability = CS_AVAILABILITY_CANDIDATE;
    report.reason = CS_OK;
    report.enforced = CS_PERSISTENT_KEYS | CS_USER_VERIFICATION_REQUESTED | CS_USER_VERIFICATION_REQUIRED;
    if (fido_dev_has_pin(device.value)) report.reported |= CS_PIN_AUTHENTICATION;
    return report;
}

struct Pin {
    Secret<64> value;
    bool supplied;
    explicit Pin(View input) : supplied(!input.empty()) {
        require(input.size() <= CS_MAX_PIN && std::ranges::none_of(input, [](Byte byte) { return byte == 0; }),
                CS_INVALID_ARGUMENT);
        std::ranges::copy(input, value.bytes.begin());
    }
    const char* get(const Device& device) const {
        if (!supplied) require(fido_dev_has_uv(device.value), CS_PIN_REQUIRED);
        return supplied ? reinterpret_cast<const char*>(value.bytes.data()) : nullptr;
    }
};

std::array<Byte, key_size> challenge() {
    std::array<Byte, key_size> result;
    random(result);
    return result;
}

View credential_id(View reference) {
    require(reference.size() > reference_prefix && reference.size() <= reference_prefix + 4096 && reference[0] == 1,
            CS_INVALID_REFERENCE);
    return reference.subspan(reference_prefix);
}

void evaluate_on(const Device& device, View reference, View salt, const Pin& pin, Output output) {
    auto id = credential_id(reference);
    require(salt.size() == key_size && output.size() == key_size, CS_INVALID_ARGUMENT);
    Assertion assertion(fido_assert_new());
    PublicKey public_key(es256_pk_new());
    require(assertion && public_key, CS_OUT_OF_MEMORY);
    check(es256_pk_from_ptr(public_key.get(), reference.data() + 1, pubkey_size));
    const auto fresh_challenge = challenge();
    check(fido_assert_set_rp(assertion.get(), rp));
    check(fido_assert_set_clientdata_hash(assertion.get(), fresh_challenge.data(), fresh_challenge.size()));
    check(fido_assert_allow_cred(assertion.get(), id.data(), id.size()));
    check(fido_assert_set_extensions(assertion.get(), FIDO_EXT_HMAC_SECRET));
    check(fido_assert_set_hmac_salt(assertion.get(), salt.data(), salt.size()));
    check(fido_assert_set_up(assertion.get(), FIDO_OPT_TRUE));
    check(fido_assert_set_uv(assertion.get(), FIDO_OPT_TRUE));
    check(fido_dev_get_assert(device.value, assertion.get(), pin.get(device)));
    require(fido_assert_count(assertion.get()) == 1, CS_SECURITY_POLICY);
    const auto* returned_id = fido_assert_id_ptr(assertion.get(), 0);
    require(returned_id && std::ranges::equal(id, View(returned_id, fido_assert_id_len(assertion.get(), 0))),
            CS_SECURITY_POLICY);
    const auto flags = fido_assert_flags(assertion.get(), 0);
    require((flags & expected_flags) == expected_flags && !(flags & backup_flags), CS_SECURITY_POLICY);
    check(fido_assert_verify(assertion.get(), 0, COSE_ES256, public_key.get()));
    const auto* secret = fido_assert_hmac_secret_ptr(assertion.get(), 0);
    require(secret && fido_assert_hmac_secret_len(assertion.get(), 0) == key_size, CS_PRF_UNAVAILABLE);
    std::copy_n(secret, key_size, output.begin());
    // libfido2 owns and frees its secret buffer. The output is wiped by the core's Secret.
}
}

Bytes devices() {
    initialize();
    constexpr size_t capacity = 64;
    auto* list = fido_dev_info_new(capacity);
    require(list != nullptr, CS_OUT_OF_MEMORY);
    struct Release { fido_dev_info_t* list; ~Release() { fido_dev_info_free(&list, capacity); } } release{list};
    size_t count{};
    check(fido_dev_info_manifest(list, capacity, &count));
    Bytes paths;
    for (size_t i = 0; i < count; ++i) {
        const auto* path = fido_dev_info_path(fido_dev_info_ptr(list, i));
        if (path && std::string_view(path) != "windows://hello") {
            paths.insert(paths.end(), path, path + std::strlen(path) + 1);
        }
    }
    return paths;
}

NativeCapabilities probe(const std::string& path) {
    try { return capabilities(Device(path)); }
    catch (const Error& error) {
        return {CS_BACKEND_FIDO2, CS_AVAILABILITY_UNAVAILABLE, error.status, 0, 0, 0, error.native_detail};
    }
}

Bytes create(const std::string& path, View label, View pin_bytes, NativeCapabilities& report) {
    Device device(path);
    report = capabilities(device);
    require(report.availability == CS_AVAILABILITY_CANDIDATE, report.reason);
    Pin pin(pin_bytes);
    Credential credential(fido_cred_new());
    require(credential != nullptr, CS_OUT_OF_MEMORY);
    const auto fresh_challenge = challenge();
    const auto user_id = challenge();
    const std::string name(label.begin(), label.end());
    check(fido_cred_set_type(credential.get(), COSE_ES256));
    check(fido_cred_set_clientdata_hash(credential.get(), fresh_challenge.data(), fresh_challenge.size()));
    check(fido_cred_set_rp(credential.get(), rp, "Cryptseal"));
    check(fido_cred_set_user(credential.get(), user_id.data(), user_id.size(), name.c_str(), name.c_str(), nullptr));
    // Non-discoverable credentials avoid a finite resident slot and are reopened through the saved ID.
    check(fido_cred_set_rk(credential.get(), FIDO_OPT_FALSE));
    check(fido_cred_set_uv(credential.get(), FIDO_OPT_TRUE));
    check(fido_cred_set_extensions(credential.get(), FIDO_EXT_HMAC_SECRET | FIDO_EXT_CRED_PROTECT));
    check(fido_cred_set_prot(credential.get(), FIDO_CRED_PROT_UV_REQUIRED));
    check(fido_dev_make_cred(device.value, credential.get(), pin.get(device)));
    check(fido_cred_x5c_len(credential.get()) ? fido_cred_verify(credential.get())
                                            : fido_cred_verify_self(credential.get()));
    require(fido_cred_prot(credential.get()) == FIDO_CRED_PROT_UV_REQUIRED &&
            (fido_cred_flags(credential.get()) & expected_flags) == expected_flags &&
            !(fido_cred_flags(credential.get()) & backup_flags), CS_SECURITY_POLICY);
    require(fido_cred_pubkey_len(credential.get()) == pubkey_size && fido_cred_pubkey_ptr(credential.get()),
            CS_SECURITY_POLICY);
    const auto id_size = fido_cred_id_len(credential.get());
    require(id_size > 0 && id_size <= 4096 && fido_cred_id_ptr(credential.get()), CS_SECURITY_POLICY);
    Bytes reference;
    reference.reserve(reference_prefix + id_size);
    reference.push_back(1);
    const auto* public_key = fido_cred_pubkey_ptr(credential.get());
    reference.insert(reference.end(), public_key, public_key + pubkey_size);
    const auto* id = fido_cred_id_ptr(credential.get());
    reference.insert(reference.end(), id, id + id_size);
    Secret<key_size> verification;
    const auto salt = challenge();
    // Verify possession, signature, UP, UV and hmac-secret before returning a persistent reference.
    evaluate_on(device, reference, salt, pin, verification.bytes);
    report.reported |= CS_DEVICE_BOUND;
    return reference;
}

void open(const std::string& path, View reference) {
    credential_id(reference);
    PublicKey key(es256_pk_new());
    require(key != nullptr, CS_OUT_OF_MEMORY);
    check(es256_pk_from_ptr(key.get(), reference.data() + 1, pubkey_size));
    const auto report = capabilities(Device(path));
    require(report.availability == CS_AVAILABILITY_CANDIDATE, report.reason);
}

void evaluate(const std::string& path, View reference, View salt, View pin, Output key) {
    // Each operation starts a new device context. No reusable authorization token is retained.
    Device device(path);
    evaluate_on(device, reference, salt, Pin(pin), key);
}
}
