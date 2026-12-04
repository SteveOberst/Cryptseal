#include "transport.h"
#include <cryptseal/cryptseal.h>
#include <cryptseal/cryptseal.hpp>
#include <cryptseal/internal/fido_backend.h>
#include <fido.h>
#include <fido/err.h>

#include <algorithm>
#include <cstdio>
#include <filesystem>
#include <fstream>
#include <memory>
#include <span>
#include <stdexcept>
#include <string>
#include <string_view>
#include <vector>

namespace {
using Bytes = std::vector<uint8_t>;
using View = std::span<const uint8_t>;
using Key = std::unique_ptr<cs_key, decltype(&cs_key_close)>;
constexpr std::string_view pin = "71942638"; // Disposable software-authenticator PIN only.
constexpr std::string_view wrong_pin = "71942639";
constexpr std::string_view sample = R"({"api_key":"integration-test-only"})";
constexpr std::string_view context = "cryptseal:fido2-integration:v1";
constexpr uint32_t policy = CS_USER_VERIFICATION_REQUIRED | CS_PERSISTENT_KEYS;
const uint8_t* bytes(const std::string_view value) { return reinterpret_cast<const uint8_t*>(value.data()); }
View view(const std::string_view value) { return {bytes(value), value.size()}; }

struct Buffer {
    cs_buffer value{};
    ~Buffer() { cs_buffer_free(&value); }
    Bytes copy() const { return {value.data, value.data + value.size}; }
};

void expect(const cs_status actual, const cs_status wanted, const char* const label) {
    if (actual != wanted) {
        std::fprintf(stderr, "FAIL %s: expected %u, got %u (%s), native=0x%x\n", label,
                     wanted, actual, cs_status_message(actual), cs_last_native_detail());
        throw std::runtime_error(label);
    }
    std::printf("PASS %s\n", label);
}
void require(const bool condition, const char* const label) {
    if (!condition) throw std::runtime_error(label);
    std::printf("PASS %s\n", label);
}

void set_pin(const char* const path) {
    auto* device = fido_dev_new();
    if (device == nullptr) throw std::runtime_error("Allocate libfido2 device");
    const auto opened = fido_dev_open(device, path);
    const auto result = opened == FIDO_OK ? fido_dev_set_pin(device, pin.data(), nullptr) : opened;
    if (opened == FIDO_OK) fido_dev_close(device);
    fido_dev_free(&device);
    if (result != FIDO_OK) throw std::runtime_error(std::string("Set virtual PIN: ") + fido_strerr(result));
}

Key create(const char* const path, const std::string_view password = pin,
           const uint32_t required = policy, const cs_status wanted = CS_OK) {
    cs_key* output = nullptr;
    constexpr std::string_view label = "Cryptseal virtual CTAP integration";
    expect(cs_fido_create(path, bytes(label), label.size(), bytes(password), password.size(), required, &output),
           wanted, "enroll credential");
    require((wanted == CS_OK) == (output != nullptr), "enrollment handle matches status");
    return Key(output, cs_key_close);
}

Key open(const char* const path, const View reference) {
    cs_key* output = nullptr;
    expect(cs_fido_open(path, reference.data(), reference.size(), policy, &output), CS_OK, "open saved reference");
    return Key(output, cs_key_close);
}

Bytes reference(const Key& key) {
    Buffer buffer;
    expect(cs_key_reference(key.get(), &buffer.value), CS_OK, "export opaque reference");
    return buffer.copy();
}

Bytes protect(const Key& key, const cs_status wanted = CS_OK) {
    Buffer result;
    expect(cs_protect_with_pin(key.get(), bytes(sample), sample.size(), bytes(context), context.size(),
                              bytes(pin), pin.size(), &result.value), wanted, "protect JSON with PIN");
    if (wanted != CS_OK) {
        require(result.value.data == nullptr && result.value.size == 0, "failure publishes no output");
        return {};
    }
    return result.copy();
}

void unprotect(const Key& key, const View ciphertext, const std::string_view password = pin,
               const std::string_view aad = context, const cs_status wanted = CS_OK) {
    Buffer result;
    expect(cs_unprotect_with_pin(key.get(), ciphertext.data(), ciphertext.size(), bytes(aad), aad.size(),
                                bytes(password), password.size(), &result.value), wanted, "unprotect JSON with PIN");
    if (wanted == CS_OK) {
        require(std::ranges::equal(View(result.value.data, result.value.size), view(sample)), "exact plaintext round trip");
    } else {
        require(result.value.data == nullptr && result.value.size == 0, "failure publishes no plaintext");
    }
}

void write(const std::filesystem::path& path, const View content) {
    std::ofstream output(path, std::ios::binary);
    output.write(reinterpret_cast<const char*>(content.data()), static_cast<std::streamsize>(content.size()));
    if (!output) throw std::runtime_error("Write test record");
}
Bytes read(const std::filesystem::path& path) {
    std::ifstream input(path, std::ios::binary);
    if (!input) throw std::runtime_error("Read test record");
    return Bytes(std::istreambuf_iterator<char>(input), {});
}

void initial(const char* const path, const std::filesystem::path& records) {
    cs_capabilities capabilities{};
    expect(cs_fido_probe(path, &capabilities), CS_OK, "probe unconfigured authenticator");
    require(capabilities.availability == CS_AVAILABILITY_UNAVAILABLE && capabilities.reason == CS_PIN_REQUIRED,
            "unconfigured PIN is reported before enrollment");
    set_pin(path);
    const auto providers = cryptseal::KeyProvider::discover();
    require(providers.size() == 2 && !providers[0].accepts_pin_input() &&
            providers[1].accepts_pin_input(), "opaque provider discovery and input metadata");
    const auto& provider = providers[1];
    const cryptseal::KeyPolicy selected_policy{cryptseal::Capability::USER_VERIFICATION_REQUIRED |
                                              cryptseal::Capability::PERSISTENT_KEYS};
    require(cryptseal::SecureKey::probe(selected_policy, provider).can_create(),
            "generic provider storage preflight");
    require(!cryptseal::SigningKey::probe({}, provider).can_create(),
            "selected provider signing is unsupported without fallback");
    try {
        static_cast<void>(cryptseal::SigningKey::create({}, {}, provider));
        throw std::runtime_error("Unsupported provider silently selected signing");
    } catch (const cryptseal::NativeError& error) {
        require(error.status() == cryptseal::Status::UNSUPPORTED, "no signing provider fallback");
    }
    const auto authentication = cryptseal::Authentication::pin(view(pin));
    auto owned = cryptseal::SecureKey::create("Provider integration", selected_policy,
                                             provider, authentication);
    const auto owned_reference = owned.reference();
    try {
        static_cast<void>(cryptseal::SecureKey::open(owned_reference));
        throw std::runtime_error("Missing provider silently selected a credential");
    } catch (const cryptseal::NativeError& error) {
        require(error.status() == cryptseal::Status::DEVICE_REQUIRED, "reopening needs explicit provider selection");
    }
    const auto owned_ciphertext = owned.protect(view(sample), view(context), authentication);
    require(owned.unprotect(owned_ciphertext, view(context), authentication) ==
                Bytes(view(sample).begin(), view(sample).end()), "generic provider owning round trip");
    owned.close();
    unprotect(open(path, owned_reference), owned_ciphertext);
    write(records / "provider-reference.bin", owned_reference);
    write(records / "provider-ciphertext.bin", owned_ciphertext);
    expect(cs_fido_probe(path, &capabilities), CS_OK, "probe PIN-configured authenticator");
    require(capabilities.availability == CS_AVAILABILITY_CANDIDATE && (capabilities.enforced & policy) == policy,
            "PIN, UV and persistence are available");
    require(!(capabilities.enforced & CS_HARDWARE_BACKED), "software authenticator never proves hardware backing");
    expect(cs_fido_probe_for_policy(path, policy, &capabilities), CS_OK, "policy-specific FIDO2 preflight");
    require(capabilities.availability == CS_AVAILABILITY_CANDIDATE,
            "supported FIDO2 policy permits enrollment");
    expect(cs_fido_probe_for_policy(path, CS_HARDWARE_BACKED, &capabilities), CS_OK, "strict FIDO2 preflight");
    require(capabilities.availability == CS_AVAILABILITY_UNAVAILABLE && capabilities.reason == CS_SECURITY_POLICY,
            "reported hardware properties cannot satisfy a strict preflight");
    create(path, pin, CS_HARDWARE_BACKED, CS_SECURITY_POLICY);
    create(path, {}, policy, CS_PIN_REQUIRED);
    create(path, wrong_pin, policy, CS_PIN_INVALID);
    const auto key = create(path);
    expect(cs_key_capabilities(key.get(), &capabilities), CS_OK, "enrolled capabilities");
    require((capabilities.enforced & policy) == policy && !(capabilities.enforced & CS_HARDWARE_BACKED),
            "enrollment preserves conservative guarantees");
    const auto saved = reference(key);
    const auto ciphertext = protect(key);
    require(ciphertext != protect(key), "fresh salts and nonces randomize ciphertext");
    unprotect(key, ciphertext);
    unprotect(key, ciphertext, {}, context, CS_PIN_REQUIRED);
    unprotect(key, ciphertext, wrong_pin, context, CS_PIN_INVALID);
    unprotect(key, ciphertext, pin, "wrong AAD", CS_INVALID_CIPHERTEXT);
    auto changed = ciphertext;
    changed.back() ^= 1;
    unprotect(key, changed, pin, context, CS_INVALID_CIPHERTEXT);

    // A forged credential ID must fail at the authenticator, even if its
    // reference format and the supplied public-key encoding are valid.
    auto wrong_credential = saved;
    wrong_credential.back() ^= 1;
    const auto unknown = open(path, wrong_credential);
    protect(unknown, CS_KEY_NOT_FOUND);

    // Replace only the stored public key with another valid P-256 point.
    const auto another = create(path);
    const auto another_reference = reference(another);
    std::array<uint8_t, cryptseal::key_size> salt{};
    cryptseal::Secret<cryptseal::key_size> first, repeated, other_salt, other_credential;
    cryptseal::fido::evaluate(path, View(saved).subspan(5), salt, view(pin), first.bytes);
    cryptseal::fido::evaluate(path, View(saved).subspan(5), salt, view(pin), repeated.bytes);
    require(first.bytes == repeated.bytes, "hmac-secret is stable for the same credential and salt");
    cryptseal::fido::evaluate(path, View(another_reference).subspan(5), salt, view(pin), other_credential.bytes);
    require(first.bytes != other_credential.bytes, "different credentials have independent hmac-secret values");
    salt[0] = 1;
    cryptseal::fido::evaluate(path, View(saved).subspan(5), salt, view(pin), other_salt.bytes);
    require(first.bytes != other_salt.bytes, "hmac-secret changes with the salt");
    auto wrong_public_key = saved;
    std::copy_n(another_reference.begin() + 6, 64, wrong_public_key.begin() + 6);
    const auto forged = open(path, wrong_public_key);
    protect(forged, CS_SECURITY_POLICY);

    for (const auto& [mode, wanted] : {std::pair{uint8_t{1}, cs_status{CS_CANCELLED}},
                                     {2, CS_CANCELLED}, {5, CS_SECURITY_POLICY}, {6, CS_SECURITY_POLICY}}) {
        authenticator_fault(path, mode);
        protect(key, wanted);
        authenticator_fault(path, 0);
    }
    authenticator_fault(path, 7);
    unprotect(key, protect(key));
    authenticator_fault(path, 0);
    std::puts("PASS ClientPIN protocol 1 compatibility");
    for (const auto mode : {uint8_t{3}, uint8_t{4}}) {
        authenticator_fault(path, mode);
        expect(cs_fido_probe(path, &capabilities), CS_OK, "probe missing required extension");
        require(capabilities.availability == CS_AVAILABILITY_UNAVAILABLE && capabilities.reason == CS_UNSUPPORTED,
                "incompatible authenticator rejected");
        create(path, pin, policy, CS_UNSUPPORTED);
        authenticator_fault(path, 0);
    }
    expect(cs_key_delete(key.get()), CS_UNSUPPORTED, "external credential deletion is explicit");
    write(records / "reference.bin", saved);
    write(records / "ciphertext.bin", ciphertext);
    std::puts("PASS initial protocol, policy and tamper cases");
}
} // namespace

int main(const int argc, char** const argv) {
    try {
        std::puts("CRYPTSEAL_TEST_FIXTURE_DO_NOT_DISTRIBUTE");
        if (argc != 4) throw std::runtime_error("Usage: cryptseal-fido2-integration SOCKET RECORDS {initial|reopen|other-device}");
        const std::filesystem::path records(argv[2]);
        authenticator_discover(argv[1]);
        const std::string_view command(argv[3]);
        if (command == "initial") initial(argv[1], records);
        else if (command == "reopen") {
            const auto key = open(argv[1], read(records / "reference.bin"));
            unprotect(key, read(records / "ciphertext.bin"));
            const auto providers = cryptseal::KeyProvider::discover();
            require(providers.size() == 2, "provider rediscovered after process restart");
            const auto owned = cryptseal::SecureKey::open(read(records / "provider-reference.bin"), {}, providers[1]);
            require(owned.unprotect(read(records / "provider-ciphertext.bin"), view(context),
                        cryptseal::Authentication::pin(view(pin))) == Bytes(view(sample).begin(), view(sample).end()),
                    "generic provider reference and ciphertext survive process restart");
            std::puts("PASS persisted credential after client and authenticator process restart");
        } else if (command == "other-device") {
            set_pin(argv[1]);
            const auto key = open(argv[1], read(records / "reference.bin"));
            protect(key, CS_KEY_NOT_FOUND);
            std::puts("PASS another authenticator cannot use copied reference");
        } else throw std::runtime_error("Unknown integration test phase");
        return 0;
    } catch (const std::exception& error) {
        std::fprintf(stderr, "Integration failed: %s\n", error.what());
        return 1;
    }
}
