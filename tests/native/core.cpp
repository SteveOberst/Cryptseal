#include <cryptseal/internal/backend.h>

#include <chrono>
#include <cstdio>
#include <cstdlib>
#include <latch>
#include <thread>

namespace {

using namespace cryptseal;

extern "C" uint32_t cryptseal_fixture_create_attempts();
extern "C" uint32_t cryptseal_fixture_delete_attempts();
extern "C" void cryptseal_fixture_probe_failure(uint32_t status, uint32_t detail);
extern "C" void cryptseal_fixture_composite(bool enabled);
extern "C" void cryptseal_fixture_composite_cleanup_failure(uint32_t detail);
extern "C" void cryptseal_fixture_unprotect_hook(void (*hook)(void*), void* context);

void check(const bool condition, const int line) {
    if (!condition) {
        std::fprintf(stderr, "check failed at line %d\n", line);
        std::abort();
    }
}

#define CHECK(condition) check((condition), __LINE__)

Bytes protect(const cs_key* const key, const View plain, const View aad = {}) {
    cs_buffer result{};
    CHECK(cs_protect(key, plain.data(), plain.size(), aad.data(), aad.size(), &result) == CS_OK);
    Bytes bytes(result.data, result.data + result.size);
    cs_buffer_free(&result);
    CHECK(!result.data && !result.size);
    return bytes;
}

void round_trip(const cs_key* const key, const View plain, const View aad = {}) {
    const auto encrypted = protect(key, plain, aad);
    CHECK(protect(key, plain, aad) != encrypted);
    cs_buffer result{};
    CHECK(cs_unprotect(key, encrypted.data(), encrypted.size(), aad.data(), aad.size(), &result) == CS_OK);
    CHECK(std::ranges::equal(plain, View(result.data, result.size)));
    cs_buffer_free(&result);
}

void check_interruption(const cs_key* key, View ciphertext, View aad) {
    struct Paused { std::latch entered{1}; std::latch resume{1}; } paused;
    cs_operation* canceled = nullptr;
    CHECK(cs_operation_create(nullptr, 0, 0, 0, &canceled) == CS_OK);
    std::jthread worker([&] {
        cryptseal_fixture_unprotect_hook([](void* context) {
            auto& pause = *static_cast<Paused*>(context);
            pause.entered.count_down();
            pause.resume.wait();
        }, &paused);
        cs_buffer result{};
        CHECK(cs_unprotect_with_options(key, ciphertext.data(), ciphertext.size(), aad.data(),
                                        aad.size(), canceled, &result) == CS_CANCELLED);
        CHECK(result.data == nullptr && result.size == 0);
    });
    paused.entered.wait();
    cs_operation_cancel(canceled);
    paused.resume.count_down();
    worker.join();
    cs_operation_close(canceled);

    cs_operation* timed = nullptr;
    CHECK(cs_operation_create(nullptr, 0, 0, 20, &timed) == CS_OK);
    cryptseal_fixture_unprotect_hook([](void*) {
        std::this_thread::sleep_for(std::chrono::milliseconds(30));
    }, nullptr);
    cs_buffer result{};
    CHECK(cs_unprotect_with_options(key, ciphertext.data(), ciphertext.size(), aad.data(),
                                    aad.size(), timed, &result) == CS_TIMED_OUT);
    CHECK(result.data == nullptr && result.size == 0);
    cryptseal_fixture_unprotect_hook(nullptr, nullptr);
    cs_operation_close(timed);
}

} // namespace

int main() {
    const auto initial_creates = cryptseal_fixture_create_attempts();
    cs_capabilities policy_report{};
    CHECK(cs_probe_for_policy(CS_FRESH_USER_VERIFICATION, &policy_report) == CS_OK);
    CHECK(policy_report.availability == CS_AVAILABILITY_UNAVAILABLE &&
          policy_report.reason == CS_SECURITY_POLICY);
    CHECK((policy_report.unavailable & CS_FRESH_USER_VERIFICATION) != 0);
    CHECK(cs_probe_for_policy(CS_NON_EXPORTABLE_KEY, &policy_report) == CS_OK);
    CHECK(policy_report.availability == CS_AVAILABILITY_CANDIDATE);
    CHECK((policy_report.enforced & CS_NON_EXPORTABLE_KEY) == 0);
    CHECK(cryptseal_fixture_create_attempts() == initial_creates);
    CHECK(cs_probe_for_policy(1u << 31, &policy_report) == CS_INVALID_ARGUMENT);
    CHECK(policy_report.backend == CS_BACKEND_NONE);
    CHECK(cs_probe_for_policy(0, nullptr) == CS_INVALID_ARGUMENT);
    CHECK(cs_key_delete_reference(nullptr, 0) == CS_INVALID_REFERENCE);
    CHECK(cs_key_delete_reference(nullptr, 1) == CS_INVALID_ARGUMENT);
    cs_key* unavailable_key = nullptr;
    cryptseal_fixture_probe_failure(CS_UNAVAILABLE, 0x80090016u);
    CHECK(cs_key_create(0, &unavailable_key) == CS_UNAVAILABLE);
    CHECK(unavailable_key == nullptr && cs_last_native_detail() == 0x80090016u);
    cs_buffer_free(nullptr);
    cs_key_close(nullptr);
    CHECK(cs_abi_version() == CS_ABI_VERSION);
    CHECK(cs_status_message(CS_UNAVAILABLE) != nullptr);
    CHECK(cs_last_native_detail() == 0x80090016u);
    cs_capabilities incompatible{};
    CHECK(cs_probe_for_policy(CS_SILENT_OPERATIONS | CS_USER_VERIFICATION_REQUIRED,
                              &incompatible) == CS_INVALID_ARGUMENT);
    cs_capabilities invalid_report{};
    invalid_report.backend = 99;
    CHECK(cs_key_capabilities(nullptr, &invalid_report) == CS_INVALID_ARGUMENT);
    CHECK(invalid_report.backend == 0 && cs_last_native_detail() == 0);
    CHECK(cs_key_create(0, &unavailable_key) == CS_UNAVAILABLE);
    CHECK(cs_probe(nullptr) == CS_INVALID_ARGUMENT && cs_last_native_detail() == 0);
    CHECK(cs_key_create(0, &unavailable_key) == CS_UNAVAILABLE);
    CHECK(cs_key_create(0, nullptr) == CS_INVALID_ARGUMENT && cs_last_native_detail() == 0);
    cryptseal_fixture_probe_failure(CS_OK, 0);
    std::array<Byte, 32> zero_key{};
    std::array<Byte, 12> zero_nonce{};
    std::array<Byte, 16> tag{};
    // NIST AES-256-GCM with an all-zero key and nonce and empty inputs.
    constexpr std::array<Byte, 16> expected_tag{0x53, 0x0f, 0x8a, 0xfb, 0xc7, 0x45, 0x36, 0xb9,
                                                0xa9, 0x63, 0xb4, 0xf1, 0xc4, 0xcb, 0x73, 0x8b};
    aead(true, zero_key, zero_nonce, {}, {}, {}, tag);
    CHECK(tag == expected_tag);
    aead(false, zero_key, zero_nonce, {}, {}, {}, tag);

    cs_key* first = nullptr;
    cs_key* second = nullptr;
    CHECK(cryptseal_fixture_create_attempts() == 0);
    CHECK(cryptseal_fixture_delete_attempts() == 0);
    cs_operation* canceled = nullptr;
    CHECK(cs_operation_create(nullptr, 0, 0, 0, &canceled) == CS_OK);
    cs_operation_cancel(canceled);
    CHECK(cs_key_create_with_options(nullptr, 0, 0, canceled, &first) == CS_CANCELLED);
    CHECK(first == nullptr && cryptseal_fixture_create_attempts() == 0);
    CHECK(cs_key_create_with_options(nullptr, 0, 0, canceled, &first) == CS_INVALID_ARGUMENT);
    cs_operation_close(canceled);
    CHECK(cs_key_create( CS_NON_EXPORTABLE_KEY, &first) == CS_PLATFORM_ERROR);
    CHECK(!first);
    CHECK(cryptseal_fixture_create_attempts() == 1);
    CHECK(cryptseal_fixture_delete_attempts() == 1);
    CHECK(cs_key_create( CS_FRESH_USER_VERIFICATION, &first) == CS_SECURITY_POLICY);
    CHECK(!first);
    CHECK(cs_key_create( CS_PERSISTENT_KEYS, &first) == CS_OK);
    CHECK(cs_key_create( 0, &second) == CS_OK);
    cs_buffer reference{};
    CHECK(cs_key_reference(first, &reference) == CS_OK);
    cryptseal_fixture_probe_failure(CS_UNAVAILABLE, 0x80090016u);
    cs_key* unavailable_open = nullptr;
    CHECK(cs_key_open(reference.data, reference.size, 0, &unavailable_open) == CS_UNAVAILABLE);
    CHECK(unavailable_open == nullptr && cs_last_native_detail() == 0x80090016u);
    cryptseal_fixture_probe_failure(CS_OK, 0);
    const auto delete_attempts_before_open = cryptseal_fixture_delete_attempts();
    cs_key* rejected_open = nullptr;
    CHECK(cs_key_open(reference.data, reference.size, CS_NON_EXPORTABLE_KEY, &rejected_open) == CS_SECURITY_POLICY);
    CHECK(!rejected_open);
    CHECK(cryptseal_fixture_delete_attempts() == delete_attempts_before_open);
    CHECK(cs_key_open(reference.data, reference.size, 0, &rejected_open) == CS_OK);
    cs_key_close(rejected_open);
    constexpr std::array<Byte, 4> plain{0, 1, 2, 255};
    constexpr std::array<Byte, 2> aad{20, 33};
    auto ciphertext = protect(first, plain, aad);
    cs_key_close(first);
    CHECK(cs_key_open(reference.data, reference.size, 0, &first) == CS_OK);
    cs_buffer_free(&reference);
    cs_buffer result{};
    CHECK(cs_unprotect(first, ciphertext.data(), ciphertext.size(), aad.data(), aad.size(), &result) == CS_OK);
    CHECK(std::ranges::equal(plain, View(result.data, result.size)));
    cs_buffer_free(&result);
    check_interruption(first, ciphertext, aad);
    CHECK(cs_unprotect(second, ciphertext.data(), ciphertext.size(), aad.data(), aad.size(), &result) == CS_WRONG_KEY);
    CHECK(cs_unprotect(first, ciphertext.data(), ciphertext.size(), nullptr, 0, &result) == CS_INVALID_CIPHERTEXT);
    for (size_t size = 0; size < ciphertext.size(); ++size) {
        CHECK(cs_unprotect(first, ciphertext.data(), size, aad.data(), aad.size(), &result) == CS_INVALID_CIPHERTEXT);
    }
    for (size_t offset = 37; offset < ciphertext.size(); ++offset) {
        ciphertext[offset] ^= 0x10;
        CHECK(cs_unprotect(first, ciphertext.data(), ciphertext.size(), aad.data(), aad.size(), &result) ==
              CS_INVALID_CIPHERTEXT);
        CHECK(result.data == nullptr && result.size == 0);
        ciphertext[offset] ^= 0x10;
    }
    CHECK(cs_protect(first, nullptr, CS_MAX_PAYLOAD + 1, nullptr, 0, &result) == CS_LIMIT_EXCEEDED);
    CHECK(cs_protect(first, nullptr, 1, nullptr, 0, &result) == CS_INVALID_ARGUMENT);
    CHECK(cs_protect(first, nullptr, 0, nullptr, CS_MAX_AAD + 1, &result) == CS_LIMIT_EXCEEDED);
    CHECK(cs_key_check_gate(first) == CS_INCONCLUSIVE);
    CHECK(cs_key_delete(first) == CS_UNSUPPORTED);
    const Bytes large(4 * 1024 * 1024, 0x72);
    std::thread concurrent([&] { round_trip(first, large, aad); });
    round_trip(first, {}, {});
    concurrent.join();
    cs_key_close(first);
    cs_key_close(second);

    cryptseal_fixture_composite(true);
    constexpr uint32_t strict = CS_HARDWARE_BACKED | CS_DEVICE_BOUND;
    CHECK(cs_probe_for_policy(strict, &policy_report) == CS_OK);
    CHECK(policy_report.backend == CS_BACKEND_WINDOWS_HELLO_TPM &&
          policy_report.availability == CS_AVAILABILITY_CANDIDATE &&
          (policy_report.enforced & strict) == 0);
    CHECK(cs_key_create(strict, &first) == CS_OK);
    CHECK(cs_key_create(0, &second) == CS_OK);
    cs_buffer strict_reference{}, default_reference{};
    CHECK(cs_key_reference(first, &strict_reference) == CS_OK);
    CHECK(cs_key_reference(second, &default_reference) == CS_OK);
    CHECK(strict_reference.data[4] == CS_BACKEND_WINDOWS_HELLO_TPM);
    CHECK(default_reference.data[4] == CS_BACKEND_SECURE_ENCLAVE);
    const auto strict_ciphertext = protect(first, plain, aad);
    CHECK(strict_ciphertext.size() == protect(second, plain, aad).size() + 32);
    cs_key_close(first);
    first = nullptr;
    CHECK(cs_key_open(strict_reference.data, strict_reference.size, 0, &first) == CS_OK);
    CHECK(cs_key_capabilities(first, &policy_report) == CS_OK);
    CHECK((policy_report.enforced & strict) == strict);
    CHECK(cs_unprotect(first, strict_ciphertext.data(), strict_ciphertext.size(), aad.data(),
                       aad.size(), &result) == CS_OK);
    CHECK(std::ranges::equal(plain, View(result.data, result.size)));
    cs_buffer_free(&result);
    cs_key* strict_rejected = nullptr;
    CHECK(cs_key_open(default_reference.data, default_reference.size, strict, &strict_rejected) ==
          CS_SECURITY_POLICY);
    CHECK(strict_rejected == nullptr);
    const auto cleanup_before = cryptseal_fixture_delete_attempts();
    cryptseal_fixture_probe_failure(CS_UNAVAILABLE, 0x80090016u);
    CHECK(cs_key_delete_reference(strict_reference.data, strict_reference.size) == CS_OK);
    CHECK(cryptseal_fixture_delete_attempts() == cleanup_before + 1);
    cryptseal_fixture_probe_failure(CS_OK, 0);
    auto invalid_backend = Bytes(strict_reference.data, strict_reference.data + strict_reference.size);
    invalid_backend[4] = CS_BACKEND_FIDO2;
    CHECK(cs_key_delete_reference(invalid_backend.data(), invalid_backend.size()) == CS_UNSUPPORTED);
    invalid_backend[4] = 255;
    CHECK(cs_key_delete_reference(invalid_backend.data(), invalid_backend.size()) == CS_WRONG_KEY);
    cryptseal_fixture_composite_cleanup_failure(0x80090016u);
    cs_key* cleanup_failed = nullptr;
    CHECK(cs_key_create(strict, &cleanup_failed) == CS_PLATFORM_ERROR);
    CHECK(cleanup_failed == nullptr && cs_last_native_detail() == 0x80090016u);
    cryptseal_fixture_composite_cleanup_failure(0);
    cs_buffer_free(&strict_reference);
    cs_buffer_free(&default_reference);
    cs_key_close(first);
    cs_key_close(second);
    cryptseal_fixture_composite(false);
}
