#include <cryptseal/internal/backend.h>

#include <atomic>

using namespace cryptseal;

// Release packaging rejects this marker even if the test DLL is renamed to the
// production filename by the explicitly selected test-fixture install component.
extern "C" CS_API const char* cryptseal_fixture_marker() {
    return "CRYPTSEAL_TEST_FIXTURE_DO_NOT_DISTRIBUTE";
}

namespace {
std::atomic_uint32_t create_attempts{};
std::atomic_uint32_t delete_attempts{};
thread_local uint32_t probe_status{};
thread_local uint32_t probe_detail{};
thread_local bool composite_enabled{};
thread_local uint32_t composite_cleanup_failure{};
thread_local void (*unprotect_hook)(void*){};
thread_local void* unprotect_hook_context{};
}

extern "C" void cryptseal_fixture_probe_failure(uint32_t status, uint32_t detail) {
    probe_status = status;
    probe_detail = detail;
}
extern "C" uint32_t cryptseal_fixture_probe_status() { return probe_status; }
extern "C" uint32_t cryptseal_fixture_probe_detail() { return probe_detail; }

extern "C" uint32_t cryptseal_fixture_create_attempts() { return create_attempts.load(); }
extern "C" uint32_t cryptseal_fixture_delete_attempts() { return delete_attempts.load(); }
extern "C" void cryptseal_fixture_composite(const bool enabled) { composite_enabled = enabled; }
extern "C" void cryptseal_fixture_composite_cleanup_failure(const uint32_t detail) {
    composite_cleanup_failure = detail;
}
extern "C" void cryptseal_fixture_unprotect_hook(void (*hook)(void*), void* context) {
    unprotect_hook = hook;
    unprotect_hook_context = context;
}

// Test-only adapter exercises the envelope with the same OS AEAD as the production target.
// The fake key reference is intentionally unprotected. This executable never ships as a library.
const cryptseal::Platform cryptseal::platform{
    .backend = CS_BACKEND_SECURE_ENCLAVE,
    .capsule_size = 32,
    .probe = [] {
        return NativeCapabilities{
            .backend = CS_BACKEND_SECURE_ENCLAVE,
            .availability = static_cast<uint32_t>(probe_status ? CS_AVAILABILITY_UNAVAILABLE : CS_AVAILABILITY_CANDIDATE),
            .reason = probe_status,
            .enforced = CS_PERSISTENT_KEYS,
            .reported = 0,
            .unavailable = 0,
            .native_detail = probe_detail,
        };
    },
    .create = [](View, NativeCapabilities&) { ++create_attempts; Bytes result(32); random(result); return result; },
    .open = [](const View reference, NativeCapabilities&) { require(reference.size() == 32, CS_INVALID_REFERENCE); },
    .protect_key = [](const View reference, const Output capsule, const Output key) {
        random(capsule);
        std::array<Byte, key_size * 2> data{};
        std::ranges::copy(reference, data.begin());
        std::ranges::copy(capsule, data.begin() + key_size);
        sha256(data, key);
    },
    .unprotect_key = [](const View reference, const View capsule, const Output key) {
        if (unprotect_hook != nullptr) unprotect_hook(unprotect_hook_context);
        std::array<Byte, key_size * 2> data{};
        std::ranges::copy(reference, data.begin());
        std::ranges::copy(capsule, data.begin() + key_size);
        sha256(data, key);
    },
    .check_gate = [](View) -> cs_status { return CS_INCONCLUSIVE; },
    .delete_key = [](View) { ++delete_attempts; throw Error{CS_UNSUPPORTED}; },
    .assessable_capabilities = CS_NON_EXPORTABLE_KEY,
};

namespace {
constexpr uint32_t composite_properties = CS_HARDWARE_BACKED | CS_DEVICE_BOUND;
// Test-only second profile verifies dispatch and a different capsule size.
const Platform composite{
    .backend = CS_BACKEND_WINDOWS_HELLO_TPM,
    .capsule_size = 64,
    .probe = [] {
        auto report = platform.probe();
        report.backend = CS_BACKEND_WINDOWS_HELLO_TPM;
        return report;
    },
    .create = [](View label, NativeCapabilities& report) {
        auto result = platform.create(label, report);
        report.enforced |= composite_properties;
        if (composite_cleanup_failure != 0) report.enforced &= ~CS_DEVICE_BOUND;
        return result;
    },
    .open = [](View reference, NativeCapabilities& report) {
        platform.open(reference, report);
        report.enforced |= composite_properties;
    },
    .protect_key = [](const View reference, const Output capsule, const Output key) {
        random(capsule);
        Bytes data(reference.begin(), reference.end());
        data.insert(data.end(), capsule.begin(), capsule.end());
        sha256(data, key);
    },
    .unprotect_key = [](const View reference, const View capsule, const Output key) {
        Bytes data(reference.begin(), reference.end());
        data.insert(data.end(), capsule.begin(), capsule.end());
        sha256(data, key);
    },
    .check_gate = [](View) -> cs_status { return CS_INCONCLUSIVE; },
    .delete_key = [](const View reference) {
        require(reference.size() == 32, CS_INVALID_REFERENCE);
        ++delete_attempts;
        if (composite_cleanup_failure != 0)
            throw Error{CS_KEY_INACCESSIBLE, composite_cleanup_failure};
    },
    .assessable_capabilities = composite_properties,
};
}

const Platform& cryptseal::storage_platform(const uint32_t required) {
    return composite_enabled && (required & composite_properties) != 0 ? composite : platform;
}
const Platform& cryptseal::storage_platform_for(const uint32_t backend) {
    if (composite_enabled && backend == composite.backend) return composite;
    require(backend == platform.backend, CS_WRONG_KEY);
    return platform;
}
