#include <cryptseal/cryptseal.h>
#include <array>
#include <cstdio>
#include <cstdlib>
#include <vector>

#define CHECK(condition) do { if (!(condition)) { std::fprintf(stderr, "line %d: %s\n", __LINE__, #condition); std::abort(); } } while (false)
struct Buffer { cs_buffer value{}; ~Buffer() { cs_buffer_free(&value); } };
extern "C" void cryptseal_fixture_probe_failure(uint32_t status, uint32_t detail);

int main() {
    cs_capabilities report{};
    CHECK(cs_signing_probe(&report) == CS_OK);
    CHECK(report.availability == CS_AVAILABILITY_CANDIDATE);
    CHECK(cs_signing_probe(nullptr) == CS_INVALID_ARGUMENT);
    CHECK(cs_signing_probe_for_policy(CS_HARDWARE_BACKED, &report) == CS_OK);
    CHECK(report.availability == CS_AVAILABILITY_UNAVAILABLE && report.reason == CS_SECURITY_POLICY);
    CHECK(cs_signing_probe_for_policy(0x80000000u, &report) == CS_INVALID_ARGUMENT);
    CHECK(report.enforced == 0 && report.backend == 0);
    cs_signing_key* key = nullptr;
    CHECK(cs_signing_key_create(nullptr, 0, CS_HARDWARE_BACKED, &key) == CS_SECURITY_POLICY);
    CHECK(key == nullptr);
    CHECK(cs_signing_key_create(nullptr, 1, 0, &key) == CS_INVALID_ARGUMENT);
    CHECK(cs_signing_key_create(nullptr, 0, 0, &key) == CS_OK);
    cs_signing_key* unavailable = nullptr;
    cryptseal_fixture_probe_failure(CS_UNAVAILABLE, 0x1234u);
    CHECK(cs_signing_key_create(nullptr, 0, 0, &unavailable) == CS_UNAVAILABLE);
    CHECK(unavailable == nullptr && cs_last_native_detail() == 0x1234u);
    CHECK(cs_signing_key_algorithm(nullptr, nullptr) == CS_INVALID_ARGUMENT);
    CHECK(cs_last_native_detail() == 0);
    cryptseal_fixture_probe_failure(CS_OK, 0);
    uint32_t algorithm{};
    CHECK(cs_signing_key_algorithm(key, &algorithm) == CS_OK);
    CHECK(algorithm == CS_SIGNING_RSA_PKCS1_SHA256);
    Buffer reference, public_key, signature;
    CHECK(cs_signing_key_reference(key, &reference.value) == CS_OK);
    cryptseal_fixture_probe_failure(CS_UNAVAILABLE, 0x1234u);
    CHECK(cs_signing_key_open(reference.value.data, reference.value.size, 0, &unavailable) == CS_UNAVAILABLE);
    CHECK(unavailable == nullptr && cs_last_native_detail() == 0x1234u);
    cryptseal_fixture_probe_failure(CS_OK, 0);
    CHECK(cs_signing_public_key(key, &public_key.value) == CS_OK);
    constexpr std::array<uint8_t, 4> message{0, 1, 2, 255};
    CHECK(cs_sign(key, message.data(), message.size(), &signature.value) == CS_OK);
    cs_signing_key_close(key);
    key = nullptr;
    CHECK(cs_signing_key_open(reference.value.data, reference.value.size, 0, &key) == CS_OK);
    CHECK(cs_verify(algorithm, public_key.value.data, public_key.value.size,
        message.data(), message.size(), signature.value.data, signature.value.size) == CS_OK);
    constexpr std::array<uint8_t, 4> changed{0, 1, 2, 254};
    CHECK(cs_verify(algorithm, public_key.value.data, public_key.value.size,
        changed.data(), changed.size(), signature.value.data, signature.value.size) == CS_INVALID_SIGNATURE);
    signature.value.data[0] ^= 1;
    CHECK(cs_verify(algorithm, public_key.value.data, public_key.value.size,
        message.data(), message.size(), signature.value.data, signature.value.size) == CS_INVALID_SIGNATURE);
    Buffer oversized;
    CHECK(cs_sign(key, nullptr, CS_MAX_PAYLOAD + 1, &oversized.value) == CS_LIMIT_EXCEEDED);
    CHECK(oversized.value.data == nullptr && oversized.value.size == 0);
    cs_key* storage = nullptr;
    CHECK(cs_key_open(reference.value.data, reference.value.size, 0, &storage) == CS_INVALID_REFERENCE);
    CHECK(storage == nullptr);
    CHECK(cs_key_create(0, &storage) == CS_OK);
    Buffer storage_reference;
    CHECK(cs_key_reference(storage, &storage_reference.value) == CS_OK);
    cs_signing_key* wrong = nullptr;
    CHECK(cs_signing_key_open(storage_reference.value.data, storage_reference.value.size, 0, &wrong) == CS_INVALID_REFERENCE);
    CHECK(wrong == nullptr);
    // Forging only the outer purpose marker must not open another purpose's native reference.
    storage_reference.value.data[2] = 'S';
    CHECK(cs_signing_key_open(storage_reference.value.data, storage_reference.value.size, 0, &wrong) != CS_OK);
    CHECK(wrong == nullptr);
    cs_key_close(storage);
    cs_signing_key_close(key);
    std::puts("Signing, offline verification, limits, and key-purpose isolation passed");
}
