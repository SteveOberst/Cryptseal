// Software-only composition tests. The fake Hello/TPM stores model identities
// and call ordering; they do not model hardware security or real TPM behavior.
#include "storage_tpm.h"
#include "hello_signing.h"
#include "tpm_key.h"

#include <cstdio>
#include <cstdlib>
#include <map>
#include <string>
#include <string_view>

using namespace cryptseal;
namespace {
constexpr size_t capsule_size = 317;
constexpr size_t wrapped_offset = 1 + key_size + nonce_size;
struct HelloEntry {
    Bytes public_key;
};
struct TpmEntry {
    Bytes public_key;
};
std::map<std::string, HelloEntry> hello_keys;
std::map<std::string, TpmEntry> tpm_keys;
uint32_t serial{};
uint32_t unwrap_calls{};
bool cancel_derive{};
bool hello_delete_error{};
bool tpm_delete_error{};
bool hello_wrong_key{};
bool tpm_wrong_key{};
std::string_view phase = "startup";

void check(bool value, int line) {
    if (!value) {
        std::fprintf(stderr, "storage TPM check failed at line %d\n", line);
        std::abort();
    }
}
#define CHECK(x) check((x), __LINE__)

template <class F> cs_status status(F &&function) {
    try {
        function();
        return CS_OK;
    } catch (const Error &error) {
        return error.status;
    }
}
std::string hex(const View id) {
    constexpr char digits[] = "0123456789abcdef";
    std::string out;
    for (Byte b : id) {
        out += digits[b >> 4];
        out += digits[b & 15];
    }
    return out;
}
Bytes fake_spki(const uint32_t sequence) {
    constexpr std::array<Byte, 33> header{0x30, 0x82, 0x01, 0x22, 0x30, 0x0d, 0x06, 0x09, 0x2a,
                                          0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x01, 0x01, 0x05,
                                          0x00, 0x03, 0x82, 0x01, 0x0f, 0x00, 0x30, 0x82, 0x01,
                                          0x0a, 0x02, 0x82, 0x01, 0x01, 0x00};
    Bytes key(header.begin(), header.end());
    for (size_t i = 0; i != 256; ++i)
        key.push_back(static_cast<Byte>(sequence * 29 + i));
    key[header.size()] |= 0x80;
    key.back() |= 1;
    key.insert(key.end(), {0x02, 0x03, 0x01, 0x00, 0x01});
    return key;
}
Bytes hello_name(const View label, const View id) {
    std::string name = "Cryptseal-Storage-TPM-";
    name.append(reinterpret_cast<const char *>(label.data()), label.size());
    name += "-" + hex(id);
    CHECK(name.size() <= 180);
    Bytes ref{1, static_cast<Byte>(name.size() >> 8), static_cast<Byte>(name.size())};
    ref.insert(ref.end(), name.begin(), name.end());
    const auto key = fake_spki(serial + 1000);
    ref.insert(ref.end(), key.begin(), key.end());
    hello_keys[name] = {key};
    return ref;
}
std::string hello_key_name(const View ref) {
    require(ref.size() >= 5 && ref[0] == 1, CS_INVALID_REFERENCE);
    const size_t size = (size_t(ref[1]) << 8) | ref[2];
    require(size > 20 && size <= 180 && ref.size() > 3 + size, CS_INVALID_REFERENCE);
    return {reinterpret_cast<const char *>(ref.data() + 3), size};
}
View hello_part(const View ref) {
    require(ref.size() >= 20, CS_INVALID_REFERENCE);
    const size_t size = (size_t(ref[18]) << 8) | ref[19];
    require(size <= ref.size() - 20, CS_INVALID_REFERENCE);
    return ref.subspan(20, size);
}
std::string id_name(const View id) { return "Cryptseal-TPM-Storage-" + hex(id); }
void throw_if(bool &flag, cs_status code) {
    if (flag) {
        flag = false;
        throw Error{code};
    }
}
void expect_status(cs_status expected, auto &&fn) { CHECK(status(fn) == expected); }

Bytes enroll(NativeCapabilities *output_report = nullptr) {
    const std::string_view label = "test vault";
    NativeCapabilities report{};
    auto ref = windows_hello_tpm.create(
        View(reinterpret_cast<const Byte *>(label.data()), label.size()), report);
    if (output_report != nullptr)
        *output_report = report;
    return ref;
}
Bytes make_capsule(const View ref, Bytes &data_key) {
    Bytes capsule(capsule_size);
    data_key.resize(key_size);
    windows_hello_tpm.protect_key(ref, capsule, data_key);
    return capsule;
}
void make_hello_absent(const View ref) { hello_keys.erase(hello_key_name(hello_part(ref))); }
void make_tpm_absent(const View ref) {
    const auto tpm_offset = [&] {
        const size_t hello_size = (size_t(ref[18]) << 8) | ref[19];
        return size_t(20) + hello_size;
    }();
    const size_t name_size = (size_t(ref[tpm_offset]) << 8) | ref[tpm_offset + 1];
    tpm_keys.erase({reinterpret_cast<const char *>(ref.data() + tpm_offset + 2), name_size});
}
void reset_faults() {
    cancel_derive = hello_delete_error = tpm_delete_error = hello_wrong_key = tpm_wrong_key = false;
}

} // namespace

// Test fakes intentionally implement only the software contract needed by the
// production composition module. No private-key fixture or production switch.
namespace cryptseal::hello {
std::shared_ptr<void> session() { return {}; }
NativeCapabilities probe() {
    NativeCapabilities r{};
    r.backend = CS_BACKEND_WINDOWS_HELLO;
    r.availability = CS_AVAILABILITY_CANDIDATE;
    r.reason = CS_OK;
    r.reported = CS_DEVICE_BOUND;
    return r;
}
Bytes create_storage(View label, View identifier) { return hello_name(label, identifier); }
void validate_storage(View ref) {
    const auto name = hello_key_name(ref);
    require(name.starts_with("Cryptseal-Storage-"), CS_INVALID_REFERENCE);
}
void validate_storage_tpm(View ref, View identifier) {
    validate_storage(ref);
    require(identifier.size() == 16, CS_INVALID_REFERENCE);
    const auto name = hello_key_name(ref);
    const auto suffix = "-" + hex(identifier);
    require(name.starts_with("Cryptseal-Storage-TPM-") && name.ends_with(suffix),
            CS_INVALID_REFERENCE);
}
bool exists_storage(View ref) {
    validate_storage(ref);
    const auto name = hello_key_name(ref);
    const auto it = hello_keys.find(name);
    if (it == hello_keys.end())
        return false;
    if (hello_wrong_key || !std::ranges::equal(it->second.public_key, ref.subspan(3 + name.size())))
        throw Error{CS_WRONG_KEY};
    return true;
}
void derive_storage_tpm(View ref, View binding, View salt, Output key) {
    validate_storage(ref);
    require(binding.size() == key_size && salt.size() == key_size && key.size() == key_size,
            CS_INVALID_ARGUMENT);
    throw_if(cancel_derive, CS_CANCELLED);
    require(exists_storage(ref), CS_KEY_NOT_FOUND);
    Bytes input(binding.begin(), binding.end());
    input.insert(input.end(), salt.begin(), salt.end());
    const auto name = hello_key_name(ref);
    const auto &public_key = hello_keys.at(name).public_key;
    input.insert(input.end(), public_key.begin(), public_key.end());
    sha256(input, key);
}
void open(View ref, NativeCapabilities &report) {
    require(exists_storage(ref), CS_KEY_NOT_FOUND);
    report.backend = CS_BACKEND_WINDOWS_HELLO;
    report.reported |= CS_DEVICE_BOUND;
}
void derive(View, View, Output) { throw Error{CS_UNSUPPORTED}; }
void remove(View ref) {
    validate_storage(ref);
    throw_if(hello_delete_error, CS_PLATFORM_ERROR);
    const auto name = hello_key_name(ref);
    if (!exists_storage(ref))
        return;
    hello_keys.erase(name);
}
cs_status gate(View, uint32_t *) { return CS_OK; }
} // namespace cryptseal::hello

namespace cryptseal::tpm {
void validate_reference(const Reference &ref) {
    require(ref.name.size() == 54 && ref.name.starts_with("Cryptseal-TPM-Storage-"),
            CS_INVALID_REFERENCE);
    for (char c : std::string_view(ref.name).substr(22))
        require((c >= '0' && c <= '9') || (c >= 'a' && c <= 'f'), CS_INVALID_REFERENCE);
    require(ref.public_key.size() == 294 && ref.public_key[0] == 0x30, CS_INVALID_REFERENCE);
    const auto canonical = fake_spki(0);
    require(std::equal(canonical.begin(), canonical.begin() + 33, ref.public_key.begin()) &&
                std::equal(canonical.end() - 5, canonical.end(), ref.public_key.end() - 5),
            CS_INVALID_REFERENCE);
    require((ref.public_key[33] & 0x80) != 0 && (ref.public_key[288] & 1) != 0,
            CS_INVALID_REFERENCE);
}
void probe() {}
Reference create(View id) {
    require(id.size() == 16, CS_INVALID_ARGUMENT);
    Reference ref{id_name(id), fake_spki(++serial)};
    validate_reference(ref);
    tpm_keys[ref.name] = {ref.public_key};
    return ref;
}
bool exists(const Reference &ref) {
    validate_reference(ref);
    const auto it = tpm_keys.find(ref.name);
    if (it == tpm_keys.end())
        return false;
    if (tpm_wrong_key || it->second.public_key != ref.public_key)
        throw Error{CS_WRONG_KEY};
    return true;
}
void check(const Reference &ref) { require(exists(ref), CS_KEY_NOT_FOUND); }
void wrap(const Reference &ref, View secret, Output out) {
    require(secret.size() == key_size && out.size() == 256, CS_INVALID_ARGUMENT);
    require(exists(ref), CS_KEY_NOT_FOUND);
    for (size_t i = 0; i != out.size(); ++i)
        out[i] = secret[i % secret.size()] ^ static_cast<Byte>(i * 13 + 0x5a);
}
void unwrap(const Reference &ref, View in, Output secret) {
    ++unwrap_calls;
    require(in.size() == 256 && secret.size() == key_size, CS_INVALID_CIPHERTEXT);
    require(exists(ref), CS_KEY_NOT_FOUND);
    for (size_t i = 0; i != secret.size(); ++i)
        secret[i] = in[i] ^ static_cast<Byte>(i * 13 + 0x5a);
}
void remove(const Reference &ref) {
    validate_reference(ref);
    throw_if(tpm_delete_error, CS_PLATFORM_ERROR);
    if (!exists(ref))
        return;
    tpm_keys.erase(ref.name);
}
} // namespace cryptseal::tpm

int run() {
    // Preflight probes capabilities without creating a key.
    phase = "preflight does not create keys";
    CHECK(tpm_keys.empty() && hello_keys.empty());
    (void)windows_hello_tpm.probe();
    CHECK(tpm_keys.empty() && hello_keys.empty());

    // Enrollment returns the composite reference only after a real-crypto
    // 317-byte capsule has round-tripped through the software fakes.
    phase = "enrollment and report";
    NativeCapabilities enrollment_report{};
    const auto ref = enroll(&enrollment_report);
    CHECK(ref.size() > 24 && tpm_keys.size() == 1 && hello_keys.size() == 1);
    CHECK(enrollment_report.backend == CS_BACKEND_WINDOWS_HELLO_TPM);
    CHECK((enrollment_report.enforced & (CS_HARDWARE_BACKED | CS_DEVICE_BOUND)) ==
          (CS_HARDWARE_BACKED | CS_DEVICE_BOUND));
    CHECK((enrollment_report.reported & CS_DEVICE_BOUND) == 0);
    NativeCapabilities opened_report{};
    windows_hello_tpm.open(ref, opened_report);
    CHECK(opened_report.backend == CS_BACKEND_WINDOWS_HELLO_TPM);
    CHECK((opened_report.enforced & (CS_HARDWARE_BACKED | CS_DEVICE_BOUND)) ==
          (CS_HARDWARE_BACKED | CS_DEVICE_BOUND));
    Bytes capsule, original;
    capsule = make_capsule(ref, original);
    CHECK(capsule.size() == capsule_size);
    const uint32_t unwrap_before = unwrap_calls;
    Secret<key_size> recovered;
    windows_hello_tpm.unprotect_key(ref, capsule, recovered.bytes);
    CHECK(std::ranges::equal(recovered.bytes, original));
    CHECK(unwrap_calls == unwrap_before + 1);

    phase = "authenticated capsule rejection before unwrap";
    // Inner tag, salt, nonce and wrapped ciphertext are authenticated before
    // any TPM data-record unwrap. The output buffer never reveals plaintext.
    for (const size_t index :
         {size_t(1), size_t(44), wrapped_offset, wrapped_offset + 27, capsule_size - 1}) {
        auto bad = capsule;
        bad[index] ^= 0x40;
        Secret<key_size> output;
        output.bytes.fill(0xa5);
        const auto count = unwrap_calls;
        expect_status(CS_INVALID_CIPHERTEXT,
                      [&] { windows_hello_tpm.unprotect_key(ref, bad, output.bytes); });
        CHECK(unwrap_calls == count && !std::ranges::equal(output.bytes, original));
    }
    auto invalid_version = capsule;
    invalid_version[0] = 2;
    const auto count = unwrap_calls;
    expect_status(CS_INVALID_CIPHERTEXT,
                  [&] { windows_hello_tpm.unprotect_key(ref, invalid_version, recovered.bytes); });
    CHECK(unwrap_calls == count);

    // Both references are valid enrolled pairs. Rebinding a capsule to the
    // other pair must fail inner authentication before a data-record unwrap.
    const auto another = enroll();
    const auto bound_count = unwrap_calls;
    expect_status(CS_INVALID_CIPHERTEXT,
                  [&] { windows_hello_tpm.unprotect_key(another, capsule, recovered.bytes); });
    CHECK(unwrap_calls == bound_count);
    auto mixed = ref;
    const size_t native_hello_size = (size_t(ref[18]) << 8) | ref[19];
    CHECK(native_hello_size == ((size_t(another[18]) << 8) | another[19]));
    std::copy_n(another.begin() + 20, native_hello_size, mixed.begin() + 20);
    const auto pair_count = hello_keys.size();
    expect_status(CS_INVALID_REFERENCE, [&] { windows_hello_tpm.delete_key(mixed); });
    CHECK(hello_keys.size() == pair_count && tpm_keys.size() == pair_count);
    windows_hello_tpm.delete_key(another);

    phase = "composite reference identity validation";
    // Composite identity binding rejects a changed identifier or mixed halves
    // before delete can touch either persistent object.
    auto wrong_id = ref;
    wrong_id[2] ^= 1;
    const auto hello_count = hello_keys.size(), tpm_count = tpm_keys.size();
    expect_status(CS_INVALID_REFERENCE, [&] { windows_hello_tpm.delete_key(wrong_id); });
    CHECK(hello_keys.size() == hello_count && tpm_keys.size() == tpm_count);
    auto bad_spki = ref;
    const size_t hello_size = (size_t(ref[18]) << 8) | ref[19];
    const size_t spki_position = 20 + hello_size + 2 + 54;
    bad_spki[spki_position + 5] ^= 1;
    expect_status(CS_INVALID_REFERENCE, [&] { windows_hello_tpm.delete_key(bad_spki); });
    CHECK(hello_keys.size() == hello_count && tpm_keys.size() == tpm_count);

    phase = "identity mismatch and retry after partial deletion";
    // A wrong key identity prevents all deletion. Retrying a serialized
    // reference after either half is already absent deletes the remaining half.
    tpm_wrong_key = true;
    expect_status(CS_WRONG_KEY, [&] { windows_hello_tpm.delete_key(ref); });
    tpm_wrong_key = false;
    CHECK(hello_keys.size() == hello_count && tpm_keys.size() == tpm_count);
    make_hello_absent(ref);
    windows_hello_tpm.delete_key(ref);
    CHECK(tpm_keys.empty() && hello_keys.empty());
    const auto ref2 = enroll();
    make_tpm_absent(ref2);
    windows_hello_tpm.delete_key(ref2);
    CHECK(tpm_keys.empty() && hello_keys.empty());

    phase = "delete failures still clean up the other half";
    // Partial failure attempts deletion of both known halves, and retry is safe.
    const auto ref3 = enroll();
    tpm_delete_error = true;
    expect_status(CS_PLATFORM_ERROR, [&] { windows_hello_tpm.delete_key(ref3); });
    CHECK(hello_keys.empty() && tpm_keys.size() == 1);
    windows_hello_tpm.delete_key(ref3);
    CHECK(tpm_keys.empty() && hello_keys.empty());
    const auto ref4 = enroll();
    hello_delete_error = true;
    expect_status(CS_PLATFORM_ERROR, [&] { windows_hello_tpm.delete_key(ref4); });
    CHECK(hello_keys.size() == 1 && tpm_keys.empty());
    windows_hello_tpm.delete_key(ref4);
    CHECK(tpm_keys.empty() && hello_keys.empty());

    phase = "enrollment cancellation cleans up both keys";
    // Hello cancellation after TPM creation cleans up both newly created keys.
    cancel_derive = true;
    const size_t creates_before = tpm_keys.size();
    NativeCapabilities report{};
    const std::string_view label = "cancel enrollment";
    expect_status(CS_CANCELLED, [&] {
        windows_hello_tpm.create(View(reinterpret_cast<const Byte *>(label.data()), label.size()),
                                 report);
    });
    CHECK(tpm_keys.size() == creates_before && hello_keys.empty());
    reset_faults();
    std::puts("CRYPTSEAL_TEST_FIXTURE_DO_NOT_DISTRIBUTE: PASS storage_tpm composition "
              "(software-only Hello/TPM fakes; real AEAD)");
    return 0;
}

int main() {
    try {
        return run();
    } catch (const Error &error) {
        std::fprintf(stderr, "storage_tpm phase '%.*s' threw status %u native=0x%08x\n",
                     static_cast<int>(phase.size()), phase.data(), error.status,
                     error.native_detail);
    } catch (const std::exception &error) {
        std::fprintf(stderr, "storage_tpm phase '%.*s' threw: %s\n", static_cast<int>(phase.size()),
                     phase.data(), error.what());
    } catch (...) {
        std::fprintf(stderr, "storage_tpm phase '%.*s' threw unknown exception\n",
                     static_cast<int>(phase.size()), phase.data());
    }
    return 1;
}
