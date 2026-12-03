#include "storage_tpm.h"
#include "hello_signing.h"
#include "tpm_key.h"

#include <optional>
#include <string_view>

namespace cryptseal {
namespace {
constexpr size_t rsa_size = 256;
constexpr size_t capsule_prefix = 1 + key_size + nonce_size;
constexpr size_t capsule_size = capsule_prefix + rsa_size + tag_size;
struct Pair {
    std::array<Byte, 16> identifier{};
    Bytes hello;
    tpm::Reference tpm;
};
void append(Bytes &result, const View field) {
    require(field.size() <= UINT16_MAX, CS_LIMIT_EXCEEDED);
    result.push_back(static_cast<Byte>(field.size() >> 8));
    result.push_back(static_cast<Byte>(field.size()));
    result.insert(result.end(), field.begin(), field.end());
}
Bytes encode(const Pair &pair) {
    Bytes result{1, 1};
    result.reserve(CS_MAX_REFERENCE - 5);
    result.insert(result.end(), pair.identifier.begin(), pair.identifier.end());
    append(result, pair.hello);
    append(result, {reinterpret_cast<const Byte *>(pair.tpm.name.data()), pair.tpm.name.size()});
    append(result, pair.tpm.public_key);
    require(result.size() <= CS_MAX_REFERENCE - 5, CS_LIMIT_EXCEEDED);
    return result;
}
Pair decode(const View bytes) {
    require(bytes.size() >= 24 && bytes.size() <= CS_MAX_REFERENCE - 5 && bytes[0] == 1 &&
                bytes[1] == 1,
            CS_INVALID_REFERENCE);
    Pair result;
    std::ranges::copy(bytes.subspan(2, 16), result.identifier.begin());
    size_t position = 18;
    const auto field = [&]() {
        require(bytes.size() - position >= 2, CS_INVALID_REFERENCE);
        const auto size = (size_t(bytes[position]) << 8) | bytes[position + 1];
        position += 2;
        require(size != 0 && size <= bytes.size() - position, CS_INVALID_REFERENCE);
        const auto value = bytes.subspan(position, size);
        position += size;
        return value;
    };
    const auto hello = field();
    result.hello.assign(hello.begin(), hello.end());
    const auto name = field();
    result.tpm.name.assign(reinterpret_cast<const char *>(name.data()), name.size());
    const auto public_key = field();
    result.tpm.public_key.assign(public_key.begin(), public_key.end());
    require(position == bytes.size(), CS_INVALID_REFERENCE);
    hello::validate_storage_tpm(result.hello, result.identifier);
    tpm::validate_reference(result.tpm);
    constexpr char digits[] = "0123456789abcdef";
    const auto suffix = std::string_view(result.tpm.name).substr(result.tpm.name.size() - 32);
    for (size_t i = 0; i < result.identifier.size(); ++i)
        require(suffix[i * 2] == digits[result.identifier[i] >> 4] &&
                    suffix[i * 2 + 1] == digits[result.identifier[i] & 15],
                CS_INVALID_REFERENCE);
    return result;
}
std::array<Byte, key_size> digest(const View bytes) {
    std::array<Byte, key_size> result{};
    sha256(bytes, result);
    return result;
}
Bytes authenticated(const View reference_digest, const View prefix) {
    constexpr char domain[] = "Cryptseal/HelloTPM/capsule/v1";
    Bytes result;
    result.reserve(sizeof(domain) + reference_digest.size() + prefix.size());
    result.insert(result.end(), domain, domain + sizeof(domain));
    result.insert(result.end(), reference_digest.begin(), reference_digest.end());
    result.insert(result.end(), prefix.begin(), prefix.end());
    return result;
}
NativeCapabilities probe() {
    auto report = hello::probe();
    report.backend = CS_BACKEND_WINDOWS_HELLO_TPM;
    if (report.availability != CS_AVAILABILITY_CANDIDATE)
        return report;
    try {
        tpm::probe();
    } catch (const Error &error) {
        report.availability = CS_AVAILABILITY_UNAVAILABLE;
        report.reason = error.status;
        report.native_detail = error.native_detail;
    }
    return report;
}
void assess(const Pair &pair, NativeCapabilities &report) {
    hello::open(pair.hello, report);
    tpm::check(pair.tpm);
    report.backend = CS_BACKEND_WINDOWS_HELLO_TPM;
    report.reported &= ~CS_DEVICE_BOUND;
    report.enforced |= CS_HARDWARE_BACKED | CS_DEVICE_BOUND;
}
void protect(const View reference, const Output capsule, const Output key) {
    require(capsule.size() == capsule_size && key.size() == key_size, CS_INVALID_ARGUMENT);
    const auto pair = decode(reference);
    const auto binding = digest(reference);
    // Validate the actual TPM key before prompting. No software fallback.
    require(tpm::exists(pair.tpm), CS_KEY_NOT_FOUND);
    capsule[0] = 1;
    const auto salt = capsule.subspan(1, key_size);
    const auto nonce = capsule.subspan(1 + key_size, nonce_size);
    random(salt);
    random(nonce);
    random(key);
    Secret<key_size> hello_key;
    hello::derive_storage_tpm(pair.hello, binding, salt, hello_key.bytes);
    Secret<rsa_size> wrapped;
    tpm::wrap(pair.tpm, key, wrapped.bytes);
    const auto aad = authenticated(binding, capsule.first(capsule_prefix));
    aead(true, hello_key.bytes, nonce, aad, wrapped.bytes,
         capsule.subspan(capsule_prefix, rsa_size), capsule.last(tag_size));
}
void unprotect(const View reference, const View capsule, const Output key) {
    require(capsule.size() == capsule_size && capsule[0] == 1 && key.size() == key_size,
            CS_INVALID_CIPHERTEXT);
    const auto pair = decode(reference);
    const auto binding = digest(reference);
    require(tpm::exists(pair.tpm), CS_KEY_NOT_FOUND);
    Secret<key_size> hello_key;
    hello::derive_storage_tpm(pair.hello, binding, capsule.subspan(1, key_size), hello_key.bytes);
    const auto aad = authenticated(binding, capsule.first(capsule_prefix));
    Secret<rsa_size> wrapped;
    std::array<Byte, tag_size> tag{};
    std::ranges::copy(capsule.last(tag_size), tag.begin());
    aead(false, hello_key.bytes, capsule.subspan(1 + key_size, nonce_size), aad,
         capsule.subspan(capsule_prefix, rsa_size), wrapped.bytes, tag);
    // A data-record TPM input exists only after Hello and successful inner AEAD authentication.
    tpm::unwrap(pair.tpm, wrapped.bytes, key);
}
void remove_pair(const Pair &pair) {
    std::optional<Error> first;
    bool hello_present = false, tpm_present = false;
    try {
        hello_present = hello::exists_storage(pair.hello);
    } catch (const Error &error) {
        if (error.status == CS_WRONG_KEY)
            throw;
        first = error;
    }
    try {
        tpm_present = tpm::exists(pair.tpm);
    } catch (const Error &error) {
        if (error.status == CS_WRONG_KEY)
            throw;
        if (!first)
            first = error;
    }
    // Identity conflicts are checked for both halves before any destructive action.
    if (hello_present) {
        try {
            hello::remove(pair.hello);
        } catch (const Error &error) {
            if (!first)
                first = error;
        }
    }
    if (tpm_present) {
        try {
            tpm::remove(pair.tpm);
        } catch (const Error &error) {
            if (!first)
                first = error;
        }
    }
    if (first)
        throw *first;
}
Bytes create(const View label, NativeCapabilities &report) {
    Pair pair;
    random(pair.identifier);
    pair.tpm = tpm::create(pair.identifier);
    try {
        pair.hello = hello::create_storage(label, pair.identifier);
        const auto reference = encode(pair);
        assess(pair, report);
        Secret<capsule_size> capsule;
        Secret<key_size> original, recovered;
        protect(reference, capsule.bytes, original.bytes);
        // Verify the exact capsule and deterministic Hello derivation before
        // enrollment succeeds. Each signing operation follows native Hello policy.
        unprotect(reference, capsule.bytes, recovered.bytes);
        require(original.bytes == recovered.bytes, CS_SECURITY_POLICY);
        return reference;
    } catch (...) {
        const auto failure = std::current_exception();
        try {
            if (!pair.hello.empty())
                remove_pair(pair);
            else
                tpm::remove(pair.tpm);
        } catch (const Error &error) {
            throw Error{CS_PLATFORM_ERROR, error.native_detail};
        }
        std::rethrow_exception(failure);
    }
}
void open(const View reference, NativeCapabilities &report) { assess(decode(reference), report); }
cs_status gate(const View reference) { return hello::gate(decode(reference).hello); }
void remove(const View reference) { remove_pair(decode(reference)); }
} // namespace

const Platform windows_hello_tpm{
    .backend = CS_BACKEND_WINDOWS_HELLO_TPM,
    .capsule_size = capsule_size,
    .probe = probe,
    .create = create,
    .open = open,
    .protect_key = protect,
    .unprotect_key = unprotect,
    .check_gate = gate,
    .delete_key = remove,
    .assessable_capabilities = CS_HARDWARE_BACKED | CS_DEVICE_BOUND | CS_NON_EXPORTABLE_KEY,
    .session = hello::session,
};
} // namespace cryptseal
