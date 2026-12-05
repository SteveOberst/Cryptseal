#include "tpm_key.h"

#include <windows.h>
#include <bcrypt.h>
#include <ncrypt.h>
#include <tbs.h>
#include <wincrypt.h>

#include <string_view>
#if defined(CRYPTSEAL_TPM_TEST_TRACE)
#include <cstdio>
#endif

namespace cryptseal::tpm {
namespace {
constexpr std::string_view prefix = "Cryptseal-TPM-Storage-";
constexpr std::string_view silent_prefix = "Cryptseal-TPM-Silent-";
constexpr size_t rsa_size = 256;
struct Handle {
    NCRYPT_HANDLE value{};
    Handle() = default;
    Handle(const Handle &) = delete;
    ~Handle() {
        if (value != 0)
            NCryptFreeObject(value);
    }
};
void checked(const SECURITY_STATUS code) {
    if (code == ERROR_SUCCESS)
        return;
    cs_status status = CS_PLATFORM_ERROR;
    if (code == NTE_BAD_KEYSET)
        status = CS_KEY_NOT_FOUND;
    else if (code == NTE_SILENT_CONTEXT)
        status = CS_INTERACTION_REQUIRED;
    else if (code == NTE_PERM || code == NTE_DEVICE_NOT_READY)
        status = CS_KEY_INACCESSIBLE;
    throw Error{status, static_cast<uint32_t>(code)};
}
std::wstring wide(const std::string &value) { return {value.begin(), value.end()}; }
void provider(Handle &handle) {
    const auto status = NCryptOpenStorageProvider(&handle.value, MS_PLATFORM_CRYPTO_PROVIDER, 0);
    if (status != ERROR_SUCCESS)
        throw Error{CS_TPM_PROVIDER_UNAVAILABLE, static_cast<uint32_t>(status)};
}
DWORD property(const Handle &key, const LPCWSTR name) {
    DWORD value{}, size{};
    checked(NCryptGetProperty(key.value, name, reinterpret_cast<PBYTE>(&value), sizeof(value),
                              &size, NCRYPT_SILENT_FLAG));
    require(size == sizeof(value), CS_SECURITY_POLICY);
    return value;
}
void set(const Handle &key, const LPCWSTR name, DWORD value) {
    checked(NCryptSetProperty(key.value, name, reinterpret_cast<PBYTE>(&value), sizeof(value), NCRYPT_SILENT_FLAG));
}
Bytes spki(const Handle &key) {
    DWORD size{};
    if (!CryptExportPublicKeyInfo(key.value, CERT_NCRYPT_KEY_SPEC, X509_ASN_ENCODING, nullptr,
                                  &size))
        throw Error{CS_PLATFORM_ERROR, GetLastError()};
    Bytes storage(size);
    auto *const info = reinterpret_cast<CERT_PUBLIC_KEY_INFO *>(storage.data());
    if (!CryptExportPublicKeyInfo(key.value, CERT_NCRYPT_KEY_SPEC, X509_ASN_ENCODING, info, &size))
        throw Error{CS_PLATFORM_ERROR, GetLastError()};
    DWORD encoded_size{};
    if (!CryptEncodeObjectEx(X509_ASN_ENCODING, X509_PUBLIC_KEY_INFO, info, 0, nullptr, nullptr,
                             &encoded_size))
        throw Error{CS_PLATFORM_ERROR, GetLastError()};
    require(encoded_size <= CS_MAX_PUBLIC_KEY, CS_PLATFORM_ERROR);
    Bytes result(encoded_size);
    if (!CryptEncodeObjectEx(X509_ASN_ENCODING, X509_PUBLIC_KEY_INFO, info, 0, nullptr,
                             result.data(), &encoded_size))
        throw Error{CS_PLATFORM_ERROR, GetLastError()};
    result.resize(encoded_size);
    return result;
}
void inspect(const Handle &key, const Reference &reference) {
    const auto bits = property(key, NCRYPT_LENGTH_PROPERTY);
    const auto usage = property(key, NCRYPT_KEY_USAGE_PROPERTY);
    const auto policy = property(key, NCRYPT_EXPORT_POLICY_PROPERTY);
#if defined(CRYPTSEAL_TPM_TEST_TRACE)
    std::fprintf(stderr, "TPM diagnostic bits=%u usage=0x%x export=0x%x\n", bits, usage, policy);
#endif
    require(bits == 2048 && usage == NCRYPT_ALLOW_DECRYPT_FLAG && policy == 0, CS_SECURITY_POLICY);
    // Exported canonical RSA-2048 SPKI identifies the precise persisted key.
    require(spki(key) == reference.public_key, CS_WRONG_KEY);
}
bool open(const Reference &reference, Handle &storage, Handle &key) {
    validate_reference(reference);
    provider(storage);
    const auto name = wide(reference.name);
    const auto result =
        NCryptOpenKey(storage.value, &key.value, name.c_str(), 0, NCRYPT_SILENT_FLAG);
    if (result == NTE_BAD_KEYSET)
        return false;
    checked(result);
    inspect(key, reference);
    return true;
}
void decrypt(const Handle &key, const View ciphertext, const Output output) {
    require(ciphertext.size() == rsa_size && output.size() == key_size, CS_INVALID_CIPHERTEXT);
    BCRYPT_OAEP_PADDING_INFO padding{BCRYPT_SHA256_ALGORITHM, nullptr, 0};
    // Providers may require a modulus-sized scratch buffer even for a 32-byte result.
    Secret<rsa_size> scratch;
    DWORD written{};
    const auto code = NCryptDecrypt(key.value, const_cast<PBYTE>(ciphertext.data()),
                                    static_cast<DWORD>(ciphertext.size()), &padding,
                                    scratch.bytes.data(), static_cast<DWORD>(scratch.bytes.size()),
                                    &written, NCRYPT_PAD_OAEP_FLAG | NCRYPT_SILENT_FLAG);
    if (code == NTE_BAD_DATA)
        throw Error{CS_INVALID_CIPHERTEXT, static_cast<uint32_t>(code)};
    checked(code);
    require(written == key_size, CS_INVALID_CIPHERTEXT);
    std::ranges::copy(View(scratch.bytes).first(key_size), output.begin());
}
void encrypt(const Handle &key, const View secret, const Output ciphertext) {
    require(secret.size() == key_size && ciphertext.size() == rsa_size, CS_INVALID_ARGUMENT);
    BCRYPT_OAEP_PADDING_INFO padding{BCRYPT_SHA256_ALGORITHM, nullptr, 0};
    DWORD written{};
    checked(NCryptEncrypt(key.value, const_cast<PBYTE>(secret.data()),
                          static_cast<DWORD>(secret.size()), &padding, ciphertext.data(),
                          static_cast<DWORD>(ciphertext.size()), &written,
                          NCRYPT_PAD_OAEP_FLAG | NCRYPT_SILENT_FLAG));
    require(written == rsa_size, CS_PLATFORM_ERROR);
}
} // namespace

void probe() {
    TPM_DEVICE_INFO info{};
    const auto code = Tbsi_GetDeviceInfo(sizeof(info), &info);
    if (code == TBS_E_TPM_NOT_FOUND || (code == TBS_SUCCESS && info.tpmVersion != TPM_VERSION_20))
        throw Error{CS_TPM_MISSING, code};
    if (code != TBS_SUCCESS)
        throw Error{CS_TPM_PROVIDER_UNAVAILABLE, code};
    Handle storage;
    provider(storage);
}

void validate_reference(const Reference &reference) {
    const auto expected = reference.silent_only ? silent_prefix : prefix;
    require(reference.name.size() == expected.size() + 32 && reference.name.starts_with(expected),
            CS_INVALID_REFERENCE);
    for (const auto character : std::string_view(reference.name).substr(expected.size()))
        require((character >= '0' && character <= '9') || (character >= 'a' && character <= 'f'),
                CS_INVALID_REFERENCE);
    // Canonical SPKI for RSA-2048/e=65537. This rejects trailing/noncanonical DER.
    constexpr std::array<Byte, 33> header{0x30, 0x82, 0x01, 0x22, 0x30, 0x0d, 0x06, 0x09, 0x2a,
                                          0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x01, 0x01, 0x05,
                                          0x00, 0x03, 0x82, 0x01, 0x0f, 0x00, 0x30, 0x82, 0x01,
                                          0x0a, 0x02, 0x82, 0x01, 0x01, 0x00};
    constexpr std::array<Byte, 5> exponent{0x02, 0x03, 0x01, 0x00, 0x01};
    require(reference.public_key.size() == header.size() + rsa_size + exponent.size() &&
                std::ranges::equal(View(reference.public_key).first(header.size()), header) &&
                std::ranges::equal(View(reference.public_key).last(exponent.size()), exponent) &&
                (reference.public_key[header.size()] & 0x80) != 0 &&
                (reference.public_key[header.size() + rsa_size - 1] & 1) != 0,
            CS_INVALID_REFERENCE);
}

static Reference create_key(const View identifier, const bool silent_only) {
    require(identifier.size() == 16, CS_INVALID_ARGUMENT);
    probe();
    Reference reference{std::string(silent_only ? silent_prefix : prefix), {}, silent_only};
    constexpr char digits[] = "0123456789abcdef";
    for (const Byte value : identifier) {
        reference.name += digits[value >> 4];
        reference.name += digits[value & 15];
    }
    Handle storage, key;
    provider(storage);
    const auto name = wide(reference.name);
    // No overwrite, machine scope, software provider substitution, private import or per-boot flag.
    checked(NCryptCreatePersistedKey(storage.value, &key.value, BCRYPT_RSA_ALGORITHM, name.c_str(),
                                     0, 0));
    try {
        set(key, NCRYPT_LENGTH_PROPERTY, 2048);
        set(key, NCRYPT_KEY_USAGE_PROPERTY, NCRYPT_ALLOW_DECRYPT_FLAG);
        set(key, NCRYPT_PCP_KEY_USAGE_POLICY_PROPERTY, NCRYPT_PCP_ENCRYPTION_KEY);
        set(key, NCRYPT_EXPORT_POLICY_PROPERTY, 0);
        checked(NCryptFinalizeKey(key.value, NCRYPT_SILENT_FLAG));
        reference.public_key = spki(key);
        validate_reference(reference);
        inspect(key, reference);
        checked(NCryptFreeObject(key.value));
        key.value = 0;
        check(reference); // Reopen after releasing the enrollment handle.
        return reference;
    } catch (...) {
        const auto failure = std::current_exception();
        if (key.value != 0) {
            const auto cleanup = NCryptDeleteKey(key.value, 0);
            if (cleanup != ERROR_SUCCESS)
                throw Error{CS_PLATFORM_ERROR, static_cast<uint32_t>(cleanup)};
            key.value = 0;
        } else {
            try {
                remove(reference);
            } catch (const Error &error) {
                throw Error{CS_PLATFORM_ERROR, error.native_detail};
            }
        }
        std::rethrow_exception(failure);
    }
}
Reference create(const View identifier) { return create_key(identifier, false); }
Reference create_silent(const View identifier) { return create_key(identifier, true); }

bool exists(const Reference &reference) {
    Handle storage, key;
    return open(reference, storage, key);
}
void check(const Reference &reference) {
    Handle storage, key;
    require(open(reference, storage, key), CS_KEY_NOT_FOUND);
    Secret<key_size> expected, actual;
    random(expected.bytes);
    Secret<rsa_size> ciphertext;
    encrypt(key, expected.bytes, ciphertext.bytes);
    decrypt(key, ciphertext.bytes, actual.bytes);
    require(expected.bytes == actual.bytes, CS_SECURITY_POLICY);
}
void wrap(const Reference &reference, const View secret, const Output ciphertext) {
    Handle storage, key;
    require(open(reference, storage, key), CS_KEY_NOT_FOUND);
    encrypt(key, secret, ciphertext);
}
void unwrap(const Reference &reference, const View ciphertext, const Output secret) {
    Handle storage, key;
    require(open(reference, storage, key), CS_KEY_NOT_FOUND);
    decrypt(key, ciphertext, secret);
}
void remove(const Reference &reference) {
    Handle storage, key;
    if (!open(reference, storage, key))
        return;
    // The Platform Crypto Provider rejects NCRYPT_SILENT_FLAG for deletion.
    checked(NCryptDeleteKey(key.value, 0));
    key.value = 0;
}
} // namespace cryptseal::tpm
