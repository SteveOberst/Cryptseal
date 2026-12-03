// Test-only software RSA keys. These references contain private material and MUST NOT ship.
#include <cryptseal/internal/signing_backend.h>
extern "C" uint32_t cryptseal_fixture_probe_status();
extern "C" uint32_t cryptseal_fixture_probe_detail();

#if defined(_WIN32)
#include <windows.h>
#include <bcrypt.h>
#include <wincrypt.h>
#elif defined(__APPLE__)
#include <CoreFoundation/CoreFoundation.h>
#include <Security/Security.h>
#else
#include <openssl/evp.h>
#include <openssl/x509.h>
#include <openssl/rsa.h>
#endif

namespace cryptseal {
namespace {
constexpr std::array<Byte, 5> marker{'F', 'I', 'X', 'S', 1};
View private_bytes(const View reference) {
    require(reference.size() > marker.size() && std::equal(marker.begin(), marker.end(), reference.begin()),
        CS_INVALID_REFERENCE);
    return reference.subspan(marker.size());
}
#if defined(_WIN32)
struct Algorithm {
    BCRYPT_ALG_HANDLE value{};
    Algorithm() { require(BCryptOpenAlgorithmProvider(&value, BCRYPT_RSA_ALGORITHM, nullptr, 0) == 0, CS_PLATFORM_ERROR); }
    ~Algorithm() { static_cast<void>(BCryptCloseAlgorithmProvider(value, 0)); }
};
struct Key {
    BCRYPT_KEY_HANDLE value{};
    ~Key() { if (value) static_cast<void>(BCryptDestroyKey(value)); }
};
void load(const View reference, const Algorithm& algorithm, Key& key) {
    const auto bytes = private_bytes(reference);
    require(BCryptImportKeyPair(algorithm.value, nullptr, BCRYPT_RSAFULLPRIVATE_BLOB, &key.value,
        const_cast<Byte*>(bytes.data()), static_cast<ULONG>(bytes.size()), 0) == 0, CS_INVALID_REFERENCE);
}
Bytes create(View, NativeCapabilities&) {
    Algorithm algorithm;
    Key key;
    require(BCryptGenerateKeyPair(algorithm.value, &key.value, 2048, 0) == 0 &&
        BCryptFinalizeKeyPair(key.value, 0) == 0, CS_PLATFORM_ERROR);
    ULONG size{};
    require(BCryptExportKey(key.value, nullptr, BCRYPT_RSAFULLPRIVATE_BLOB, nullptr, 0, &size, 0) == 0, CS_PLATFORM_ERROR);
    Bytes reference(marker.begin(), marker.end());
    reference.resize(marker.size() + size);
    require(BCryptExportKey(key.value, nullptr, BCRYPT_RSAFULLPRIVATE_BLOB, reference.data() + marker.size(),
        size, &size, 0) == 0, CS_PLATFORM_ERROR);
    return reference;
}
Bytes public_key(const View reference) {
    Algorithm algorithm;
    Key key;
    load(reference, algorithm, key);
    DWORD size{};
    require(CryptExportPublicKeyInfoFromBCryptKeyHandle(key.value, X509_ASN_ENCODING, nullptr, 0, nullptr,
        nullptr, &size) != 0, CS_PLATFORM_ERROR);
    Bytes info(size);
    auto* public_info = reinterpret_cast<CERT_PUBLIC_KEY_INFO*>(info.data());
    require(CryptExportPublicKeyInfoFromBCryptKeyHandle(key.value, X509_ASN_ENCODING, nullptr, 0, nullptr,
        public_info, &size) != 0, CS_PLATFORM_ERROR);
    require(CryptEncodeObjectEx(X509_ASN_ENCODING, X509_PUBLIC_KEY_INFO, public_info, 0, nullptr, nullptr, &size) != 0,
        CS_PLATFORM_ERROR);
    Bytes output(size);
    require(CryptEncodeObjectEx(X509_ASN_ENCODING, X509_PUBLIC_KEY_INFO, public_info, 0, nullptr, output.data(), &size) != 0,
        CS_PLATFORM_ERROR);
    output.resize(size);
    return output;
}
Bytes sign(const View reference, const View message) {
    Algorithm algorithm;
    Key key;
    load(reference, algorithm, key);
    std::array<Byte, 32> digest{};
    sha256(message, digest);
    BCRYPT_PKCS1_PADDING_INFO padding{BCRYPT_SHA256_ALGORITHM};
    ULONG written{};
    Bytes output(256);
    require(BCryptSignHash(key.value, &padding, digest.data(), static_cast<ULONG>(digest.size()), output.data(), static_cast<ULONG>(output.size()),
        &written, BCRYPT_PAD_PKCS1) == 0, CS_PLATFORM_ERROR);
    output.resize(written);
    return output;
}
#elif defined(__APPLE__)
template <typename T> struct AppleObject {
    T value = nullptr;
    explicit AppleObject(T object = nullptr) : value(object) {}
    AppleObject(const AppleObject&) = delete;
    ~AppleObject() { if (value != nullptr) CFRelease(value); }
};
using Key = AppleObject<SecKeyRef>;
using Data = AppleObject<CFDataRef>;
using Dictionary = AppleObject<CFDictionaryRef>;

Bytes external(const SecKeyRef key) {
    AppleObject<CFErrorRef> error;
    const Data data(SecKeyCopyExternalRepresentation(key, &error.value));
    require(data.value != nullptr, CS_PLATFORM_ERROR);
    const auto* const begin = CFDataGetBytePtr(data.value);
    return {begin, begin + CFDataGetLength(data.value)};
}
Key load(const View reference) {
    const auto bytes = private_bytes(reference);
    const Data data(CFDataCreate(nullptr, bytes.data(), static_cast<CFIndex>(bytes.size())));
    require(data.value != nullptr, CS_OUT_OF_MEMORY);
    const void* keys[]{kSecAttrKeyType, kSecAttrKeyClass};
    const void* values[]{kSecAttrKeyTypeRSA, kSecAttrKeyClassPrivate};
    const Dictionary attributes(CFDictionaryCreate(nullptr, keys, values, 2,
        &kCFTypeDictionaryKeyCallBacks, &kCFTypeDictionaryValueCallBacks));
    require(attributes.value != nullptr, CS_OUT_OF_MEMORY);
    AppleObject<CFErrorRef> error;
    const auto key = SecKeyCreateWithData(data.value, attributes.value, &error.value);
    require(key != nullptr, CS_INVALID_REFERENCE);
    return Key(key);
}
Bytes create(View, NativeCapabilities&) {
    const int bits = 2048;
    const AppleObject<CFNumberRef> size(CFNumberCreate(nullptr, kCFNumberIntType, &bits));
    require(size.value != nullptr, CS_OUT_OF_MEMORY);
    const void* keys[]{kSecAttrKeyType, kSecAttrKeySizeInBits, kSecAttrIsPermanent};
    const void* values[]{kSecAttrKeyTypeRSA, size.value, kCFBooleanFalse};
    const Dictionary attributes(CFDictionaryCreate(nullptr, keys, values, 3,
        &kCFTypeDictionaryKeyCallBacks, &kCFTypeDictionaryValueCallBacks));
    require(attributes.value != nullptr, CS_OUT_OF_MEMORY);
    AppleObject<CFErrorRef> error;
    const Key key(SecKeyCreateRandomKey(attributes.value, &error.value));
    require(key.value != nullptr, CS_PLATFORM_ERROR);
    const auto raw = external(key.value); // Test-only private PKCS#1 DER, never a native reference.
    Bytes reference(marker.begin(), marker.end());
    reference.insert(reference.end(), raw.begin(), raw.end());
    return reference;
}
Bytes der(const Byte tag, const View value) {
    require(value.size() <= UINT16_MAX, CS_LIMIT_EXCEEDED);
    Bytes output{tag};
    if (value.size() < 128) output.push_back(static_cast<Byte>(value.size()));
    else if (value.size() <= UINT8_MAX) {
        output.push_back(0x81);
        output.push_back(static_cast<Byte>(value.size()));
    } else {
        output.push_back(0x82);
        output.push_back(static_cast<Byte>(value.size() >> 8));
        output.push_back(static_cast<Byte>(value.size()));
    }
    output.insert(output.end(), value.begin(), value.end());
    return output;
}
Bytes public_key(const View reference) {
    const auto key = load(reference);
    const Key public_part(SecKeyCopyPublicKey(key.value));
    require(public_part.value != nullptr, CS_PLATFORM_ERROR);
    const auto pkcs1 = external(public_part.value);
    constexpr std::array<Byte, 15> rsa_identifier{
        0x30, 0x0d, 0x06, 0x09, 0x2a, 0x86, 0x48, 0x86,
        0xf7, 0x0d, 0x01, 0x01, 0x01, 0x05, 0x00};
    Bytes bits{0};
    bits.insert(bits.end(), pkcs1.begin(), pkcs1.end());
    const auto encoded_bits = der(0x03, bits);
    Bytes spki(rsa_identifier.begin(), rsa_identifier.end());
    spki.insert(spki.end(), encoded_bits.begin(), encoded_bits.end());
    return der(0x30, spki);
}
Bytes sign(const View reference, const View message) {
    const auto key = load(reference);
    const Data input(CFDataCreate(nullptr, message.data(), static_cast<CFIndex>(message.size())));
    require(input.value != nullptr, CS_OUT_OF_MEMORY);
    AppleObject<CFErrorRef> error;
    const Data signature(SecKeyCreateSignature(key.value,
        kSecKeyAlgorithmRSASignatureMessagePKCS1v15SHA256, input.value, &error.value));
    require(signature.value != nullptr, CS_PLATFORM_ERROR);
    const auto* const begin = CFDataGetBytePtr(signature.value);
    return {begin, begin + CFDataGetLength(signature.value)};
}
#else
using Key = std::unique_ptr<EVP_PKEY, decltype(&EVP_PKEY_free)>;
Key load(const View reference) {
    const auto bytes = private_bytes(reference);
    const auto* cursor = bytes.data();
    Key key(d2i_AutoPrivateKey(nullptr, &cursor, static_cast<long>(bytes.size())), EVP_PKEY_free);
    require(key != nullptr && cursor == bytes.data() + bytes.size(), CS_INVALID_REFERENCE);
    return key;
}
Bytes create(View, NativeCapabilities&) {
    Key key(EVP_RSA_gen(2048), EVP_PKEY_free);
    require(key != nullptr, CS_PLATFORM_ERROR);
    const auto size = i2d_PrivateKey(key.get(), nullptr);
    require(size > 0, CS_PLATFORM_ERROR);
    Bytes reference(marker.begin(), marker.end());
    reference.resize(marker.size() + static_cast<size_t>(size));
    auto* cursor = reference.data() + marker.size();
    require(i2d_PrivateKey(key.get(), &cursor) == size, CS_PLATFORM_ERROR);
    return reference;
}
Bytes public_key(const View reference) {
    const auto key = load(reference);
    const auto size = i2d_PUBKEY(key.get(), nullptr);
    require(size > 0, CS_PLATFORM_ERROR);
    Bytes output(size);
    auto* cursor = output.data();
    require(i2d_PUBKEY(key.get(), &cursor) == size, CS_PLATFORM_ERROR);
    return output;
}
Bytes sign(const View reference, const View message) {
    const auto key = load(reference);
    const std::unique_ptr<EVP_MD_CTX, decltype(&EVP_MD_CTX_free)> context(EVP_MD_CTX_new(), EVP_MD_CTX_free);
    require(context != nullptr, CS_OUT_OF_MEMORY);
    require(EVP_DigestSignInit(context.get(), nullptr, EVP_sha256(), nullptr, key.get()) == 1, CS_PLATFORM_ERROR);
    size_t written = 256;
    Bytes output(written);
    const Byte empty{};
    require(EVP_DigestSign(context.get(), output.data(), &written, message.empty() ? &empty : message.data(),
        message.size()) == 1, CS_PLATFORM_ERROR);
    output.resize(written);
    return output;
}
#endif
}
const SigningPlatform signing_platform{
    .backend = CS_BACKEND_WINDOWS_HELLO,
    .algorithm = CS_SIGNING_RSA_PKCS1_SHA256,
    .probe = [] { return NativeCapabilities{.backend = CS_BACKEND_WINDOWS_HELLO,
        .availability = static_cast<uint32_t>(cryptseal_fixture_probe_status() ? CS_AVAILABILITY_UNAVAILABLE : CS_AVAILABILITY_CANDIDATE),
        .reason = cryptseal_fixture_probe_status(), .enforced = CS_PERSISTENT_KEYS,
        .reported = 0, .unavailable = all_capabilities & ~CS_PERSISTENT_KEYS,
        .native_detail = cryptseal_fixture_probe_detail()}; },
    .create = create,
    .open = [](const View reference, NativeCapabilities&) { (void)public_key(reference); },
    .public_key = public_key,
    .sign = sign,
    .delete_key = [](View) { throw Error{CS_UNSUPPORTED}; },
};
}
