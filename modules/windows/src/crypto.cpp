#include <cryptseal/internal/backend.h>
#include <cryptseal/internal/signing_backend.h>

#include <windows.h>
#include <bcrypt.h>
#include <wincrypt.h>

#include <string_view>

namespace cryptseal {
namespace {

DWORD length(const View bytes) { return static_cast<DWORD>(bytes.size()); }
PUCHAR writable(const View bytes) { return const_cast<PUCHAR>(bytes.data()); }

struct Algorithm {
    BCRYPT_ALG_HANDLE handle{};
    explicit Algorithm(const LPCWSTR name) {
        require(BCryptOpenAlgorithmProvider(&handle, name, nullptr, 0) == 0, CS_PLATFORM_ERROR);
    }
    ~Algorithm() { static_cast<void>(BCryptCloseAlgorithmProvider(handle, 0)); }
};

struct AesKey {
    BCRYPT_KEY_HANDLE handle{};
    ~AesKey() {
        if (handle != nullptr) static_cast<void>(BCryptDestroyKey(handle));
    }
};

} // namespace

void random(const Output output) {
    require(BCryptGenRandom(nullptr, output.data(), length(output), BCRYPT_USE_SYSTEM_PREFERRED_RNG) == 0,
            CS_PLATFORM_ERROR);
}

void sha256(const View input, const Output digest) {
    const Algorithm algorithm(BCRYPT_SHA256_ALGORITHM);
    require(BCryptHash(algorithm.handle, nullptr, 0, writable(input), length(input), digest.data(), length(digest)) == 0,
            CS_PLATFORM_ERROR);
}

void aead(const bool encrypt, const View key, const View nonce, const View aad, const View input,
          const Output output, const Output tag) {
    const Algorithm algorithm(BCRYPT_AES_ALGORITHM);
    require(BCryptSetProperty(algorithm.handle, BCRYPT_CHAINING_MODE,
        reinterpret_cast<PUCHAR>(const_cast<wchar_t*>(BCRYPT_CHAIN_MODE_GCM)), sizeof(BCRYPT_CHAIN_MODE_GCM), 0) == 0,
        CS_PLATFORM_ERROR);
    AesKey aes;
    require(BCryptGenerateSymmetricKey(algorithm.handle, &aes.handle, nullptr, 0, writable(key), length(key), 0) == 0,
            CS_PLATFORM_ERROR);
    BCRYPT_AUTHENTICATED_CIPHER_MODE_INFO info;
    BCRYPT_INIT_AUTH_MODE_INFO(info);
    info.pbNonce = writable(nonce);
    info.cbNonce = length(nonce);
    info.pbAuthData = writable(aad);
    info.cbAuthData = length(aad);
    info.pbTag = tag.data();
    info.cbTag = length(tag);
    Byte empty_input{}, empty_output{};
    ULONG written{};
    const auto cipher = encrypt ? BCryptEncrypt : BCryptDecrypt;
    const auto result = cipher(aes.handle, input.empty() ? &empty_input : writable(input), length(input),
        &info, nullptr, 0, output.empty() ? &empty_output : output.data(), length(output), &written, 0);
    constexpr auto authentication_tag_mismatch = static_cast<NTSTATUS>(0xC000A002u);
    require(result != authentication_tag_mismatch, CS_INVALID_CIPHERTEXT);
    require(result == 0 && written == length(output), CS_PLATFORM_ERROR);
}

void verify_signature(const uint32_t algorithm, const View public_key, const View message, const View signature) {
    require(!public_key.empty(), CS_INVALID_ARGUMENT);
    // CryptDecodeObjectEx can accept trailing bytes. Require one complete SPKI.
    require(public_key.size() >= 2 && public_key[0] == 0x30, CS_INVALID_ARGUMENT);
    size_t der_position = 2;
    size_t encoded_size = public_key[1];
    if (encoded_size >= 0x80) {
        const auto count = encoded_size & 0x7f;
        require(count > 0 && count <= 4 && der_position + count <= public_key.size(), CS_INVALID_ARGUMENT);
        encoded_size = 0;
        for (size_t index = 0; index < count; ++index)
            encoded_size = (encoded_size << 8) | public_key[der_position++];
    }
    require(encoded_size == public_key.size() - der_position, CS_INVALID_ARGUMENT);
    CERT_PUBLIC_KEY_INFO* info{};
    DWORD length{};
    require(CryptDecodeObjectEx(X509_ASN_ENCODING, X509_PUBLIC_KEY_INFO, public_key.data(),
        static_cast<DWORD>(public_key.size()), CRYPT_DECODE_ALLOC_FLAG, nullptr, &info, &length) != 0,
        CS_INVALID_ARGUMENT);
    struct Release { CERT_PUBLIC_KEY_INFO* value; ~Release() { LocalFree(value); } } release{info};
    require(info != nullptr && info->Algorithm.pszObjId != nullptr, CS_INVALID_ARGUMENT);
    AesKey key;
    require(CryptImportPublicKeyInfoEx2(X509_ASN_ENCODING, info, 0, nullptr, &key.handle) != 0, CS_INVALID_ARGUMENT);
    std::array<Byte, key_size> digest{};
    sha256(message, digest);
    BCRYPT_PKCS1_PADDING_INFO padding{BCRYPT_SHA256_ALGORITHM};
    Bytes raw;
    if (algorithm == CS_SIGNING_RSA_PKCS1_SHA256) {
        require(std::string_view(info->Algorithm.pszObjId) == szOID_RSA_RSA, CS_INVALID_ARGUMENT);
        raw.assign(signature.begin(), signature.end());
    } else {
        require(std::string_view(info->Algorithm.pszObjId) == szOID_ECC_PUBLIC_KEY, CS_INVALID_ARGUMENT);
        constexpr std::array<Byte, 10> p256_oid{0x06, 0x08, 0x2a, 0x86, 0x48, 0xce, 0x3d, 0x03, 0x01, 0x07};
        require(info->Algorithm.Parameters.cbData == p256_oid.size() &&
            std::equal(p256_oid.begin(), p256_oid.end(), info->Algorithm.Parameters.pbData), CS_INVALID_ARGUMENT);
        DWORD bits{}, written{};
        require(BCryptGetProperty(key.handle, BCRYPT_KEY_LENGTH, reinterpret_cast<PUCHAR>(&bits),
            sizeof(bits), &written, 0) == 0 && bits == 256, CS_INVALID_ARGUMENT);
        // CryptoKit/OpenSSL emit DER ECDSA; CNG consumes fixed-width r || s.
        size_t position = 0;
        const auto take = [&]() {
            require(position < signature.size(), CS_INVALID_SIGNATURE);
            return signature[position++];
        };
        require(take() == 0x30, CS_INVALID_SIGNATURE);
        const auto sequence_length = take();
        require(sequence_length < 0x80 && sequence_length == signature.size() - 2, CS_INVALID_SIGNATURE);
        raw.resize(64);
        for (size_t component = 0; component < 2; ++component) {
            require(take() == 0x02, CS_INVALID_SIGNATURE);
            const auto size = take();
            require(size != 0 && size <= 33 && position + size <= signature.size(), CS_INVALID_SIGNATURE);
            auto integer = signature.subspan(position, size);
            position += size;
            require((integer[0] & 0x80) == 0, CS_INVALID_SIGNATURE);
            if (integer.size() > 1 && integer[0] == 0) {
                require((integer[1] & 0x80) != 0, CS_INVALID_SIGNATURE);
                integer = integer.subspan(1);
            }
            require(integer.size() <= 32, CS_INVALID_SIGNATURE);
            std::ranges::copy(integer, raw.begin() + component * 32 + 32 - integer.size());
        }
        require(position == signature.size(), CS_INVALID_SIGNATURE);
    }
    const auto result = BCryptVerifySignature(key.handle,
        algorithm == CS_SIGNING_RSA_PKCS1_SHA256 ? &padding : nullptr, digest.data(), static_cast<ULONG>(digest.size()),
        raw.data(), static_cast<ULONG>(raw.size()), algorithm == CS_SIGNING_RSA_PKCS1_SHA256 ? BCRYPT_PAD_PKCS1 : 0);
    require(result == 0, CS_INVALID_SIGNATURE);
}

} // namespace cryptseal
