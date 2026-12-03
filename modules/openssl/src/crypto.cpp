#include <cryptseal/internal/backend.h>
#include <cryptseal/internal/signing_backend.h>

#include <openssl/crypto.h>
#include <openssl/evp.h>
#include <openssl/rand.h>
#include <openssl/x509.h>
#include <openssl/core_names.h>
#include <openssl/rsa.h>

#include <memory>
#include <string_view>

namespace cryptseal {
namespace {

template <typename T, void (*Free)(T*)>
using Handle = std::unique_ptr<T, decltype(Free)>;

using Cipher = Handle<EVP_CIPHER, EVP_CIPHER_free>;
using CipherContext = Handle<EVP_CIPHER_CTX, EVP_CIPHER_CTX_free>;
using Digest = Handle<EVP_MD, EVP_MD_free>;
using DigestContext = Handle<EVP_MD_CTX, EVP_MD_CTX_free>;

const Byte* readable(View bytes, Byte& empty) noexcept {
    return bytes.empty() ? &empty : bytes.data();
}

Byte* writable(Output bytes, Byte& empty) noexcept {
    return bytes.empty() ? &empty : bytes.data();
}

} // namespace

void random(Output output) {
    if (output.empty()) return;
    require(RAND_bytes_ex(nullptr, output.data(), output.size(), 0) == 1, CS_PLATFORM_ERROR);
}

void sha256(View input, Output digest) {
    Digest algorithm(EVP_MD_fetch(nullptr, "SHA256", nullptr), EVP_MD_free);
    require(static_cast<bool>(algorithm), CS_PLATFORM_ERROR);
    DigestContext context(EVP_MD_CTX_new(), EVP_MD_CTX_free);
    require(static_cast<bool>(context), CS_PLATFORM_ERROR);
    require(EVP_DigestInit_ex2(context.get(), algorithm.get(), nullptr) == 1, CS_PLATFORM_ERROR);

    Byte empty{};
    if (!input.empty())
        require(EVP_DigestUpdate(context.get(), readable(input, empty), input.size()) == 1, CS_PLATFORM_ERROR);

    unsigned int written{};
    require(EVP_DigestFinal_ex(context.get(), digest.data(), &written) == 1 && written == digest.size(),
            CS_PLATFORM_ERROR);
}

void aead(bool encrypt, View key, View nonce, View aad, View input, Output output, Output tag) {
    Cipher cipher(EVP_CIPHER_fetch(nullptr, "AES-256-GCM", nullptr), EVP_CIPHER_free);
    require(static_cast<bool>(cipher), CS_PLATFORM_ERROR);
    CipherContext context(EVP_CIPHER_CTX_new(), EVP_CIPHER_CTX_free);
    require(static_cast<bool>(context), CS_PLATFORM_ERROR);

    require(EVP_CipherInit_ex2(context.get(), cipher.get(), nullptr, nullptr, encrypt ? 1 : 0, nullptr) == 1,
            CS_PLATFORM_ERROR);
    require(EVP_CIPHER_CTX_ctrl(context.get(), EVP_CTRL_AEAD_SET_IVLEN, static_cast<int>(nonce.size()), nullptr) == 1,
            CS_PLATFORM_ERROR);

    Byte empty{};
    const Byte* key_data = readable(key, empty);
    const Byte* nonce_data = readable(nonce, empty);
    require(EVP_CipherInit_ex2(context.get(), nullptr, key_data, nonce_data, -1, nullptr) == 1, CS_PLATFORM_ERROR);

    int written{};
    if (!aad.empty())
        require(EVP_CipherUpdate(context.get(), nullptr, &written, readable(aad, empty), static_cast<int>(aad.size())) == 1,
                CS_PLATFORM_ERROR);

    int produced{};
    if (!input.empty())
        require(EVP_CipherUpdate(context.get(), writable(output, empty), &produced, readable(input, empty),
                                 static_cast<int>(input.size())) == 1,
                CS_PLATFORM_ERROR);

    if (!encrypt)
        require(EVP_CIPHER_CTX_ctrl(context.get(), EVP_CTRL_AEAD_SET_TAG, static_cast<int>(tag.size()), tag.data()) == 1,
                CS_PLATFORM_ERROR);

    int final_bytes{};
    const int final_result = EVP_CipherFinal_ex(context.get(), writable(output, empty) + produced, &final_bytes);
    if (!encrypt && final_result != 1) require(false, CS_INVALID_CIPHERTEXT);
    require(final_result == 1, CS_PLATFORM_ERROR);
    require(static_cast<size_t>(produced + final_bytes) == output.size(), CS_PLATFORM_ERROR);

    if (encrypt)
        require(EVP_CIPHER_CTX_ctrl(context.get(), EVP_CTRL_AEAD_GET_TAG, static_cast<int>(tag.size()), tag.data()) == 1,
                CS_PLATFORM_ERROR);
}

void verify_signature(const uint32_t algorithm, const View public_key, const View message, const View signature) {
    require(!public_key.empty(), CS_INVALID_ARGUMENT);
    const auto* cursor = public_key.data();
    using PublicKey = Handle<EVP_PKEY, EVP_PKEY_free>;
    PublicKey key(d2i_PUBKEY(nullptr, &cursor, static_cast<long>(public_key.size())), EVP_PKEY_free);
    require(key != nullptr && cursor == public_key.data() + public_key.size(), CS_INVALID_ARGUMENT);
    if (algorithm == CS_SIGNING_RSA_PKCS1_SHA256) {
        require(EVP_PKEY_is_a(key.get(), "RSA") == 1, CS_INVALID_ARGUMENT);
    } else {
        char group[80]{};
        size_t written{};
        require(EVP_PKEY_is_a(key.get(), "EC") == 1 &&
            EVP_PKEY_get_utf8_string_param(key.get(), OSSL_PKEY_PARAM_GROUP_NAME, group, sizeof(group), &written) == 1 &&
            std::string_view(group) == "prime256v1", CS_INVALID_ARGUMENT);
    }
    require(!signature.empty(), CS_INVALID_SIGNATURE);
    DigestContext context(EVP_MD_CTX_new(), EVP_MD_CTX_free);
    require(context != nullptr, CS_OUT_OF_MEMORY);
    EVP_PKEY_CTX* operation{};
    require(EVP_DigestVerifyInit(context.get(), &operation, EVP_sha256(), nullptr, key.get()) == 1, CS_PLATFORM_ERROR);
    if (algorithm == CS_SIGNING_RSA_PKCS1_SHA256)
        require(EVP_PKEY_CTX_set_rsa_padding(operation, RSA_PKCS1_PADDING) == 1, CS_PLATFORM_ERROR);
    Byte empty{};
    require(EVP_DigestVerify(context.get(), signature.data(), signature.size(), readable(message, empty), message.size()) == 1,
            CS_INVALID_SIGNATURE);
}

} // namespace cryptseal
