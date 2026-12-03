#include <cryptseal/abi/signing.h>
#include "signature_vectors.h"

#include <cstdio>
#include <cstdlib>
#include <string_view>
#include <vector>

#define CHECK(condition) do { if (!(condition)) { std::fprintf(stderr, "line %d: %s\n", __LINE__, #condition); std::abort(); } } while (false)

namespace {
using Bytes = std::vector<uint8_t>;
Bytes decode(const std::string_view hex) {
    CHECK(hex.size() % 2 == 0);
    const auto digit = [](const char value) -> uint8_t {
        return static_cast<uint8_t>(value <= '9' ? value - '0' : value - 'a' + 10);
    };
    Bytes result;
    for (size_t index = 0; index < hex.size(); index += 2)
        result.push_back(static_cast<uint8_t>((digit(hex[index]) << 4) | digit(hex[index + 1])));
    return result;
}
void check_vector(const uint32_t algorithm, const std::string_view public_hex, const std::string_view signature_hex) {
    const auto public_key = decode(public_hex);
    auto signature = decode(signature_hex);
    auto message = decode(signature_vectors::message);
    CHECK(cs_signing_public_key_validate(algorithm, public_key.data(), public_key.size()) == CS_OK);
    const auto other = algorithm == CS_SIGNING_RSA_PKCS1_SHA256
        ? CS_SIGNING_ECDSA_P256_SHA256 : CS_SIGNING_RSA_PKCS1_SHA256;
    CHECK(cs_signing_public_key_validate(other, public_key.data(), public_key.size()) == CS_INVALID_ARGUMENT);
    CHECK(cs_signing_public_key_validate(algorithm, nullptr, 0) == CS_INVALID_ARGUMENT);
    CHECK(cs_signing_public_key_validate(algorithm, public_key.data(), public_key.size() - 1) == CS_INVALID_ARGUMENT);
    auto trailing = public_key;
    trailing.push_back(0);
    CHECK(cs_signing_public_key_validate(algorithm, trailing.data(), trailing.size()) == CS_INVALID_ARGUMENT);
    const auto verify = [&] {
        return cs_verify(algorithm, public_key.data(), public_key.size(), message.data(), message.size(),
            signature.data(), signature.size());
    };
    CHECK(verify() == CS_OK);
    message[0] ^= 1;
    CHECK(verify() == CS_INVALID_SIGNATURE);
    message[0] ^= 1;
    signature.back() ^= 1;
    CHECK(verify() == CS_INVALID_SIGNATURE);
    signature.pop_back();
    CHECK(verify() == CS_INVALID_SIGNATURE);
    CHECK(cs_verify(algorithm, nullptr, 1, nullptr, 0, nullptr, 0) == CS_INVALID_ARGUMENT);
    CHECK(cs_verify(algorithm, public_key.data(), CS_MAX_PUBLIC_KEY + 1, nullptr, 0, nullptr, 0) == CS_LIMIT_EXCEEDED);
}
}

int main() {
    check_vector(CS_SIGNING_RSA_PKCS1_SHA256, signature_vectors::rsa_public_key, signature_vectors::rsa_signature);
    check_vector(CS_SIGNING_ECDSA_P256_SHA256, signature_vectors::ec_public_key, signature_vectors::ec_signature);
    CHECK(cs_verify(CS_SIGNING_NONE, nullptr, 0, nullptr, 0, nullptr, 0) == CS_UNSUPPORTED);
    std::puts("OpenSSL RSA and P-256 interoperability vectors passed");
}
