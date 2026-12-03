#include <cryptseal/internal/backend.h>
#include <cryptseal/internal/signing_backend.h>

#include "bridge.h"


namespace cryptseal {

void random(Output output) {
    const auto result = cs_mac_random(output.data(), output.size());
    require(result == CS_OK, result);
}

void sha256(View input, Output digest) { cs_mac_sha256(input.data(), input.size(), digest.data()); }

void aead(bool encrypt, View key, View nonce, View aad, View input, Output output, Output tag) {
    const auto result = cs_mac_aead(encrypt, key.data(), nonce.data(), aad.data(), aad.size(), input.data(), input.size(),
                                    output.data(), tag.data());
    require(result == CS_OK, result);
}

void verify_signature(const uint32_t algorithm, const View public_key, const View message, const View signature) {
    const auto status = cs_mac_verify_signature(algorithm, public_key.data(), public_key.size(),
        message.data(), message.size(), signature.data(), signature.size());
    require(status == CS_OK, status);
}

} // namespace cryptseal
