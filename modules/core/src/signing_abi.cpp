#include "abi_support.h"
#include "signing.h"
#include <cryptseal/internal/operation.h>
using namespace cryptseal;
using namespace cryptseal::abi;
struct cs_signing_key {
    SigningKeyState value;
};
namespace {
const SigningKeyState &state(const cs_signing_key *key) {
    require(key != nullptr, CS_INVALID_ARGUMENT);
    return key->value;
}
} // namespace
cs_status cs_signing_probe(cs_capabilities *out) {
    return cs_signing_probe_for_policy(0, out);
}
cs_status cs_signing_probe_for_policy(const uint32_t required, cs_capabilities *out) {
    return boundary([&] {
        clear(out);
        *out = SigningKeyState::probe_for_policy(required);
    });
}

cs_status cs_signing_key_create(const uint8_t *label, const size_t size, const uint32_t required,
                                cs_signing_key **out) {
    return boundary([&] {
        clear(out);
        *out =
            new cs_signing_key{SigningKeyState::create(input(label, size, CS_MAX_LABEL), required)};
    });
}
cs_status cs_signing_key_create_with_options(const uint8_t *label, const size_t size,
                                             const uint32_t required, cs_operation *operation,
                                             cs_signing_key **out) {
    return boundary([&] {
        clear(out);
        const auto request = start(operation);
        const OperationScope scope(&request);
        checkpoint();
        *out = new cs_signing_key{SigningKeyState::create(input(label, size, CS_MAX_LABEL), required)};
    });
}

cs_status cs_signing_key_open(const uint8_t *reference, const size_t size, const uint32_t required,
                              cs_signing_key **out) {
    return boundary([&] {
        clear(out);
        *out = new cs_signing_key{
            SigningKeyState::open(input(reference, size, CS_MAX_REFERENCE), required)};
    });
}

cs_status cs_signing_key_capabilities(const cs_signing_key *key, cs_capabilities *out) {
    return boundary([&] {
        clear(out);
        *out = state(key).capabilities;
    });
}

cs_status cs_signing_key_algorithm(const cs_signing_key *key, uint32_t *out) {
    return boundary([&] {
        clear(out);
        *out = state(key).algorithm;
    });
}

cs_status cs_signing_key_reference(const cs_signing_key *key, cs_buffer *out) {
    return boundary([&] {
        clear(out);
        output(state(key).reference, out);
    });
}

cs_status cs_signing_public_key(const cs_signing_key *key, cs_buffer *out) {
    return boundary([&] {
        clear(out);
        output(state(key).public_key(), out);
    });
}
cs_status cs_signing_public_key_validate(const uint32_t algorithm, const uint8_t *public_key,
                                         const size_t size) {
    return boundary([&] {
        require(algorithm == CS_SIGNING_RSA_PKCS1_SHA256 || algorithm == CS_SIGNING_ECDSA_P256_SHA256,
                CS_UNSUPPORTED);
        // All crypto adapters import and type-check the public key before checking
        // signatures. A valid key must reject this empty signature.
        try {
            verify_signature(algorithm, input(public_key, size, CS_MAX_PUBLIC_KEY), {}, {});
        } catch (const Error& error) {
            if (error.status == CS_INVALID_SIGNATURE) return;
            throw;
        }
        throw Error{CS_PLATFORM_ERROR};
    });
}

cs_status cs_sign(const cs_signing_key *key, const uint8_t *data, const size_t size,
                  cs_buffer *out) {
    return boundary([&] {
        clear(out);
        output(state(key).sign(input(data, size, CS_MAX_PAYLOAD)), out);
    });
}
cs_status cs_sign_with_options(const cs_signing_key *key, const uint8_t *data, const size_t size,
                              cs_operation *operation, cs_buffer *out) {
    return boundary([&] {
        clear(out);
        const auto request = start(operation);
        const OperationScope scope(&request);
        checkpoint();
        const auto signature = state(key).sign(input(data, size, CS_MAX_PAYLOAD));
        checkpoint();
        output(signature, out);
    });
}

cs_status cs_verify(const uint32_t algorithm, const uint8_t *public_key,
                    const size_t public_key_size, const uint8_t *data, const size_t size,
                    const uint8_t *signature, const size_t signature_size) {
    return boundary([&] {
        require(algorithm == CS_SIGNING_RSA_PKCS1_SHA256 ||
                    algorithm == CS_SIGNING_ECDSA_P256_SHA256,
                CS_UNSUPPORTED);
        verify_signature(algorithm, input(public_key, public_key_size, CS_MAX_PUBLIC_KEY),
                         input(data, size, CS_MAX_PAYLOAD),
                         input(signature, signature_size, CS_MAX_SIGNATURE));
    });
}

cs_status cs_signing_key_delete(const cs_signing_key *key) {
    return boundary([&] { state(key).delete_credential(); });
}
cs_status cs_signing_key_delete_reference(const uint8_t *reference, const size_t size) {
    return boundary([&] { SigningKeyState::delete_reference(input(reference, size, CS_MAX_REFERENCE)); });
}

void cs_signing_key_close(cs_signing_key *key) { delete key; }
