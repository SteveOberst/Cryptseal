#include "abi_support.h"
#include "storage.h"
#include "policy.h"
#include <cryptseal/internal/fido_backend.h>
#include <cryptseal/internal/operation.h>
using namespace cryptseal;
using namespace cryptseal::abi;
struct cs_key {
    StorageKey value;
};
namespace {
const StorageKey &state(const cs_key *key) {
    require(key != nullptr, CS_INVALID_ARGUMENT);
    return key->value;
}
} // namespace
cs_status cs_probe(cs_capabilities *out) {
    return cs_probe_for_policy(0, out);
}

cs_status cs_probe_for_policy(const uint32_t required, cs_capabilities *out) {
    return boundary([&] {
        clear(out);
        *out = StorageKey::probe_for_policy(required);
    });
}

cs_status cs_fido_devices(cs_buffer *out) {
    return boundary([&] {
        clear(out);
        const auto paths = fido::devices();
        require(paths.size() <= CS_MAX_DEVICE_LIST, CS_LIMIT_EXCEEDED);
        output(paths, out);
    });
}

cs_status cs_fido_probe(const char *path, cs_capabilities *out) {
    return cs_fido_probe_for_policy(path, 0, out);
}
cs_status cs_fido_probe_for_policy(const char *path, const uint32_t required, cs_capabilities *out) {
    return boundary([&] {
        clear(out);
        validate_requirements(required);
        *out = preflight(fido::probe(device_path(path)), required);
    });
}

cs_status cs_fido_create(const char *path, const uint8_t *label, const size_t label_size,
                         const uint8_t *pin, const size_t pin_size, const uint32_t required,
                         cs_key **out) {
    return boundary([&] {
        clear(out);
        *out = new cs_key{StorageKey::create_fido(device_path(path),
                                                  input(label, label_size, CS_MAX_LABEL),
                                                  input(pin, pin_size, CS_MAX_PIN), required)};
    });
}

cs_status cs_fido_open(const char *path, const uint8_t *reference, const size_t size,
                       const uint32_t required, cs_key **out) {
    return boundary([&] {
        clear(out);
        *out = new cs_key{StorageKey::open_fido(
            device_path(path), input(reference, size, CS_MAX_REFERENCE), required)};
    });
}

cs_status cs_key_create(const uint32_t required, cs_key **out) {
    return cs_key_create_named(nullptr, 0, required, out);
}
cs_status cs_key_create_named(const uint8_t *label, const size_t size, const uint32_t required,
                              cs_key **out) {
    return boundary([&] {
        clear(out);
        *out = new cs_key{StorageKey::create(input(label, size, CS_MAX_LABEL), required)};
    });
}
cs_status cs_key_create_with_options(const uint8_t *label, const size_t size, const uint32_t required,
                                     cs_operation *operation, cs_key **out) {
    return boundary([&] {
        clear(out);
        const auto request = start(operation);
        const OperationScope scope(&request);
        checkpoint();
        *out = new cs_key{StorageKey::create(input(label, size, CS_MAX_LABEL), required)};
    });
}

cs_status cs_key_open(const uint8_t *reference, const size_t size, const uint32_t required,
                      cs_key **out) {
    return boundary([&] {
        clear(out);
        *out = new cs_key{StorageKey::open(input(reference, size, CS_MAX_REFERENCE), required)};
    });
}

cs_status cs_key_capabilities(const cs_key *key, cs_capabilities *out) {
    return boundary([&] {
        clear(out);
        *out = state(key).capabilities;
    });
}

cs_status cs_key_reference(const cs_key *key, cs_buffer *out) {
    return boundary([&] {
        clear(out);
        output(state(key).reference, out);
    });
}

cs_status cs_protect(const cs_key *key, const uint8_t *data, const size_t size, const uint8_t *aad,
                     const size_t aad_size, cs_buffer *out) {
    return cs_protect_with_pin(key, data, size, aad, aad_size, nullptr, 0, out);
}
cs_status cs_protect_with_pin(const cs_key *key, const uint8_t *data, const size_t size,
                              const uint8_t *aad, const size_t aad_size, const uint8_t *pin,
                              const size_t pin_size, cs_buffer *out) {
    return boundary([&] {
        clear(out);
        state(key)
            .protect(input(data, size, CS_MAX_PAYLOAD), input(aad, aad_size, CS_MAX_AAD),
                     input(pin, pin_size, CS_MAX_PIN))
            .release(out);
    });
}

cs_status cs_unprotect(const cs_key *key, const uint8_t *data, const size_t size,
                       const uint8_t *aad, const size_t aad_size, cs_buffer *out) {
    return cs_unprotect_with_pin(key, data, size, aad, aad_size, nullptr, 0, out);
}
cs_status cs_unprotect_with_pin(const cs_key *key, const uint8_t *data, const size_t size,
                                const uint8_t *aad, const size_t aad_size, const uint8_t *pin,
                                const size_t pin_size, cs_buffer *out) {
    return boundary([&] {
        clear(out);
        state(key)
            .unprotect(input(data, size, CS_MAX_CIPHERTEXT), input(aad, aad_size, CS_MAX_AAD),
                       input(pin, pin_size, CS_MAX_PIN))
            .release(out);
    });
}

namespace {
cs_status transform(const cs_key *key, const uint8_t *data, const size_t size, const uint8_t *aad,
                    const size_t aad_size, cs_operation *operation, cs_buffer *out, bool protect) {
    return boundary([&] {
        clear(out);
        const auto& storage = state(key);
        require(!storage.external(), CS_UNSUPPORTED);
        const auto request = start(operation);
        const OperationScope scope(&request);
        checkpoint();
        const auto payload = input(data, size, protect ? CS_MAX_PAYLOAD : CS_MAX_CIPHERTEXT);
        const auto context = input(aad, aad_size, CS_MAX_AAD);
        auto result = protect ? storage.protect(payload, context, {})
                              : storage.unprotect(payload, context, {});
        checkpoint();
        result.release(out);
    });
}
}

cs_status cs_protect_with_options(const cs_key *key, const uint8_t *data, const size_t size,
                                 const uint8_t *aad, const size_t aad_size,
                                 cs_operation *operation, cs_buffer *out) {
    return transform(key, data, size, aad, aad_size, operation, out, true);
}

cs_status cs_unprotect_with_options(const cs_key *key, const uint8_t *data, const size_t size,
                                   const uint8_t *aad, const size_t aad_size,
                                   cs_operation *operation, cs_buffer *out) {
    return transform(key, data, size, aad, aad_size, operation, out, false);
}

cs_status cs_key_check_gate(const cs_key *key) {
    return boundary([&] { state(key).check_gate(); });
}

cs_status cs_key_delete(const cs_key *key) {
    return boundary([&] { state(key).delete_credential(); });
}

cs_status cs_key_delete_reference(const uint8_t *reference, const size_t size) {
    return boundary([&] { StorageKey::delete_reference(input(reference, size, CS_MAX_REFERENCE)); });
}

void cs_key_close(cs_key *key) { delete key; }
