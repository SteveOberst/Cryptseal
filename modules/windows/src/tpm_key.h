#pragma once

#include <cryptseal/internal/backend.h>
#include <string>

namespace cryptseal::tpm {
struct Reference {
    std::string name;
    Bytes public_key;
    bool silent_only = false;
};
// Preflight only: no key is created and no authentication UI is allowed.
void probe();
Reference create(View identifier);
Reference create_silent(View identifier);
void validate_reference(const Reference &reference);
bool exists(const Reference &reference);
void check(const Reference &reference);
void wrap(const Reference &reference, View secret, Output ciphertext);
void unwrap(const Reference &reference, View ciphertext, Output secret);
void remove(const Reference &reference);
} // namespace cryptseal::tpm
