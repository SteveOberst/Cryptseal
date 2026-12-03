#pragma once

#include <cryptseal/internal/backend.h>

namespace cryptseal::hello {
std::shared_ptr<void> session();
NativeCapabilities probe();
Bytes create(View label, NativeCapabilities& report);
Bytes create_storage(View label, View identifier = {});
void validate_storage(View reference);
void validate_storage_tpm(View reference, View identifier);
bool exists_storage(View reference);
void derive_storage_tpm(View reference, View reference_digest, View salt, Output key);
void open(View reference_bytes, NativeCapabilities& report);
void derive(View reference_bytes, View salt, Output key);
void remove(View reference_bytes);
cs_status gate(View reference_bytes, uint32_t* detail = nullptr);
struct AttestationEvidence { uint32_t status, statement_bytes, chain_bytes; };
AttestationEvidence attestation(View reference_bytes);
Bytes create_signing(View label, NativeCapabilities& report);
void open_signing(View reference, NativeCapabilities& report);
Bytes signing_public_key(View reference);
Bytes sign_message(View reference, View message);
void remove_signing(View reference);
}
