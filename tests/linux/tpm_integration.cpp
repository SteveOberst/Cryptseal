#include "storage_tpm.h"

#include <array>
#include <cstdlib>
#include <iostream>

using namespace cryptseal;

int main() {
    try {
        const auto& backend = silent_storage_platform();
        auto report = backend.probe();
        require(report.availability == CS_AVAILABILITY_CANDIDATE, report.reason);
        const std::array<Byte, 5> label{'t', 'e', 's', 't', '1'};
        const auto reference = backend.create(label, report);
        require(reference.size() <= CS_MAX_REFERENCE, CS_LIMIT_EXCEEDED);
        require((report.enforced & (CS_HARDWARE_BACKED | CS_DEVICE_BOUND |
            CS_NON_EXPORTABLE_KEY | CS_SILENT_OPERATIONS)) ==
            (CS_HARDWARE_BACKED | CS_DEVICE_BOUND | CS_NON_EXPORTABLE_KEY |
             CS_SILENT_OPERATIONS), CS_SECURITY_POLICY);
        backend.open(reference, report);
        Secret<key_size> key, recovered;
        std::array<Byte, 256> capsule{};
        random(key.bytes);
        backend.protect_key(reference, capsule, key.bytes);
        const auto valid_capsule = capsule;
        backend.unprotect_key(reference, capsule, recovered.bytes);
        require(key.bytes == recovered.bytes, CS_SECURITY_POLICY);

        capsule[0] ^= 0x80;
        bool rejected = false;
        try { backend.unprotect_key(reference, capsule, recovered.bytes); }
        catch (const Error&) { rejected = true; }
        require(rejected, CS_SECURITY_POLICY);

        auto foreign = reference;
        foreign.back() ^= 1;
        rejected = false;
        try { backend.open(foreign, report); }
        catch (const Error&) { rejected = true; }
        require(rejected, CS_SECURITY_POLICY);

        backend.delete_key(reference);
        // The reference contains no separately revocable TPM object. Copies
        // continue to work after this validation-only delete operation.
        backend.unprotect_key(reference, valid_capsule, recovered.bytes);
        require(key.bytes == recovered.bytes, CS_SECURITY_POLICY);
        std::cout << "Linux TPM simulator round-trip passed; delete does not revoke copied references\n";
        return EXIT_SUCCESS;
    } catch (const Error& error) {
        std::cerr << "Linux TPM simulator integration failed: status=" << error.status
                  << " native=" << error.native_detail << '\n';
    } catch (...) {
        std::cerr << "Linux TPM simulator integration failed\n";
    }
    return EXIT_FAILURE;
}
