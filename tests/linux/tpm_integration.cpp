#include "storage_tpm.h"

#include <array>
#include <cstdlib>
#include <fstream>
#include <iostream>
#include <iterator>
#include <string_view>

using namespace cryptseal;

int identity_mode(const int argc, char** argv) {
    if (argc != 3 || (std::string_view(argv[1]) != "first" &&
                      std::string_view(argv[1]) != "foreign"))
        return -1;
    try {
        const auto& backend = silent_storage_platform();
        auto report = backend.probe();
        require(report.availability == CS_AVAILABILITY_CANDIDATE, report.reason);
        if (std::string_view(argv[1]) == "first") {
            const std::array<Byte, 5> label{'f', 'i', 'r', 's', 't'};
            const auto reference = backend.create(label, report);
            std::ofstream output(argv[2], std::ios::binary | std::ios::trunc);
            require(output.good(), CS_PLATFORM_ERROR);
            output.write(reinterpret_cast<const char*>(reference.data()),
                         static_cast<std::streamsize>(reference.size()));
            require(output.good(), CS_PLATFORM_ERROR);
            return EXIT_SUCCESS;
        }

        std::ifstream input(argv[2], std::ios::binary);
        require(input.good(), CS_PLATFORM_ERROR);
        Bytes reference((std::istreambuf_iterator<char>(input)), std::istreambuf_iterator<char>());
        bool rejected = false;
        try { backend.open(reference, report); }
        catch (const Error& error) { rejected = error.status == CS_WRONG_KEY; }
        require(rejected, CS_SECURITY_POLICY);
        return EXIT_SUCCESS;
    } catch (const Error& error) {
        std::cerr << "Linux TPM identity integration failed: status=" << error.status
                  << " native=" << error.native_detail << '\n';
        return EXIT_FAILURE;
    }
}

int main(const int argc, char** argv) {
    if (argc != 1) {
        const auto result = identity_mode(argc, argv);
        return result >= 0 ? result : EXIT_FAILURE;
    }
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
        Secret<key_size> second_key;
        std::array<Byte, 256> capsule{};
        backend.protect_key(reference, capsule, key.bytes);
        const auto valid_capsule = capsule;
        std::array<Byte, 256> second_capsule{};
        backend.protect_key(reference, second_capsule, second_key.bytes);
        require(std::ranges::any_of(key.bytes, [](Byte byte) { return byte != 0; }) &&
                    std::ranges::any_of(second_key.bytes, [](Byte byte) { return byte != 0; }) &&
                    key.bytes != second_key.bytes,
                CS_SECURITY_POLICY);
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

        rejected = false;
        try { backend.delete_key(reference); }
        catch (const Error& error) { rejected = error.status == CS_UNSUPPORTED; }
        require(rejected, CS_SECURITY_POLICY);
        backend.unprotect_key(reference, valid_capsule, recovered.bytes);
        require(key.bytes == recovered.bytes, CS_SECURITY_POLICY);
        std::cout << "Linux TPM simulator round-trip passed; credential deletion is unsupported\n";
        return EXIT_SUCCESS;
    } catch (const Error& error) {
        std::cerr << "Linux TPM simulator integration failed: status=" << error.status
                  << " native=" << error.native_detail << '\n';
    } catch (...) {
        std::cerr << "Linux TPM simulator integration failed\n";
    }
    return EXIT_FAILURE;
}
