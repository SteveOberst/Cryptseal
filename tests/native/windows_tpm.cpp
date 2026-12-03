#include "tpm_key.h"

#include <cstdio>
#include <fstream>
#include <memory>
#include <stdexcept>
#include <string_view>

using namespace cryptseal;
namespace {
void save(const char *path, const tpm::Reference &reference) {
    FILE *raw{};
    if (fopen_s(&raw, path, "wbx") || raw == nullptr)
        throw std::runtime_error("Use a new reference filename");
    const std::unique_ptr<FILE, decltype(&std::fclose)> output(raw, std::fclose);
    const auto name_size = static_cast<Byte>(reference.name.size());
    if (std::fwrite(&name_size, 1, 1, raw) != 1 ||
        std::fwrite(reference.name.data(), 1, reference.name.size(), raw) !=
            reference.name.size() ||
        std::fwrite(reference.public_key.data(), 1, reference.public_key.size(), raw) !=
            reference.public_key.size() ||
        std::fflush(raw))
        throw std::runtime_error("Could not save disposable TPM reference");
}
tpm::Reference read(const char *path) {
    std::ifstream input(path, std::ios::binary);
    Bytes bytes((std::istreambuf_iterator<char>(input)), {});
    require(!bytes.empty() && bytes.size() <= CS_MAX_REFERENCE && bytes[0] < bytes.size(),
            CS_INVALID_REFERENCE);
    tpm::Reference result;
    result.name.assign(reinterpret_cast<const char *>(bytes.data() + 1), bytes[0]);
    result.public_key.assign(bytes.begin() + 1 + bytes[0], bytes.end());
    tpm::validate_reference(result);
    return result;
}
} // namespace
int main(int argc, char **argv) {
    try {
        require(argc == 3, CS_INVALID_ARGUMENT);
        const std::string_view command(argv[1]);
        if (command == "create") {
            std::array<Byte, 16> identifier{};
            random(identifier);
            const auto reference = tpm::create(identifier);
            try {
                save(argv[2], reference);
            } catch (...) {
                tpm::remove(reference);
                throw;
            }
            std::puts("PASS: native persisted PCP key and exact silent OAEP-SHA256 roundtrip; no "
                      "custom PIN");
        } else {
            const auto reference = read(argv[2]);
            if (command == "reopen") {
                tpm::check(reference);
                auto wrong = reference;
                wrong.public_key[40] ^= 1;
                try {
                    (void)tpm::exists(wrong);
                    throw std::runtime_error("Substituted public key accepted");
                } catch (const Error &error) {
                    require(error.status == CS_WRONG_KEY, error.status);
                }
                std::puts("PASS: native separate-process TPM reopen, private operation and exact "
                          "identity");
            } else if (command == "delete") {
                tpm::remove(reference);
                require(!tpm::exists(reference), CS_SECURITY_POLICY);
                tpm::remove(reference);
                std::puts("PASS: native TPM deletion, confirmed absence and idempotent retry");
            } else
                throw Error{CS_INVALID_ARGUMENT};
        }
        return 0;
    } catch (const Error &error) {
        std::fprintf(stderr, "FAIL status=%u native=0x%08x\n", error.status, error.native_detail);
        return static_cast<int>(error.status);
    } catch (const std::exception &error) {
        std::fprintf(stderr, "%s\n", error.what());
        return 65;
    }
}
