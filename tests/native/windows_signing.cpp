#include "hello_signing.h"

#include <cstdio>
#include <filesystem>
#include <fstream>
#include <memory>
#include <stdexcept>
#include <string>
#include <string_view>

using namespace cryptseal;
namespace {
constexpr std::array<Byte, 5> payload{0, 0x43, 0x53, 0xff, 0};
constexpr std::array<Byte, 4> magic{'H', 'S', 'T', 1};

Bytes read(const char* const path) {
    std::ifstream input(path, std::ios::binary);
    if (!input) throw std::runtime_error("Cannot open test file");
    Bytes result((std::istreambuf_iterator<char>(input)), {});
    require(result.size() <= CS_MAX_REFERENCE, CS_LIMIT_EXCEEDED);
    return result;
}
void write(const char* const path, const View bytes) {
    // C11 exclusive mode prevents clobbering another test or an existing reference.
    FILE* raw{};
    if (fopen_s(&raw, path, "wbx") || raw == nullptr)
        throw std::runtime_error("Cannot exclusively create test file");
    std::unique_ptr<FILE, decltype(&std::fclose)> output(raw, std::fclose);
    if (std::fwrite(bytes.data(), 1, bytes.size(), raw) != bytes.size() || std::fflush(raw))
        throw std::runtime_error("Cannot write test file");
}
}

int main(const int argc, char** const argv) {
    try {
        if (argc < 3) {
            std::puts("Usage: cryptseal-windows-signing create|protect|unprotect|gate|attest|delete REFERENCE [ENVELOPE]");
            return 64;
        }
        const std::string_view command(argv[1]);
        const auto session = hello::session();
        if (command == "create") {
            NativeCapabilities report{};
            constexpr std::string_view label = "Cryptseal test vault";
            std::puts("Creating a disposable native Hello key. Confirm Windows Hello, then confirm the format check.");
            std::fflush(stdout);
            const auto reference = hello::create({reinterpret_cast<const Byte*>(label.data()), label.size()}, report);
            try { write(argv[2], reference); }
            catch (...) { hello::remove(reference); throw; }
            std::puts("Created; signature format verified. Reference contains no decryption secret.");
            return 0;
        }
        const auto reference = read(argv[2]);
        NativeCapabilities report{};
        hello::open(reference, report);
        if (command == "attest") {
            const auto [status, statement_bytes, chain_bytes] = hello::attestation(reference);
            std::printf("Attestation status=%u statement_bytes=%u chain_bytes=%u\n",
                status, statement_bytes, chain_bytes);
            std::puts("Availability only. Hardware provenance requires validating the signed statement and trust chain.");
            return 0;
        }
        if (command == "delete") {
            hello::remove(reference);
            std::puts("Disposable native Hello key deleted.");
            return 0;
        }
        if (command == "gate") {
            uint32_t detail{};
            const auto result = hello::gate(reference, &detail);
            std::printf("Silent native signing gate: status=%u native=0x%08x\n", result, detail);
            if (result == CS_OK) std::puts("The matched key refused a real signing operation without UI.");
            else if (result == CS_SECURITY_POLICY) std::puts("UNSAFE: the matched key signed without UI.");
            else std::puts("Inconclusive; no authorization guarantee established.");
            return static_cast<int>(result);
        }
        require(argc == 4 && (command == "protect" || command == "unprotect"), CS_INVALID_ARGUMENT);
        constexpr size_t header_size = magic.size() + nonce_size + key_size;
        Secret<key_size> key;
        if (command == "protect") {
            Bytes envelope(header_size + payload.size() + tag_size);
            std::ranges::copy(magic, envelope.begin());
            const auto nonce = Output(envelope).subspan(magic.size(), nonce_size);
            const auto salt = Output(envelope).subspan(magic.size() + nonce_size, key_size);
            random(nonce);
            random(salt);
            std::puts("Confirm Windows Hello to protect the disposable test bytes.");
            std::fflush(stdout);
            hello::derive(reference, salt, key.bytes);
            aead(true, key.bytes, nonce, View(envelope).first(header_size), payload,
                Output(envelope).subspan(header_size, payload.size()), Output(envelope).last(tag_size));
            write(argv[3], envelope);
            std::puts("Protected disposable test bytes.");
        } else {
            const auto envelope = read(argv[3]);
            require(envelope.size() == header_size + payload.size() + tag_size &&
                std::equal(magic.begin(), magic.end(), envelope.begin()), CS_INVALID_CIPHERTEXT);
            const auto bytes = View(envelope);
            std::puts("Confirm Windows Hello, or cancel to test rejection. No plaintext is printed.");
            std::fflush(stdout);
            hello::derive(reference, bytes.subspan(magic.size() + nonce_size, key_size), key.bytes);
            Secret<payload.size()> plain;
            std::array<Byte, tag_size> tag{};
            std::ranges::copy(bytes.last(tag_size), tag.begin());
            aead(false, key.bytes, bytes.subspan(magic.size(), nonce_size), bytes.first(header_size),
                bytes.subspan(header_size, payload.size()), plain.bytes, tag);
            require(std::ranges::equal(plain.bytes, payload), CS_SECURITY_POLICY);
            std::puts("PASS: original bytes recovered in this process.");
        }
        return 0;
    } catch (const Error& error) {
        std::fprintf(stderr, "Cryptseal status=%u native=0x%08x; no plaintext returned.\n",
            error.status, error.native_detail);
        return static_cast<int>(error.status);
    } catch (const std::exception& error) {
        std::fprintf(stderr, "%s\n", error.what());
        return 65;
    }
}
