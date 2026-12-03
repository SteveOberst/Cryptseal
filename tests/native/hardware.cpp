#include <cryptseal/cryptseal.h>

#include <array>
#include <cstdio>
#include <memory>
#include <stdexcept>
#include <string_view>
#include <vector>

namespace {

constexpr std::array<uint8_t, 4> sample{0, 0x43, 0x53, 0xff};
struct FileDeleter { void operator()(FILE* file) const { std::fclose(file); } };
using File = std::unique_ptr<FILE, FileDeleter>;
using Key = std::unique_ptr<cs_key, decltype(&cs_key_close)>;

class StatusError final : public std::runtime_error {
public:
    cs_status status;

    explicit StatusError(const cs_status code)
        : std::runtime_error(cs_status_message(code)), status(code) {}
};

struct Buffer {
    cs_buffer value{};
    ~Buffer() { cs_buffer_free(&value); }
};

std::vector<uint8_t> read(const char* const name, const size_t limit) {
    const File file(std::fopen(name, "rb"));
    if (file == nullptr) throw std::runtime_error("Could not open input file");
    std::vector<uint8_t> bytes(limit + 1);
    const auto size = std::fread(bytes.data(), 1, bytes.size(), file.get());
    if (std::ferror(file.get()) || size > limit) throw std::runtime_error("Invalid input file");
    bytes.resize(size);
    return bytes;
}

void write(const char* const name, const cs_buffer& bytes) {
    File file(std::fopen(name, "wbx"));
    if (file == nullptr) throw std::runtime_error("Could not create output file. Use a new filename");
    const auto size = std::fwrite(bytes.data, 1, bytes.size, file.get());
    const auto closed = std::fclose(file.release());
    if (size != bytes.size || closed != 0) {
        std::remove(name);
        throw std::runtime_error("Could not write output file");
    }
}

void check(const cs_status result) { if (result != CS_OK) throw StatusError{result}; }

void print(const cs_capabilities& report) {
    std::printf("backend=%u availability=%u reason=%u enforced=0x%x reported=0x%x unavailable=0x%x os=0x%x\n",
                report.backend, report.availability, report.reason, report.enforced, report.reported,
                report.unavailable, report.native_detail);
}

} // namespace

int main(const int argc, char** const argv) {
    try {
        const std::string_view command = argc > 1 ? argv[1] : "";
        if (argc == 2 && command == "probe") {
            cs_capabilities report;
            check(cs_probe(&report));
            print(report);
            return 0;
        }
        if (!((argc == 3 && (command == "create" || command == "gate" || command == "delete")) ||
              (argc == 4 && (command == "protect" || command == "unprotect")))) {
            std::fputs("Usage: cryptseal-hardware probe | {create|gate|delete} REFERENCE | "
                       "{protect|unprotect} REFERENCE CIPHERTEXT\n", stderr);
            return 64;
        }
        cs_key* handle = nullptr;
        if (command == "create") {
            constexpr std::string_view label = "Cryptseal-Testtresor";
            check(cs_key_create_named(reinterpret_cast<const uint8_t*>(label.data()), label.size(), 0,
                                      &handle));
            const Key key(handle, cs_key_close);
            try {
                Buffer reference;
                check(cs_key_reference(key.get(), &reference.value));
                write(argv[2], reference.value);
            } catch (...) {
                if (cs_key_delete(key.get()) != CS_OK) {
                    std::fputs("Could not remove the credential after the write failed.\n", stderr);
                }
                throw;
            }
            cs_capabilities report;
            check(cs_key_capabilities(key.get(), &report));
            print(report);
            return 0;
        }
        const auto reference = read(argv[2], CS_MAX_REFERENCE);
        check(cs_key_open(reference.data(), reference.size(), 0, &handle));
        const Key key(handle, cs_key_close);
        if (command == "protect") {
            Buffer output;
            check(cs_protect(key.get(), sample.data(), sample.size(), nullptr, 0, &output.value));
            write(argv[3], output.value);
        } else if (command == "unprotect") {
            const auto sealed = read(argv[3], 4096);
            Buffer output;
            check(cs_unprotect(key.get(), sealed.data(), sealed.size(), nullptr, 0, &output.value));
            if (output.value.size != sample.size()) throw std::runtime_error("Test payload size mismatch");
            for (size_t i = 0; i < sample.size(); ++i) {
                if (sample[i] != output.value.data[i]) throw std::runtime_error("Test payload mismatch");
            }
        } else if (command == "gate") {
            check(cs_key_check_gate(key.get()));
        } else {
            check(cs_key_delete(key.get()));
        }
        std::puts("OK");
        return 0;
    } catch (const StatusError& error) {
        std::fprintf(stderr, "%u %s (OS 0x%08x)\n", error.status, cs_status_message(error.status),
                     cs_last_native_detail());
        return static_cast<int>(error.status);
    } catch (const std::exception& error) {
        std::fprintf(stderr, "%s\n", error.what());
        return 65;
    }
}
