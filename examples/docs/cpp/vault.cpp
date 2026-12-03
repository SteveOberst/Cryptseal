#include "example_files.hpp"
using namespace cryptseal;
const KeyPolicy policy{Capability::PERSISTENT_KEYS};

// #region fido
FidoDevice selected_device(std::string_view path) {
    for (const auto &device : FidoDevice::discover())
        if (device.path == path)
            return device;
    throw std::runtime_error("Selected authenticator is not attached");
}
SecureKey create_fido(std::string_view path,
                      const FidoAuthentication &authentication) {
    return SecureKey::create_fido(selected_device(path), "My app", policy,
                                   authentication);
}
SecureKey open_fido(std::string_view path, ByteView reference) {
    return SecureKey::open_fido(selected_device(path), reference, policy);
}
// #endregion fido

int run_example(int argc, char **argv) {
    if (argc < 2)
        throw std::runtime_error("Use init/read/fido-init/fido-read");
    const std::string mode = argv[1];
    const bool external = mode.starts_with("fido-");
    if (external && argc != 3)
        throw std::runtime_error("Pass DEVICE_PATH");
    const auto pin = external ? files::pin() : ByteBuffer{};
    const auto authentication = pin.empty() ? FidoAuthentication::built_in_uv()
        : FidoAuthentication::with_pin(pin);
    const auto aad = files::bytes("settings:1:account-42");
    if (mode == "init" || mode == "fido-init") {
        files::absent("key.ref");
        files::absent("record.cse");
        auto key = external ? create_fido(argv[2], authentication)
                            : SecureKey::create("My app", policy);
        // #region enroll
        files::save("key.ref", key.reference());
        const auto data = files::bytes("private setting");
        files::save("record.cse", key.protect(data, aad, authentication));
        // #endregion enroll
        std::cout << "Saved; run read in a separate process\n";
    } else if (mode == "read" || mode == "fido-read") {
        const auto reference = files::read("key.ref");
        auto key = external ? open_fido(argv[2], reference)
                            : SecureKey::open(reference, policy);
        // #region reopen
        const auto plaintext =
            key.unprotect(files::read("record.cse"), aad, authentication);
        if (plaintext != files::bytes("private setting"))
            throw std::runtime_error("Recovered bytes differ");
        std::cout << "Recovered setting OK\n";
        // #endregion reopen
    } else
        throw std::runtime_error("Unknown command");
    return 0;
}
int main(int argc, char **argv) {
    try {
        return run_example(argc, argv);
    } catch (const std::exception &error) {
        std::cerr << error.what() << '\n';
        return 1;
    }
}
