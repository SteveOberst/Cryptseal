#include "example_files.hpp"
using namespace cryptseal;
const KeyPolicy policy{Capability::PERSISTENT_KEYS};

// #region provider
KeyProvider selected_provider(const std::string &index) {
    const auto providers = KeyProvider::discover();
    std::size_t end{};
    const auto selected = std::stoul(index, &end);
    if (end != index.size() || selected >= providers.size())
        throw std::runtime_error("Select an index from providers");
    return providers[selected]; // Selection for this invocation only.
}
SecureKey create_key(const KeyProvider &provider,
                     const Authentication &authentication) {
    return SecureKey::create("My app", policy, provider, authentication);
}
SecureKey open_key(const KeyProvider &provider, ByteView reference) {
    return SecureKey::open(reference, policy, provider);
}
// #endregion provider

int run_example(int argc, char **argv) {
    if (argc < 2)
        throw std::runtime_error("Use init/read/providers/provider-init/read");
    const std::string mode = argv[1];
    if (mode == "providers") {
        std::size_t index = 0;
        for (const auto &provider : KeyProvider::discover()) {
            const auto report = SecureKey::probe(policy, provider).capabilities;
            std::cout << index++ << ": " << provider.display_name() << " ("
                      << static_cast<int>(report.availability) << ")\n";
        }
        return 0;
    }
    const bool selected = mode.starts_with("provider-");
    if (selected && argc < 3)
        throw std::runtime_error("Pass PROVIDER_INDEX [--pin]");
    const auto provider = selected ? selected_provider(argv[2])
                                   : KeyProvider::system();
    auto authentication = Authentication::automatic();
    if (argc > 3 && std::string_view(argv[3]) == "--pin") {
        if (!provider.accepts_pin_input())
            throw std::runtime_error("Provider uses system authentication UI");
        authentication = Authentication::pin(files::pin());
    }
    const auto aad = files::bytes("settings:1:account-42");
    if (mode == "init" || mode == "provider-init") {
        files::absent("key.ref");
        files::absent("record.cse");
        auto key = create_key(provider, authentication);
        // #region enroll
        files::save("key.ref", key.reference());
        const auto data = files::bytes("private setting");
        files::save("record.cse", key.protect(data, aad, authentication));
        // #endregion enroll
        std::cout << "Saved; run read in a separate process\n";
    } else if (mode == "read" || mode == "provider-read") {
        const auto reference = files::read("key.ref");
        auto key = open_key(provider, reference);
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
