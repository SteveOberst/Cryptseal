#include "example_files.hpp"
using namespace cryptseal;
int run_example(int argc, char **argv) {
    if (argc != 2)
        throw std::runtime_error("Use init/sign/verify");
    const std::string mode = argv[1];
    if (mode == "init") {
        for (const auto *path : {"signing.ref", "public.der", "algorithm.txt"})
            files::absent(path);
        // #region enroll
        auto key = SigningKey::create("My app signing");
        files::save("signing.ref", key.reference());
        files::save("public.der", key.public_key().export_der());
        const auto algorithm =
            std::to_string(static_cast<uint32_t>(key.algorithm()));
        files::save("algorithm.txt", files::bytes(algorithm));
        // #endregion enroll
        std::cout << "Signing credential saved\n";
    } else if (mode == "sign") {
        files::absent("message.bin");
        files::absent("signature.bin");
        // #region sign
        auto key = SigningKey::open(files::read("signing.ref"));
        const auto message = files::bytes("approval:invoice-42:sequence-1");
        const auto signature = key.sign(message);
        files::save("message.bin", message);
        files::save("signature.bin", signature);
        // #endregion sign
        std::cout << "Message signed\n";
    } else if (mode == "verify") {
        // #region verify
        // Obtain the public key and algorithm through a trusted channel.
        const auto encoded = files::read("algorithm.txt");
        const auto algorithm = static_cast<SigningAlgorithm>(
            std::stoul(std::string(encoded.begin(), encoded.end())));
        const auto public_key = SigningPublicKey::from_der(
            algorithm, files::read("public.der"));
        if (!public_key.verify(
                              files::read("message.bin"),
                              files::read("signature.bin")))
            throw std::runtime_error("Signature rejected");
        std::cout << "Signature valid\n";
        // #endregion verify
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
