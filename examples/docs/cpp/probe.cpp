#include <cryptseal/cryptseal.hpp>
#include <iostream>
int run_example() {
    const auto report = cryptseal::SecureKey::probe().capabilities;
    std::cout << "Availability: " << static_cast<int>(report.availability)
              << "\nUnknown: " << static_cast<uint32_t>(report.unknown())
              << '\n';
    for (const auto &provider : cryptseal::KeyProvider::discover()) {
        const auto encryption = cryptseal::SecureKey::probe({}, provider);
        const auto signing = cryptseal::SigningKey::probe({}, provider);
        std::cout << provider.display_name()
                  << ": encryption=" << encryption.can_create()
                  << ", signing=" << signing.can_create() << '\n';
    }
    return 0;
}
int main() {
    try {
        return run_example();
    } catch (const std::exception &error) {
        std::cerr << error.what() << '\n';
        return 1;
    }
}
