#include <cryptseal/cryptseal.hpp>
#include <iostream>
int run_example() {
    const auto report = cryptseal::SecureKey::probe().capabilities;
    std::cout << "Availability: " << static_cast<int>(report.availability)
              << "\nUnknown: " << static_cast<uint32_t>(report.unknown())
              << '\n';
    for (const auto &device : cryptseal::FidoDevice::discover())
        std::cout << "FIDO2: " << device.path << '\n';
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
