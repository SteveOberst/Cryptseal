#include <cryptseal/cryptseal.hpp>

#include <iostream>

int main() {
    try {
        const auto report = cryptseal::SecureKey::probe().capabilities;
        std::cout << "backend=" << static_cast<unsigned>(report.backend)
                  << " availability=" << static_cast<unsigned>(report.availability)
                  << " reason=" << static_cast<unsigned>(report.reason) << '\n';
        return 0;
    } catch (const std::exception& error) {
        std::cerr << error.what() << '\n';
        return 1;
    }
}
