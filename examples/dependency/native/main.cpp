#include <cryptseal/cryptseal.hpp>
#include <iostream>

int main() {
    const auto preflight = cryptseal::SecureKey::probe();
    std::cout << "Storage candidate: " << preflight.can_create() << '\n';
}
