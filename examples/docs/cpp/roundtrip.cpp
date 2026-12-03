#include <cryptseal/cryptseal.hpp>
#include <iostream>

int run_example() {
    const cryptseal::ByteBuffer data{1, 2, 3};
    const cryptseal::ByteBuffer aad{'s', ':', '1'};
    cryptseal::ByteBuffer reference, ciphertext;
    {
        auto key = cryptseal::SecureKey::create("My app");
        reference = key.reference();
        ciphertext = key.protect(data, aad);
    }
    auto key = cryptseal::SecureKey::open(reference);
    if (key.unprotect(ciphertext, aad) != data) {
        throw std::runtime_error("Recovered bytes differ");
    }
    std::cout << "Round trip OK\n";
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
