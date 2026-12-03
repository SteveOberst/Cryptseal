#include <cryptseal/cryptseal.hpp>
#include <cstdio>
#include <type_traits>
static_assert(!std::is_copy_constructible_v<cryptseal::SecureKey>);
int main() {
    try {
        const auto report = cryptseal::SecureKey::probe({cryptseal::Capability::USER_VERIFICATION_REQUIRED});
        static_cast<void>(report);
        std::puts("Installed C++ owning API and exported CMake usage requirements passed");
        return 0;
    } catch (const std::exception& error) {
        std::fprintf(stderr, "%s\n", error.what());
        return 1;
    }
}
