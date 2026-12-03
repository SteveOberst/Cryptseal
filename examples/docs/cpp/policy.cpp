#include <cryptseal/cryptseal.hpp>
#include <iostream>
#include "example_files.hpp"

int run_example() {
    using namespace cryptseal;
    const KeyPolicy policy{
        Capability::HARDWARE_BACKED |
        Capability::DEVICE_BOUND |
        Capability::USER_VERIFICATION_REQUIRED};
    const auto preflight = SecureKey::probe(policy);
    const auto report = preflight.capabilities;
    if (!preflight.can_create()) {
        std::cout << "Unavailable: "
                  << static_cast<std::uint32_t>(report.reason) << " (native 0x"
                  << std::hex << report.native_detail << ")\n";
        return 0;
    }
    files::absent("policy.ref");
    try {
        auto key = SecureKey::create("Policy example", policy);
        files::save("policy.ref", key.reference());
        std::cout << "Enrollment succeeded\n";
    } catch (const NativeError &error) {
        if (error.status() == Status::CANCELLED)
            std::cout << "Cancelled; preserve existing "
                         "application state\n";
        else if (error.status() == Status::SECURITY_POLICY)
            std::cout << "Requirement wasn't established; keep "
                         "the policy\n";
        else
            throw;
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
