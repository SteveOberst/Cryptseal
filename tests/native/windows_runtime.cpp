#include <cryptseal/cryptseal.h>
#include <atomic>
#include <thread>
#include <vector>

// Repeated overlapping probes exercise MTA startup, shutdown and factory-cache lifetime without UI.
int main() {
    std::atomic<bool> failed = false;
    std::vector<std::thread> threads;
    for (int i = 0; i < 4; ++i) threads.emplace_back([&] {
        for (int j = 0; j < 5; ++j) {
            cs_capabilities report{};
            if (cs_probe(&report) != CS_OK || report.backend != CS_BACKEND_WINDOWS_HELLO)
                failed = true;
        }
    });
    for (auto& thread : threads) thread.join();
    return failed ? 1 : 0;
}
