#pragma once

#include <cryptseal/internal/backend.h>

#include <atomic>
#include <chrono>
#include <string>

struct cs_operation {
    std::string reason;
    uint64_t parent_window = 0;
    uint32_t timeout_ms = 0;
    std::atomic<bool> cancelled = false;
    std::atomic<bool> used = false;
};

namespace cryptseal {
struct Operation {
    using Clock = std::chrono::steady_clock;
    const cs_operation* options;
    Clock::time_point deadline;

    cs_status status() const noexcept {
        if (options->cancelled.load()) return CS_CANCELLED;
        if (Clock::now() >= deadline) return CS_TIMED_OUT;
        return CS_OK;
    }
};

extern thread_local const Operation* current_operation;

inline const char* operation_reason() noexcept {
    return current_operation == nullptr || current_operation->options->reason.empty()
        ? nullptr : current_operation->options->reason.c_str();
}

// Scope spans the synchronous call and any awaited work on the platform worker.
class OperationScope final {
    const Operation* previous_;
public:
    explicit OperationScope(const Operation* operation) noexcept
        : previous_(current_operation) { current_operation = operation; }
    OperationScope(const OperationScope&) = delete;
    ~OperationScope() { current_operation = previous_; }
};

inline Operation start(cs_operation* options) {
    require(options != nullptr, CS_INVALID_ARGUMENT);
    require(!options->used.exchange(true), CS_INVALID_ARGUMENT);
    const auto deadline = options->timeout_ms == 0 ? Operation::Clock::time_point::max()
        : Operation::Clock::now() + std::chrono::milliseconds(options->timeout_ms);
    return {options, deadline};
}

inline void checkpoint() {
    if (current_operation != nullptr) {
        const auto status = current_operation->status();
        require(status == CS_OK, status);
    }
}
} // namespace cryptseal
