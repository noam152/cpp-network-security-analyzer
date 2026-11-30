#pragma once

#include <chrono>
#include <cstddef>
#include <cstdint>
#include <deque>
#include <optional>
#include <stdexcept>

namespace security {

class SlidingWindow {
public:
    explicit SlidingWindow(std::chrono::nanoseconds window) {
        if (window.count() <= 0) {
            throw std::invalid_argument(
                "Window duration must be positive"
            );
        }

        window_ns_ = static_cast<std::uint64_t>(
            window.count()
        );
    }

    [[nodiscard]] bool advance(
        std::uint64_t timestamp_ns
    ) noexcept {
        if (last_timestamp_ &&
            timestamp_ns < *last_timestamp_) {
            return false;
        }

        while (!events_.empty() &&
               timestamp_ns - events_.front() >= window_ns_) {
            events_.pop_front();
        }

        last_timestamp_ = timestamp_ns;
        return true;
    }

    [[nodiscard]] bool add(
        std::uint64_t timestamp_ns
    ) {
        if (!advance(timestamp_ns)) {
            return false;
        }

        events_.push_back(timestamp_ns);
        return true;
    }

    [[nodiscard]] std::size_t size() const noexcept {
        return events_.size();
    }

    [[nodiscard]] bool empty() const noexcept {
        return events_.empty();
    }

    void clear() noexcept {
        events_.clear();
        last_timestamp_.reset();
    }

private:
    std::uint64_t window_ns_;

    std::deque<std::uint64_t> events_;

    std::optional<std::uint64_t> last_timestamp_;
};

}