#pragma once

#include <chrono>
#include <cstddef>
#include <cstdint>
#include <deque>
#include <optional>
#include <stdexcept>
#include <unordered_map>

namespace security {

class UniquePortWindow {
public:
    explicit UniquePortWindow(
        std::chrono::nanoseconds window
    ) {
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
    ) {
        if (last_timestamp_ &&
            timestamp_ns < *last_timestamp_) {
            return false;
        }

        while (!events_.empty() &&
               timestamp_ns - events_.front().timestamp_ns
                   >= window_ns_) {

            const auto port = events_.front().port;
            auto it = port_counts_.find(port);

            if (--it->second == 0) {
                port_counts_.erase(it);
            }

            events_.pop_front();
        }

        last_timestamp_ = timestamp_ns;
        return true;
    }

    [[nodiscard]] bool add(
        std::uint64_t timestamp_ns,
        std::uint16_t port
    ) {
        if (!advance(timestamp_ns)) {
            return false;
        }

        auto [it, inserted] =
            port_counts_.try_emplace(port, 0);

        try {
            events_.push_back({
                timestamp_ns,
                port
            });
        } catch (...) {
            if (inserted) {
                port_counts_.erase(it);
            }

            throw;
        }

        ++it->second;

        return true;
    }

    [[nodiscard]] std::size_t unique_count() const noexcept {
        return port_counts_.size();
    }

    [[nodiscard]] std::size_t event_count() const noexcept {
        return events_.size();
    }

    [[nodiscard]] bool empty() const noexcept {
        return events_.empty();
    }

    void clear() noexcept {
        events_.clear();
        port_counts_.clear();
        last_timestamp_.reset();
    }

private:
    struct PortEvent {
        std::uint64_t timestamp_ns;
        std::uint16_t port;
    };

    std::uint64_t window_ns_;

    std::deque<PortEvent> events_;

    std::unordered_map<
        std::uint16_t,
        std::size_t
    > port_counts_;

    std::optional<std::uint64_t> last_timestamp_;
};

}