#pragma once

#include "concurrency/packet_task.hpp"

#include <cstddef>
#include <deque>
#include <future>
#include <limits>
#include <optional>
#include <stdexcept>
#include <utility>

namespace concurrency {

class OrderedResults {
public:
    explicit OrderedResults(std::size_t capacity)
        : capacity_(capacity) {

        if (capacity_ == 0) {
            throw std::invalid_argument(
                "Result capacity must be positive"
            );
        }
    }

    OrderedResults(const OrderedResults&) = delete;

    OrderedResults& operator=(
        const OrderedResults&
    ) = delete;

    OrderedResults(OrderedResults&&) = delete;

    OrderedResults& operator=(
        OrderedResults&&
    ) = delete;

    void push(
        SequenceNumber sequence,
        std::future<PacketResult> future
    ) {
        if (full()) {
            throw std::logic_error(
                "Ordered result buffer is full"
            );
        }

        if (!future.valid()) {
            throw std::invalid_argument(
                "Invalid packet result future"
            );
        }

        if (sequence != next_submission_) {
            throw std::invalid_argument(
                "Unexpected submission sequence"
            );
        }

        if (next_submission_ ==
            std::numeric_limits<
                SequenceNumber
            >::max()) {

            throw std::overflow_error(
                "Packet sequence exhausted"
            );
        }

        pending_.push_back(
            PendingResult{
                sequence,
                std::move(future)
            }
        );

        ++next_submission_;
    }

    [[nodiscard]] std::optional<PacketResult> pop() {
        if (pending_.empty()) {
            return std::nullopt;
        }

        auto pending = std::move(pending_.front());

        pending_.pop_front();

        auto result = pending.future.get();

        if (result.sequence != pending.sequence) {
            throw std::logic_error(
                "Unexpected result sequence"
            );
        }

        return std::optional<PacketResult>(
            std::in_place,
            std::move(result)
        );
    }

    [[nodiscard]] bool empty() const noexcept {
        return pending_.empty();
    }

    [[nodiscard]] bool full() const noexcept {
        return pending_.size() >= capacity_;
    }

    [[nodiscard]] std::size_t size() const noexcept {
        return pending_.size();
    }

    [[nodiscard]] std::size_t capacity()
        const noexcept {
        return capacity_;
    }

    [[nodiscard]] SequenceNumber next_sequence()
        const noexcept {
        return next_submission_;
    }

private:
    struct PendingResult {
        SequenceNumber sequence;
        std::future<PacketResult> future;
    };

    const std::size_t capacity_;

    SequenceNumber next_submission_ = 0;

    std::deque<PendingResult> pending_;
};

}