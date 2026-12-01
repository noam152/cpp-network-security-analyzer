#pragma once

#include <condition_variable>
#include <cstddef>
#include <deque>
#include <mutex>
#include <optional>
#include <stdexcept>
#include <type_traits>
#include <utility>

namespace concurrency {

template <typename T>
class BlockingQueue {
    static_assert(
        std::is_nothrow_move_constructible_v<T>,
        "Queue elements must be nothrow move constructible"
    );

public:
    explicit BlockingQueue(std::size_t capacity)
        : capacity_(capacity) {
        if (capacity_ == 0) {
            throw std::invalid_argument(
                "Queue capacity must be positive"
            );
        }
    }

    BlockingQueue(const BlockingQueue&) = delete;

    BlockingQueue& operator=(
        const BlockingQueue&
    ) = delete;

    BlockingQueue(BlockingQueue&&) = delete;

    BlockingQueue& operator=(
        BlockingQueue&&
    ) = delete;

    [[nodiscard]] bool push(T value) {
        std::unique_lock lock(mutex_);

        not_full_.wait(lock, [this] {
            return closed_ ||
                   queue_.size() < capacity_;
        });

        if (closed_) {
            return false;
        }

        try {
            queue_.push_back(std::move(value));
        } catch (...) {
            // Insertion left the slot free. Another waiting producer can use it.
            lock.unlock();
            not_full_.notify_one();
            throw;
        }

        lock.unlock();

        not_empty_.notify_one();

        return true;
    }

    [[nodiscard]] std::optional<T> pop() {
        std::unique_lock lock(mutex_);

        not_empty_.wait(lock, [this] {
            return closed_ || !queue_.empty();
        });

        if (queue_.empty()) {
            return std::nullopt;
        }

        std::optional<T> value(
            std::in_place,
            std::move(queue_.front())
        );

        queue_.pop_front();

        lock.unlock();

        not_full_.notify_one();

        return value;
    }

    void close() {
        {
            std::lock_guard lock(mutex_);

            closed_ = true;
        }

        not_empty_.notify_all();
        not_full_.notify_all();
    }

    [[nodiscard]] bool is_closed() const {
        std::lock_guard lock(mutex_);

        return closed_;
    }

    [[nodiscard]] bool empty() const {
        std::lock_guard lock(mutex_);

        return queue_.empty();
    }

    [[nodiscard]] std::size_t size() const {
        std::lock_guard lock(mutex_);

        return queue_.size();
    }

    [[nodiscard]] std::size_t capacity()
        const noexcept {
        return capacity_;
    }

private:
    const std::size_t capacity_;

    mutable std::mutex mutex_;

    std::condition_variable not_empty_;
    std::condition_variable not_full_;

    std::deque<T> queue_;

    bool closed_ = false;
};

}
