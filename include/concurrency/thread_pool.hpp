#pragma once

#include "concurrency/blocking_queue.hpp"

#include <cstddef>
#include <future>
#include <stdexcept>
#include <thread>
#include <type_traits>
#include <utility>
#include <vector>

namespace concurrency {

class ThreadPool {
public:
    explicit ThreadPool(
        std::size_t worker_count,
        std::size_t queue_capacity
    )
        : tasks_(queue_capacity) {

        if (worker_count == 0) {
            throw std::invalid_argument(
                "Worker count must be positive"
            );
        }

        workers_.reserve(worker_count);

        try {
            for (std::size_t i = 0;
                 i < worker_count;
                 ++i) {

                workers_.emplace_back([this] {
                    worker_loop();
                });
            }
        } catch (...) {
            tasks_.close();
            throw;
        }
    }

    ~ThreadPool() {
        tasks_.close();
    }

    ThreadPool(const ThreadPool&) = delete;

    ThreadPool& operator=(
        const ThreadPool&
    ) = delete;

    ThreadPool(ThreadPool&&) = delete;

    ThreadPool& operator=(
        ThreadPool&&
    ) = delete;

    template <typename Function>
    [[nodiscard]] auto submit(Function&& function)
        -> std::future<
            std::invoke_result_t<
                std::decay_t<Function>&
            >
        > {

        using Result = std::invoke_result_t<
            std::decay_t<Function>&
        >;

        std::packaged_task<Result()> task(
            std::forward<Function>(function)
        );

        auto future = task.get_future();

        Task wrapper(
            [task = std::move(task)]() mutable {
                task();
            }
        );

        if (!tasks_.push(std::move(wrapper))) {
            throw std::runtime_error(
                "Cannot submit to a closed thread pool"
            );
        }

        return future;
    }

    void close() {
        tasks_.close();
    }

    [[nodiscard]] std::size_t worker_count()
        const noexcept {
        return workers_.size();
    }

    [[nodiscard]] std::size_t queue_capacity()
        const noexcept {
        return tasks_.capacity();
    }

    [[nodiscard]] bool is_closed() const {
        return tasks_.is_closed();
    }

private:
    using Task = std::packaged_task<void()>;

    void worker_loop() {
        while (auto task = tasks_.pop()) {
            (*task)();
        }
    }

    BlockingQueue<Task> tasks_;

    std::vector<std::jthread> workers_;
};

}