#include "concurrency/thread_pool.hpp"

#include <atomic>
#include <chrono>
#include <cstddef>
#include <exception>
#include <future>
#include <iostream>
#include <memory>
#include <stdexcept>
#include <vector>

namespace {

using namespace std::chrono_literals;

void require(bool condition, const char* message) {
    if (!condition) {
        throw std::runtime_error(message);
    }
}

void test_invalid_worker_count() {
    bool rejected = false;

    try {
        concurrency::ThreadPool pool(0, 8);

    } catch (const std::invalid_argument&) {
        rejected = true;
    }

    require(rejected, "Zero workers accepted");
}

void test_invalid_queue_capacity() {
    bool rejected = false;

    try {
        concurrency::ThreadPool pool(2, 0);

    } catch (const std::invalid_argument&) {
        rejected = true;
    }

    require(rejected, "Zero queue capacity accepted");
}

void test_task_result() {
    concurrency::ThreadPool pool(2, 8);

    auto result = pool.submit([] {
        return 42;
    });

    require(result.get() == 42, "Wrong task result");
}

void test_void_task() {
    concurrency::ThreadPool pool(2, 8);

    std::atomic<bool> completed{false};

    auto result = pool.submit([&] {
        completed.store(true);
    });

    result.get();

    require(completed.load(), "Task did not complete");
}

void test_move_only_callable() {
    concurrency::ThreadPool pool(2, 8);

    auto result = pool.submit(
        [value = std::make_unique<int>(42)] {
            return *value;
        }
    );

    require(
        result.get() == 42,
        "Move-only callable failed"
    );
}

void test_exception_propagation() {
    concurrency::ThreadPool pool(2, 8);

    auto failed = pool.submit([]() -> int {
        throw std::runtime_error("Expected task failure");
    });

    bool propagated = false;

    try {
        static_cast<void>(failed.get());

    } catch (const std::runtime_error&) {
        propagated = true;
    }

    require(propagated, "Task exception was lost");

    auto succeeding = pool.submit([] {
        return 7;
    });

    require(
        succeeding.get() == 7,
        "Pool stopped after task exception"
    );
}

void test_close_rejects_new_tasks() {
    concurrency::ThreadPool pool(2, 8);

    pool.close();

    require(pool.is_closed(), "Pool did not close");

    bool rejected = false;

    try {
        auto future = pool.submit([] {
            return 1;
        });

        static_cast<void>(future);

    } catch (const std::runtime_error&) {
        rejected = true;
    }

    require(rejected, "Closed pool accepted a task");
}

void test_close_drains_pending_tasks() {
    concurrency::ThreadPool pool(4, 16);

    std::vector<std::future<std::size_t>> results;

    constexpr std::size_t task_count = 1000;

    results.reserve(task_count);

    for (std::size_t i = 0; i < task_count; ++i) {
        results.push_back(
            pool.submit([i] {
                return i * i;
            })
        );
    }

    pool.close();

    for (std::size_t i = 0; i < task_count; ++i) {
        require(
            results[i].get() == i * i,
            "Incorrect pending task result"
        );
    }
}

void test_destructor_drains_tasks() {
    std::atomic<std::size_t> completed{0};

    constexpr std::size_t task_count = 1000;

    {
        concurrency::ThreadPool pool(4, 16);

        for (std::size_t i = 0;
             i < task_count;
             ++i) {

            auto result = pool.submit([&] {
                completed.fetch_add(
                    1,
                    std::memory_order_relaxed
                );
            });

            static_cast<void>(result);
        }
    }

    require(
        completed.load() == task_count,
        "Destructor did not drain pending tasks"
    );
}

void test_parallel_execution() {
    constexpr std::size_t worker_count = 4;

    std::atomic<std::size_t> started{0};

    std::promise<void> all_started;
    std::promise<void> release;

    auto all_started_future =
        all_started.get_future();

    auto gate = release.get_future().share();

    concurrency::ThreadPool pool(worker_count, 8);

    std::vector<std::future<void>> results;

    results.reserve(worker_count);

    try {
        for (std::size_t i = 0;
             i < worker_count;
             ++i) {

            results.push_back(
                pool.submit([&] {
                    const auto count =
                        started.fetch_add(1) + 1;

                    if (count == worker_count) {
                        all_started.set_value();
                    }

                    gate.wait();
                })
            );
        }

    } catch (...) {
        release.set_value();

        throw;
    }

    const auto status =
        all_started_future.wait_for(5s);

    release.set_value();

    for (auto& result : results) {
        result.get();
    }

    require(
        status == std::future_status::ready,
        "Workers did not execute concurrently"
    );

    require(
        started.load() == worker_count,
        "Incorrect active worker count"
    );
}

void test_many_tasks() {
    constexpr std::size_t task_count = 20000;

    concurrency::ThreadPool pool(4, 32);

    std::vector<std::future<std::size_t>> results;

    results.reserve(task_count);

    for (std::size_t i = 0; i < task_count; ++i) {
        results.push_back(
            pool.submit([i] {
                return i + 1;
            })
        );
    }

    for (std::size_t i = 0; i < task_count; ++i) {
        require(
            results[i].get() == i + 1,
            "Incorrect stress test result"
        );
    }

    std::cout
        << "Stress tasks verified: "
        << task_count << '\n';
}

}

int main() {
    try {
        test_invalid_worker_count();
        test_invalid_queue_capacity();
        test_task_result();
        test_void_task();
        test_move_only_callable();
        test_exception_propagation();
        test_close_rejects_new_tasks();
        test_close_drains_pending_tasks();
        test_destructor_drains_tasks();
        test_parallel_execution();
        test_many_tasks();

        std::cout
            << "Thread pool tests passed.\n"
            << "Test cases: 11\n";

        return 0;

    } catch (const std::exception& error) {
        std::cerr
            << "Thread pool test failed: "
            << error.what() << '\n';

        return 1;
    }
}