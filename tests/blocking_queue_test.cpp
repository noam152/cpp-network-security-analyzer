#include "concurrency/blocking_queue.hpp"

#include <atomic>
#include <chrono>
#include <cstddef>
#include <exception>
#include <future>
#include <iostream>
#include <memory>
#include <stdexcept>
#include <thread>
#include <vector>

namespace {

using namespace std::chrono_literals;

void require(bool condition, const char* message) {
    if (!condition) {
        throw std::runtime_error(message);
    }
}

void test_invalid_capacity() {
    bool rejected = false;

    try {
        concurrency::BlockingQueue<int> queue(0);

    } catch (const std::invalid_argument&) {
        rejected = true;
    }

    require(rejected, "Zero capacity accepted");
}

void test_fifo_order() {
    concurrency::BlockingQueue<int> queue(3);

    require(queue.push(10), "First push failed");
    require(queue.push(20), "Second push failed");
    require(queue.push(30), "Third push failed");

    require(queue.size() == 3, "Incorrect queue size");

    require(queue.pop() == 10, "Incorrect first item");
    require(queue.pop() == 20, "Incorrect second item");
    require(queue.pop() == 30, "Incorrect third item");

    require(queue.empty(), "Queue should be empty");
}

void test_move_only_elements() {
    concurrency::BlockingQueue<
        std::unique_ptr<int>
    > queue(2);

    require(
        queue.push(std::make_unique<int>(42)),
        "Move-only push failed"
    );

    auto result = queue.pop();

    require(result.has_value(), "Missing element");
    require(**result == 42, "Incorrect element value");
}

void test_close_and_drain() {
    concurrency::BlockingQueue<int> queue(2);

    require(queue.push(1), "Push failed");
    require(queue.push(2), "Push failed");

    queue.close();

    require(queue.is_closed(), "Queue is not closed");

    require(
        !queue.push(3),
        "Closed queue accepted an element"
    );

    require(queue.pop() == 1, "First item lost");
    require(queue.pop() == 2, "Second item lost");

    require(
        !queue.pop().has_value(),
        "Closed empty queue returned an item"
    );

    queue.close();

    require(queue.is_closed(), "Repeated close failed");
}

void test_blocked_consumer() {
    concurrency::BlockingQueue<int> queue(1);

    std::promise<void> started;

    auto ready = started.get_future();

    auto consumer = std::async(
        std::launch::async,
        [&] {
            started.set_value();

            return queue.pop();
        }
    );

    ready.get();

    const auto waiting =
        consumer.wait_for(20ms) ==
        std::future_status::timeout;

    const auto pushed = queue.push(42);

    queue.close();

    const auto result = consumer.get();

    require(waiting, "Consumer did not wait");
    require(pushed, "Producer failed");
    require(result == 42, "Consumer received wrong item");
}

void test_blocked_producer() {
    concurrency::BlockingQueue<int> queue(1);

    require(queue.push(1), "Initial push failed");

    std::promise<void> started;

    auto ready = started.get_future();

    auto producer = std::async(
        std::launch::async,
        [&] {
            started.set_value();

            return queue.push(2);
        }
    );

    ready.get();

    const auto waiting =
        producer.wait_for(20ms) ==
        std::future_status::timeout;

    const auto first = queue.pop();

    const auto pushed = producer.get();

    queue.close();

    const auto second = queue.pop();

    require(waiting, "Producer did not wait");
    require(first == 1, "Incorrect first item");
    require(pushed, "Blocked producer failed");
    require(second == 2, "Incorrect second item");
}

void test_close_wakes_consumer() {
    concurrency::BlockingQueue<int> queue(1);

    auto consumer = std::async(
        std::launch::async,
        [&] {
            return queue.pop();
        }
    );

    queue.close();

    require(
        !consumer.get().has_value(),
        "Consumer did not observe closure"
    );
}

void test_close_wakes_producer() {
    concurrency::BlockingQueue<int> queue(1);

    require(queue.push(1), "Initial push failed");

    auto producer = std::async(
        std::launch::async,
        [&] {
            return queue.push(2);
        }
    );

    queue.close();

    require(
        !producer.get(),
        "Producer did not observe closure"
    );

    require(queue.pop() == 1, "Existing item lost");
}

void test_multiple_producers_and_consumers() {
    constexpr std::size_t producer_count = 4;
    constexpr std::size_t consumer_count = 4;
    constexpr std::size_t items_per_producer = 5000;

    constexpr std::size_t total_items =
        producer_count * items_per_producer;

    concurrency::BlockingQueue<std::size_t> queue(32);

    std::vector<std::atomic<unsigned int>> seen(
        total_items
    );

    for (auto& counter : seen) {
        counter.store(0, std::memory_order_relaxed);
    }

    std::atomic<std::size_t> consumed{0};
    std::atomic<bool> failed{false};

    std::vector<std::jthread> producers;
    std::vector<std::jthread> consumers;

    producers.reserve(producer_count);
    consumers.reserve(consumer_count);

    try {
        for (std::size_t i = 0;
             i < consumer_count;
             ++i) {

            consumers.emplace_back([&] {
                while (auto item = queue.pop()) {
                    if (*item >= total_items) {
                        failed.store(true);

                        continue;
                    }

                    seen[*item].fetch_add(
                        1,
                        std::memory_order_relaxed
                    );

                    consumed.fetch_add(
                        1,
                        std::memory_order_relaxed
                    );
                }
            });
        }

        for (std::size_t i = 0;
             i < producer_count;
             ++i) {

            producers.emplace_back([&, i] {
                for (std::size_t j = 0;
                     j < items_per_producer;
                     ++j) {

                    const auto item =
                        i * items_per_producer + j;

                    if (!queue.push(item)) {
                        failed.store(true);

                        return;
                    }
                }
            });
        }

    } catch (...) {
        queue.close();

        throw;
    }

    for (auto& producer : producers) {
        producer.join();
    }

    queue.close();

    for (auto& consumer : consumers) {
        consumer.join();
    }

    require(!failed.load(), "Concurrent operation failed");

    require(
        consumed.load() == total_items,
        "Incorrect consumed item count"
    );

    for (const auto& counter : seen) {
        require(
            counter.load() == 1,
            "Missing or duplicated item"
        );
    }

    require(queue.empty(), "Queue was not drained");

    std::cout
        << "Concurrent items verified: "
        << total_items << '\n';
}

}

int main() {
    try {
        test_invalid_capacity();
        test_fifo_order();
        test_move_only_elements();
        test_close_and_drain();
        test_blocked_consumer();
        test_blocked_producer();
        test_close_wakes_consumer();
        test_close_wakes_producer();
        test_multiple_producers_and_consumers();

        std::cout
            << "Blocking queue tests passed.\n"
            << "Test cases: 9\n";

        return 0;

    } catch (const std::exception& error) {
        std::cerr
            << "Blocking queue test failed: "
            << error.what() << '\n';

        return 1;
    }
}