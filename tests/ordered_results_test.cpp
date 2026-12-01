#include "concurrency/ordered_results.hpp"

#include <cstddef>
#include <exception>
#include <future>
#include <iostream>
#include <stdexcept>
#include <utility>

namespace {

using concurrency::OrderedResults;
using concurrency::PacketResult;
using concurrency::SequenceNumber;

void require(bool condition, const char* message) {
    if (!condition) {
        throw std::runtime_error(message);
    }
}

template <typename Exception, typename Function>
void require_throws(
    Function&& function,
    const char* message
) {
    bool caught = false;

    try {
        std::forward<Function>(function)();

    } catch (const Exception&) {
        caught = true;
    }

    require(caught, message);
}

PacketResult make_result(SequenceNumber sequence) {
    return PacketResult{
        sequence,
        capture::PcapPacket{},
        network::ParsedPacket{
            network::ParseStatus::InvalidEthernet
        }
    };
}

std::future<PacketResult> make_ready_future(
    SequenceNumber sequence
) {
    std::promise<PacketResult> promise;

    auto future = promise.get_future();

    promise.set_value(make_result(sequence));

    return future;
}

void test_invalid_capacity() {
    require_throws<std::invalid_argument>(
        [] {
            OrderedResults results(0);
        },
        "Zero capacity accepted"
    );
}

void test_empty_buffer() {
    OrderedResults results(4);

    require(results.empty(), "Buffer is not empty");
    require(!results.full(), "Empty buffer is full");
    require(results.size() == 0, "Incorrect size");

    require(
        !results.pop().has_value(),
        "Empty buffer returned a result"
    );

    require(
        results.next_sequence() == 0,
        "Incorrect initial sequence"
    );
}

void test_sequential_results() {
    OrderedResults results(4);

    for (SequenceNumber i = 0; i < 4; ++i) {
        results.push(i, make_ready_future(i));
    }

    require(results.full(), "Buffer should be full");

    for (SequenceNumber i = 0; i < 4; ++i) {
        const auto result = results.pop();

        require(result.has_value(), "Missing result");

        require(
            result->sequence == i,
            "Incorrect result sequence"
        );
    }

    require(results.empty(), "Buffer was not drained");

    require(
        results.next_sequence() == 4,
        "Incorrect next sequence"
    );
}

void test_reverse_completion_order() {
    OrderedResults results(3);

    std::promise<PacketResult> first;
    std::promise<PacketResult> second;
    std::promise<PacketResult> third;

    results.push(0, first.get_future());
    results.push(1, second.get_future());
    results.push(2, third.get_future());

    third.set_value(make_result(2));
    second.set_value(make_result(1));
    first.set_value(make_result(0));

    for (SequenceNumber i = 0; i < 3; ++i) {
        const auto result = results.pop();

        require(result.has_value(), "Missing result");

        require(
            result->sequence == i,
            "Completion order changed output order"
        );
    }

    require(results.empty(), "Buffer was not drained");
}

void test_capacity_limit() {
    OrderedResults results(1);

    results.push(0, make_ready_future(0));

    require(results.full(), "Capacity not enforced");

    require_throws<std::logic_error>(
        [&] {
            results.push(1, make_ready_future(1));
        },
        "Full buffer accepted another result"
    );

    const auto first = results.pop();

    require(
        first && first->sequence == 0,
        "Existing result was lost"
    );

    results.push(1, make_ready_future(1));

    const auto second = results.pop();

    require(
        second && second->sequence == 1,
        "Buffer could not be reused"
    );
}

void test_invalid_future() {
    OrderedResults results(2);

    require_throws<std::invalid_argument>(
        [&] {
            results.push(
                0,
                std::future<PacketResult>{}
            );
        },
        "Invalid future accepted"
    );

    require(results.empty(), "Buffer state changed");

    require(
        results.next_sequence() == 0,
        "Sequence changed after rejected submission"
    );
}

void test_invalid_submission_sequence() {
    OrderedResults results(3);

    require_throws<std::invalid_argument>(
        [&] {
            results.push(1, make_ready_future(1));
        },
        "Nonconsecutive sequence accepted"
    );

    results.push(0, make_ready_future(0));

    require_throws<std::invalid_argument>(
        [&] {
            results.push(0, make_ready_future(0));
        },
        "Duplicate sequence accepted"
    );

    require(
        results.size() == 1,
        "Rejected submission changed buffer size"
    );

    require(
        results.next_sequence() == 1,
        "Incorrect next sequence"
    );
}

void test_invalid_result_sequence() {
    OrderedResults results(2);

    results.push(0, make_ready_future(99));

    require_throws<std::logic_error>(
        [&] {
            static_cast<void>(results.pop());
        },
        "Incorrect result sequence accepted"
    );
}

void test_exception_propagation() {
    OrderedResults results(2);

    std::promise<PacketResult> failed;

    results.push(0, failed.get_future());

    failed.set_exception(
        std::make_exception_ptr(
            std::runtime_error("Expected failure")
        )
    );

    require_throws<std::runtime_error>(
        [&] {
            static_cast<void>(results.pop());
        },
        "Result exception was lost"
    );

    require(
        results.empty(),
        "Failed result was not removed"
    );
}

void test_repeated_buffer_reuse() {
    OrderedResults results(8);

    constexpr SequenceNumber iterations = 1000;

    for (SequenceNumber i = 0;
         i < iterations;
         ++i) {

        results.push(i, make_ready_future(i));

        const auto result = results.pop();

        require(
            result && result->sequence == i,
            "Incorrect sequence during reuse"
        );
    }

    require(results.empty(), "Buffer was not drained");

    require(
        results.next_sequence() == iterations,
        "Incorrect final sequence"
    );
}

}

int main() {
    try {
        test_invalid_capacity();
        test_empty_buffer();
        test_sequential_results();
        test_reverse_completion_order();
        test_capacity_limit();
        test_invalid_future();
        test_invalid_submission_sequence();
        test_invalid_result_sequence();
        test_exception_propagation();
        test_repeated_buffer_reuse();

        std::cout
            << "Ordered results tests passed.\n"
            << "Test cases: 10\n";

        return 0;

    } catch (const std::exception& error) {
        std::cerr
            << "Ordered results test failed: "
            << error.what() << '\n';

        return 1;
    }
}