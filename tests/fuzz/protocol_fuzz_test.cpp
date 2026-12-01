#include "random_input.hpp"

#include "network/ethernet.hpp"
#include "network/ipv4.hpp"
#include "network/tcp.hpp"
#include "network/udp.hpp"
#include "network/icmp.hpp"

#include <cstddef>
#include <cstdint>
#include <exception>
#include <iostream>
#include <stdexcept>
#include <vector>

namespace {

constexpr std::uint64_t SEED = 0x5EC0ABCDULL;
constexpr std::size_t ITERATIONS = 30'000;

struct FuzzStatistics {
    std::uint64_t ethernet_calls = 0;
    std::uint64_t ipv4_calls = 0;
    std::uint64_t tcp_calls = 0;
    std::uint64_t udp_calls = 0;
    std::uint64_t icmp_calls = 0;
};

void require(bool condition, const char* message) {
    if (!condition) {
        throw std::runtime_error(message);
    }
}

void exercise_ethernet(
    const std::vector<std::uint8_t>& data,
    FuzzStatistics& stats
) {
    const auto result = network::parse_ethernet(data);

    ++stats.ethernet_calls;

    require(
        result.has_value() ==
            (data.size() >= network::ETHERNET_HEADER_SIZE),
        "Unexpected Ethernet parse result"
    );
}

void exercise_ipv4(
    const std::vector<std::uint8_t>& data,
    std::size_t original_length,
    FuzzStatistics& stats
) {
    const auto result = network::parse_ipv4(
        data,
        original_length
    );

    ++stats.ipv4_calls;

    if (!result) {
        return;
    }

    require(
        result->version == 4,
        "Invalid IPv4 version accepted"
    );

    require(
        result->header_length >=
            network::IPV4_MIN_HEADER_SIZE,
        "IPv4 header below minimum size"
    );

    require(
        result->header_length <=
            network::IPV4_MAX_HEADER_SIZE,
        "IPv4 header above maximum size"
    );

    require(
        result->header_length % 4 == 0,
        "Unaligned IPv4 header length"
    );

    require(
        result->header_length <= data.size(),
        "IPv4 header exceeds captured data"
    );

    require(
        result->total_length >= result->header_length,
        "IPv4 total length below header length"
    );

    require(
        result->total_length <= original_length,
        "IPv4 total length exceeds original data"
    );
}

void exercise_tcp(
    const std::vector<std::uint8_t>& data,
    FuzzStatistics& stats
) {
    const auto result = network::parse_tcp(data);

    ++stats.tcp_calls;

    if (!result) {
        return;
    }

    require(
        result->header_length >=
            network::TCP_MIN_HEADER_SIZE,
        "TCP header below minimum size"
    );

    require(
        result->header_length <=
            network::TCP_MAX_HEADER_SIZE,
        "TCP header above maximum size"
    );

    require(
        result->header_length <= data.size(),
        "TCP header exceeds captured data"
    );

    require(
        result->header_length % 4 == 0,
        "Unaligned TCP header length"
    );

    require(
        result->reserved <= 7,
        "Invalid TCP reserved bits"
    );
}

void exercise_udp(
    const std::vector<std::uint8_t>& data,
    std::size_t original_length,
    FuzzStatistics& stats
) {
    const auto result = network::parse_udp(
        data,
        original_length
    );

    ++stats.udp_calls;

    if (!result) {
        return;
    }

    require(
        data.size() >= network::UDP_HEADER_SIZE,
        "Incomplete UDP header accepted"
    );

    require(
        result->length >= network::UDP_HEADER_SIZE,
        "UDP length below minimum size"
    );

    require(
        result->length <= original_length,
        "UDP length exceeds original data"
    );
}

void exercise_icmp(
    const std::vector<std::uint8_t>& data,
    FuzzStatistics& stats
) {
    const auto result = network::parse_icmp(data);

    ++stats.icmp_calls;

    if (!result) {
        return;
    }

    require(
        data.size() >= network::ICMP_COMMON_HEADER_SIZE,
        "Incomplete ICMP common header accepted"
    );

    if (result->is_echo()) {
        require(
            data.size() >= network::ICMP_ECHO_HEADER_SIZE,
            "Incomplete ICMP echo header accepted"
        );

        require(
            result->code == 0,
            "Invalid ICMP echo code accepted"
        );

        require(
            result->identifier.has_value(),
            "Missing ICMP echo identifier"
        );

        require(
            result->sequence_number.has_value(),
            "Missing ICMP echo sequence number"
        );

        require(
            result->depth ==
                network::ICMPValidationDepth::EchoHeader,
            "Incorrect ICMP echo validation depth"
        );
    } else {
        require(
            result->depth ==
                network::ICMPValidationDepth::CommonHeader,
            "Incorrect ICMP common validation depth"
        );

        require(
            !result->identifier.has_value(),
            "Unexpected ICMP identifier"
        );

        require(
            !result->sequence_number.has_value(),
            "Unexpected ICMP sequence number"
        );
    }
}

void exercise_all(
    const std::vector<std::uint8_t>& data,
    std::size_t original_length,
    FuzzStatistics& stats
) {
    exercise_ethernet(data, stats);
    exercise_ipv4(data, original_length, stats);
    exercise_tcp(data, stats);
    exercise_udp(data, original_length, stats);
    exercise_icmp(data, stats);
}

void test_random_inputs(FuzzStatistics& stats) {
    fuzz::RandomInput random(SEED);

    for (std::size_t i = 0; i < ITERATIONS; ++i) {
        const auto data = random.buffer(0, 1518);

        exercise_all(data, data.size(), stats);
    }
}

void test_short_inputs(FuzzStatistics& stats) {
    fuzz::RandomInput random(SEED + 1);

    for (std::size_t length = 0;
         length <= 64;
         ++length) {

        for (std::size_t i = 0; i < 100; ++i) {
            const auto data = random.bytes(length);

            exercise_all(data, data.size(), stats);
        }
    }
}

void test_capture_metadata(FuzzStatistics& stats) {
    fuzz::RandomInput random(SEED + 2);

    for (std::size_t i = 0; i < ITERATIONS; ++i) {
        const auto data = random.buffer(0, 1518);

        const auto original_length = random.random_size(
            data.size(),
            data.size() + 2048
        );

        exercise_ipv4(data, original_length, stats);
        exercise_udp(data, original_length, stats);
    }
}

}

int main() {
    try {
        FuzzStatistics stats;

        test_random_inputs(stats);
        test_short_inputs(stats);
        test_capture_metadata(stats);

        const auto total =
            stats.ethernet_calls +
            stats.ipv4_calls +
            stats.tcp_calls +
            stats.udp_calls +
            stats.icmp_calls;

        std::cout
            << "Protocol fuzz tests passed.\n"
            << "Ethernet calls: " << stats.ethernet_calls << '\n'
            << "IPv4 calls: " << stats.ipv4_calls << '\n'
            << "TCP calls: " << stats.tcp_calls << '\n'
            << "UDP calls: " << stats.udp_calls << '\n'
            << "ICMP calls: " << stats.icmp_calls << '\n'
            << "Total parser calls: " << total << '\n';

        return 0;

    } catch (const std::exception& error) {
        std::cerr
            << "Protocol fuzz test failed: "
            << error.what() << '\n';

        return 1;
    }
}