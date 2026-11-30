#include "analysis/statistics.hpp"

#include <cmath>
#include <cstdint>
#include <cstdlib>
#include <iostream>
#include <string_view>
#include <vector>

namespace {

using analysis::PacketStatistics;
using network::ParsedPacket;
using network::ParseStatus;

void require(bool condition, std::string_view message) {
    if (!condition) {
        std::cerr << "Test failed: " << message << '\n';
        std::exit(EXIT_FAILURE);
    }
}

bool approximately_equal(double a, double b) {
    return std::abs(a - b) < 1e-9;
}

capture::PcapPacket make_capture(
    std::uint32_t captured_length = 100,
    std::uint32_t original_length = 100
) {
    capture::PcapPacket packet{};

    packet.captured_length = captured_length;
    packet.original_length = original_length;
    packet.data.resize(captured_length);

    return packet;
}

ParsedPacket make_parsed_packet(
    ParseStatus status,
    std::uint8_t protocol = 6
) {
    ParsedPacket packet{status};

    if (status == ParseStatus::InvalidEthernet) {
        return packet;
    }

    packet.ethernet = network::EthernetHeader{};
    packet.ethernet->ether_type = 0x0800;

    if (status == ParseStatus::UnsupportedEtherType) {
        packet.ethernet->ether_type = 0x86DD;
        return packet;
    }

    if (status == ParseStatus::InvalidIPv4) {
        return packet;
    }

    packet.ipv4 = network::IPv4Header{};
    packet.ipv4->protocol = protocol;

    if (status != ParseStatus::Success) {
        return packet;
    }

    switch (protocol) {
        case 6:
            packet.transport = network::TCPHeader{};
            break;

        case 17:
            packet.transport = network::UDPHeader{};
            break;

        case 1:
            packet.transport = network::ICMPHeader{};
            std::get<network::ICMPHeader>(packet.transport).depth =
                network::ICMPValidationDepth::EchoHeader;
            break;

        default:
            require(false, "Unsupported test protocol");
    }

    return packet;
}

std::uint64_t count_unparsed_statuses(
    const PacketStatistics& stats
) {
    return stats.icmp_common_header_only + stats.insufficient_capture + stats.invalid_results + stats.invalid_ethernet
        + stats.unsupported_ether_type
        + stats.invalid_ipv4
        + stats.fragmented_ipv4
        + stats.unsupported_ip_protocol
        + stats.invalid_tcp
        + stats.invalid_udp
        + stats.invalid_icmp;
}

void check_invariants(const PacketStatistics& stats) {
    require(
        stats.total_packets ==
            stats.parsed_packets + stats.unparsed_packets,
        "Packet count invariant violated"
    );

    require(
        stats.parsed_packets ==
            stats.tcp_packets +
            stats.udp_packets +
            stats.icmp_packets,
        "Protocol count invariant violated"
    );

    require(
        stats.unparsed_packets == count_unparsed_statuses(stats),
        "Unparsed status invariant violated"
    );

    require(
        stats.parsed_packets <= stats.ipv4_packets,
        "Parsed count exceeds IPv4 count"
    );

    require(
        stats.ipv4_packets <= stats.ethernet_packets,
        "IPv4 count exceeds Ethernet count"
    );

    require(
        stats.ethernet_packets <= stats.total_packets,
        "Ethernet count exceeds total count"
    );

    require(
        stats.captured_bytes <= stats.original_bytes,
        "Captured bytes exceed original bytes"
    );

    require(
        stats.truncated_captures <= stats.total_packets,
        "Truncated count exceeds total count"
    );

    require(
        stats.success_rate() >= 0.0 &&
        stats.success_rate() <= 100.0,
        "Success rate outside valid range"
    );
}

void test_inconsistent_results() {
    PacketStatistics stats;
    ParsedPacket empty;
    require(!empty.is_valid(), "Default result cannot succeed");
    stats.record(make_capture(), empty);
    auto packet = make_parsed_packet(ParseStatus::Success, 6);
    packet.transport = network::UDPHeader{};
    require(!packet.is_valid(), "Transport mismatch");
    stats.record(make_capture(), packet);
    packet.ethernet.reset();
    stats.record(make_capture(), packet);
    stats.record(make_capture(10, 60), ParsedPacket{ParseStatus::InsufficientCapture});
    require(stats.invalid_results == 3 && stats.insufficient_capture == 1, "Failure breakdown");
    check_invariants(stats);
}

void test_initial_state() {
    const PacketStatistics stats;

    require(stats.total_packets == 0, "Nonzero initial packet count");
    require(stats.captured_bytes == 0, "Nonzero initial captured bytes");
    require(stats.original_bytes == 0, "Nonzero initial original bytes");
    require(stats.truncated_captures == 0, "Nonzero truncation count");

    require(stats.parsed_packets == 0, "Nonzero parsed count");
    require(stats.unparsed_packets == 0, "Nonzero unparsed count");

    require(stats.ethernet_packets == 0, "Nonzero Ethernet count");
    require(stats.ipv4_packets == 0, "Nonzero IPv4 count");

    require(stats.tcp_packets == 0, "Nonzero TCP count");
    require(stats.udp_packets == 0, "Nonzero UDP count");
    require(stats.icmp_packets == 0, "Nonzero ICMP count");

    require(stats.success_rate() == 0.0, "Nonzero initial success rate");

    require(
        stats.average_packet_size() == 0.0,
        "Nonzero initial average packet size"
    );

    check_invariants(stats);
}

void test_valid_tcp() {
    PacketStatistics stats;

    stats.record(
        make_capture(),
        make_parsed_packet(ParseStatus::Success, 6)
    );

    require(stats.total_packets == 1, "Incorrect packet count");
    require(stats.parsed_packets == 1, "Incorrect parsed count");
    require(stats.tcp_packets == 1, "Incorrect TCP count");
    require(stats.udp_packets == 0, "Unexpected UDP count");
    require(stats.icmp_packets == 0, "Unexpected ICMP count");

    require(stats.ethernet_packets == 1, "Incorrect Ethernet count");
    require(stats.ipv4_packets == 1, "Incorrect IPv4 count");
    require(stats.success_rate() == 100.0, "Incorrect success rate");

    check_invariants(stats);
}

void test_valid_udp() {
    PacketStatistics stats;

    stats.record(
        make_capture(),
        make_parsed_packet(ParseStatus::Success, 17)
    );

    require(stats.parsed_packets == 1, "Incorrect parsed count");
    require(stats.udp_packets == 1, "Incorrect UDP count");
    require(stats.tcp_packets == 0, "Unexpected TCP count");
    require(stats.icmp_packets == 0, "Unexpected ICMP count");

    check_invariants(stats);
}

void test_valid_icmp() {
    PacketStatistics stats;

    stats.record(
        make_capture(),
        make_parsed_packet(ParseStatus::Success, 1)
    );

    require(stats.parsed_packets == 1, "Incorrect parsed count");
    require(stats.icmp_packets == 1, "Incorrect ICMP count");
    require(stats.tcp_packets == 0, "Unexpected TCP count");
    require(stats.udp_packets == 0, "Unexpected UDP count");

    check_invariants(stats);
}

void test_all_unparsed_statuses() {
    struct TestCase {
        ParseStatus status;
        std::uint64_t PacketStatistics::* counter;
        std::uint8_t protocol;
        bool has_ethernet;
        bool has_ipv4;
    };

    const std::vector<TestCase> cases{
        {
            ParseStatus::InvalidEthernet,
            &PacketStatistics::invalid_ethernet,
            6, false, false
        },
        {
            ParseStatus::UnsupportedEtherType,
            &PacketStatistics::unsupported_ether_type,
            6, true, false
        },
        {
            ParseStatus::InvalidIPv4,
            &PacketStatistics::invalid_ipv4,
            6, true, false
        },
        {
            ParseStatus::FragmentedIPv4,
            &PacketStatistics::fragmented_ipv4,
            6, true, true
        },
        {
            ParseStatus::UnsupportedIPProtocol,
            &PacketStatistics::unsupported_ip_protocol,
            99, true, true
        },
        {
            ParseStatus::InvalidTCP,
            &PacketStatistics::invalid_tcp,
            6, true, true
        },
        {
            ParseStatus::InvalidUDP,
            &PacketStatistics::invalid_udp,
            17, true, true
        },
        {
            ParseStatus::InvalidICMP,
            &PacketStatistics::invalid_icmp,
            1, true, true
        }
    };

    for (const auto& test : cases) {
        PacketStatistics stats;

        stats.record(
            make_capture(),
            make_parsed_packet(test.status, test.protocol)
        );

        require(stats.total_packets == 1, "Incorrect total count");
        require(stats.parsed_packets == 0, "Unexpected parsed count");
        require(stats.unparsed_packets == 1, "Incorrect unparsed count");

        require(
            stats.*(test.counter) == 1,
            "Incorrect status counter"
        );

        require(
            stats.ethernet_packets ==
                static_cast<std::uint64_t>(test.has_ethernet),
            "Incorrect Ethernet count"
        );

        require(
            stats.ipv4_packets ==
                static_cast<std::uint64_t>(test.has_ipv4),
            "Incorrect IPv4 count"
        );

        require(stats.success_rate() == 0.0, "Incorrect success rate");

        check_invariants(stats);
    }
}

void test_byte_counters() {
    PacketStatistics stats;

    const auto parsed =
        make_parsed_packet(ParseStatus::Success);

    stats.record(make_capture(100, 100), parsed);
    stats.record(make_capture(200, 300), parsed);
    stats.record(make_capture(400, 500), parsed);

    require(stats.captured_bytes == 700, "Incorrect captured bytes");
    require(stats.original_bytes == 900, "Incorrect original bytes");
    require(stats.truncated_captures == 2, "Incorrect truncated count");

    check_invariants(stats);
}

void test_zero_length_capture() {
    PacketStatistics stats;

    stats.record(
        make_capture(0, 0),
        make_parsed_packet(ParseStatus::InvalidEthernet)
    );

    require(stats.total_packets == 1, "Packet must be counted");
    require(stats.captured_bytes == 0, "Incorrect captured bytes");
    require(stats.original_bytes == 0, "Incorrect original bytes");
    require(stats.truncated_captures == 0, "Unexpected truncation");

    require(
        stats.average_packet_size() == 0.0,
        "Incorrect average packet size"
    );

    check_invariants(stats);
}

void test_truncated_capture_with_successful_parsing() {
    PacketStatistics stats;

    stats.record(
        make_capture(100, 1500),
        make_parsed_packet(ParseStatus::Success, 17)
    );

    require(stats.truncated_captures == 1, "Truncation not counted");
    require(stats.parsed_packets == 1, "Parsed packet not counted");
    require(stats.udp_packets == 1, "UDP packet not counted");
    require(stats.success_rate() == 100.0, "Incorrect success rate");

    check_invariants(stats);
}

void test_success_rate() {
    PacketStatistics stats;

    stats.record(
        make_capture(),
        make_parsed_packet(ParseStatus::Success, 6)
    );

    stats.record(
        make_capture(),
        make_parsed_packet(ParseStatus::Success, 17)
    );

    stats.record(
        make_capture(),
        make_parsed_packet(ParseStatus::InvalidIPv4)
    );

    require(
        approximately_equal(
            stats.success_rate(),
            200.0 / 3.0
        ),
        "Incorrect fractional success rate"
    );

    check_invariants(stats);
}

void test_average_packet_size() {
    PacketStatistics stats;

    const auto parsed =
        make_parsed_packet(ParseStatus::Success);

    stats.record(make_capture(100, 200), parsed);
    stats.record(make_capture(101, 300), parsed);

    require(
        approximately_equal(
            stats.average_packet_size(), 100.5
        ),
        "Incorrect average captured packet size"
    );

    check_invariants(stats);
}

void test_mixed_traffic() {
    PacketStatistics stats;

    stats.record(
        make_capture(100, 100),
        make_parsed_packet(ParseStatus::Success, 6)
    );

    stats.record(
        make_capture(200, 200),
        make_parsed_packet(ParseStatus::Success, 17)
    );

    stats.record(
        make_capture(300, 300),
        make_parsed_packet(ParseStatus::Success, 1)
    );

    stats.record(
        make_capture(50, 100),
        make_parsed_packet(ParseStatus::InvalidTCP)
    );

    stats.record(
        make_capture(10, 10),
        make_parsed_packet(ParseStatus::InvalidEthernet)
    );

    require(stats.total_packets == 5, "Incorrect total packets");
    require(stats.parsed_packets == 3, "Incorrect parsed packets");
    require(stats.unparsed_packets == 2, "Incorrect unparsed packets");

    require(stats.tcp_packets == 1, "Incorrect TCP packets");
    require(stats.udp_packets == 1, "Incorrect UDP packets");
    require(stats.icmp_packets == 1, "Incorrect ICMP packets");

    require(stats.ethernet_packets == 4, "Incorrect Ethernet packets");
    require(stats.ipv4_packets == 4, "Incorrect IPv4 packets");

    require(stats.captured_bytes == 660, "Incorrect captured bytes");
    require(stats.original_bytes == 710, "Incorrect original bytes");
    require(stats.truncated_captures == 1, "Incorrect truncated count");

    require(stats.invalid_tcp == 1, "Incorrect invalid TCP count");

    require(
        stats.invalid_ethernet == 1,
        "Incorrect invalid Ethernet count"
    );

    require(
        approximately_equal(stats.success_rate(), 60.0),
        "Incorrect mixed traffic success rate"
    );

    require(
        approximately_equal(stats.average_packet_size(), 132.0),
        "Incorrect mixed traffic average packet size"
    );

    check_invariants(stats);
}

void test_repeated_records() {
    PacketStatistics stats;

    const auto captured = make_capture(100, 100);
    const auto parsed =
        make_parsed_packet(ParseStatus::Success, 6);

    constexpr std::uint64_t iterations = 10000;

    for (std::uint64_t i = 0; i < iterations; ++i) {
        stats.record(captured, parsed);
        check_invariants(stats);
    }

    require(
        stats.total_packets == iterations,
        "Incorrect accumulated packet count"
    );

    require(
        stats.tcp_packets == iterations,
        "Incorrect accumulated TCP count"
    );

    require(
        stats.captured_bytes == iterations * 100,
        "Incorrect accumulated byte count"
    );
}

void test_large_byte_counters() {
    PacketStatistics stats;

    const auto captured = make_capture(65535, 65535);
    const auto parsed =
        make_parsed_packet(ParseStatus::Success, 6);

    constexpr std::uint64_t iterations = 100000;

    for (std::uint64_t i = 0; i < iterations; ++i) {
        stats.record(captured, parsed);
    }

    constexpr std::uint64_t expected =
        iterations * 65535ULL;

    require(
        stats.captured_bytes == expected,
        "Captured byte counter overflowed"
    );

    require(
        stats.original_bytes == expected,
        "Original byte counter overflowed"
    );

    require(
        stats.captured_bytes > 0xFFFFFFFFULL,
        "Test must exceed the 32-bit integer limit"
    );

    check_invariants(stats);
}

void test_independent_statistics() {
    PacketStatistics first;
    PacketStatistics second;

    first.record(
        make_capture(),
        make_parsed_packet(ParseStatus::Success)
    );

    require(first.total_packets == 1, "Incorrect first instance count");
    require(second.total_packets == 0, "Instances must be independent");

    check_invariants(first);
    check_invariants(second);
}

}

int main() {
    test_inconsistent_results();
    test_initial_state();
    test_valid_tcp();
    test_valid_udp();
    test_valid_icmp();
    test_all_unparsed_statuses();
    test_byte_counters();
    test_zero_length_capture();
    test_truncated_capture_with_successful_parsing();
    test_success_rate();
    test_average_packet_size();
    test_mixed_traffic();
    test_repeated_records();
    test_large_byte_counters();
    test_independent_statistics();

    std::cout << "All statistics tests passed.\n";

    return EXIT_SUCCESS;
}