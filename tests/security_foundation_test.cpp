#include "security/alert.hpp"
#include "security/config.hpp"
#include "security/timestamp.hpp"
#include "security/sliding_window.hpp"
#include "security/unique_port_window.hpp"
#include "security/ip_key.hpp"

#include <chrono>
#include <cstdint>
#include <iostream>
#include <limits>
#include <stdexcept>
#include <string>
#include <string_view>

namespace {

using namespace std::chrono_literals;

using capture::PcapPacket;
using capture::TimestampPrecision;
using security::SlidingWindow;
using security::normalize_timestamp;

void require(bool condition, std::string_view message) {
    if (!condition) {
        throw std::runtime_error(std::string(message));
    }
}

void test_microsecond_timestamp() {
    PcapPacket packet{};
    packet.timestamp_seconds = 12;
    packet.timestamp_fraction = 500'000;

    const auto timestamp = normalize_timestamp(
        packet,
        TimestampPrecision::Microseconds
    );

    require(
        timestamp == 12'500'000'000ULL,
        "Incorrect microsecond normalization"
    );
}

void test_nanosecond_timestamp() {
    PcapPacket packet{};
    packet.timestamp_seconds = 12;
    packet.timestamp_fraction = 123'456'789;

    const auto timestamp = normalize_timestamp(
        packet,
        TimestampPrecision::Nanoseconds
    );

    require(
        timestamp == 12'123'456'789ULL,
        "Incorrect nanosecond normalization"
    );
}

void test_timestamp_precision_equivalence() {
    PcapPacket micro{};
    micro.timestamp_seconds = 12;
    micro.timestamp_fraction = 500'000;

    PcapPacket nano{};
    nano.timestamp_seconds = 12;
    nano.timestamp_fraction = 500'000'000;

    const auto micro_result = normalize_timestamp(
        micro,
        TimestampPrecision::Microseconds
    );

    const auto nano_result = normalize_timestamp(
        nano,
        TimestampPrecision::Nanoseconds
    );

    require(
        micro_result.has_value() &&
        nano_result.has_value() &&
        micro_result == nano_result,
        "Equivalent timestamps must match"
    );
}

void test_zero_timestamp() {
    PcapPacket packet{};

    require(
        normalize_timestamp(
            packet,
            TimestampPrecision::Microseconds
        ) == 0,
        "Incorrect zero microsecond timestamp"
    );

    require(
        normalize_timestamp(
            packet,
            TimestampPrecision::Nanoseconds
        ) == 0,
        "Incorrect zero nanosecond timestamp"
    );
}

void test_maximum_timestamp() {
    PcapPacket packet{};

    packet.timestamp_seconds =
        std::numeric_limits<std::uint32_t>::max();

    packet.timestamp_fraction = 999'999'999;

    require(
        normalize_timestamp(
            packet,
            TimestampPrecision::Nanoseconds
        ) == 4'294'967'295'999'999'999ULL,
        "Incorrect maximum nanosecond timestamp"
    );

    packet.timestamp_fraction = 999'999;

    require(
        normalize_timestamp(
            packet,
            TimestampPrecision::Microseconds
        ) == 4'294'967'295'999'999'000ULL,
        "Incorrect maximum microsecond timestamp"
    );
}

void test_invalid_timestamp_fraction() {
    PcapPacket packet{};

    packet.timestamp_fraction = 1'000'000;

    require(
        !normalize_timestamp(
            packet,
            TimestampPrecision::Microseconds
        ).has_value(),
        "Invalid microsecond fraction accepted"
    );

    packet.timestamp_fraction = 1'000'000'000;

    require(
        !normalize_timestamp(
            packet,
            TimestampPrecision::Nanoseconds
        ).has_value(),
        "Invalid nanosecond fraction accepted"
    );
}

void test_empty_window() {
    SlidingWindow window{10ns};

    require(window.empty(), "Window must start empty");
    require(window.size() == 0, "Initial size must be zero");
}

void test_add_events() {
    SlidingWindow window{10ns};

    require(window.add(1), "First event rejected");
    require(window.add(2), "Second event rejected");
    require(window.add(3), "Third event rejected");

    require(window.size() == 3, "Incorrect event count");
}

void test_expired_events() {
    SlidingWindow window{10ns};

    require(window.add(2), "Event rejected");
    require(window.add(5), "Event rejected");
    require(window.add(9), "Event rejected");
    require(window.add(12), "Event rejected");
    require(window.add(14), "Event rejected");
    require(window.add(18), "Event rejected");

    require(
        window.size() == 4,
        "Expired events were not removed correctly"
    );
}

void test_exact_window_boundary() {
    SlidingWindow window{10ns};

    require(window.add(5), "Event rejected");
    require(window.advance(14), "Advance rejected");

    require(
        window.size() == 1,
        "Event expired too early"
    );

    require(window.advance(15), "Advance rejected");

    require(
        window.empty(),
        "Event at the excluded boundary must expire"
    );
}

void test_identical_timestamps() {
    SlidingWindow window{10ns};

    require(window.add(5), "Event rejected");
    require(window.add(5), "Equal timestamp rejected");
    require(window.add(5), "Equal timestamp rejected");

    require(
        window.size() == 3,
        "Equal timestamps must count separately"
    );
}

void test_out_of_order_event() {
    SlidingWindow window{10ns};

    require(window.add(10), "Event rejected");
    require(window.add(15), "Event rejected");

    require(
        !window.add(12),
        "Out-of-order event accepted"
    );

    require(
        window.size() == 2,
        "Rejected event changed window size"
    );

    require(
        !window.advance(14),
        "Out-of-order advance accepted"
    );

    require(
        window.size() == 2,
        "Rejected advance changed window size"
    );

    require(window.advance(20), "Valid advance rejected");

    require(
        window.size() == 1,
        "Rejected operation changed time state"
    );
}

void test_advance_without_insertion() {
    SlidingWindow window{10ns};

    require(window.add(1), "Event rejected");
    require(window.add(5), "Event rejected");

    require(window.advance(12), "Advance rejected");

    require(
        window.size() == 1,
        "Advance must expire events without insertion"
    );

    require(window.advance(15), "Advance rejected");

    require(window.empty(), "All events must expire");
}

void test_clear_window() {
    SlidingWindow window{10ns};

    require(window.add(100), "Event rejected");
    require(window.add(105), "Event rejected");

    window.clear();

    require(window.empty(), "Clear did not remove events");

    require(
        window.add(1),
        "Clear did not reset timestamp state"
    );

    require(window.size() == 1, "Incorrect size after clear");
}

void test_invalid_window_duration() {
    bool zero_rejected = false;
    bool negative_rejected = false;

    try {
        SlidingWindow window{0ns};
    } catch (const std::invalid_argument&) {
        zero_rejected = true;
    }

    try {
        SlidingWindow window{-1ns};
    } catch (const std::invalid_argument&) {
        negative_rejected = true;
    }

    require(zero_rejected, "Zero duration accepted");

    require(
        negative_rejected,
        "Negative duration accepted"
    );
}

void test_large_timestamps() {
    SlidingWindow window{10ns};

    constexpr auto max =
        std::numeric_limits<std::uint64_t>::max();

    require(window.add(max - 10), "Event rejected");
    require(window.add(max - 1), "Event rejected");
    require(window.add(max), "Maximum timestamp rejected");

    require(
        window.size() == 2,
        "Incorrect expiration near integer limit"
    );

    require(
        !window.add(0),
        "Timestamp wraparound incorrectly accepted"
    );

    require(
        window.size() == 2,
        "Rejected timestamp changed state"
    );
}

void test_port_occurrences_and_expiration() {
    security::UniquePortWindow window{10ns};
    require(window.empty() && window.unique_count() == 0 && window.event_count() == 0,
            "Port window must start empty");
    require(window.add(0, 80), "First port rejected");
    require(window.add(3, 443), "Second port rejected");
    require(window.add(4, 80), "Repeated port rejected");
    require(window.advance(9), "Advance before boundary rejected");
    require(!window.empty() && window.unique_count() == 2 && window.event_count() == 3,
            "Events must remain until the exact boundary");
    require(window.advance(10), "Boundary advance rejected");
    require(window.unique_count() == 2 && window.event_count() == 2,
            "Expiring one occurrence must retain the repeated port");
    require(window.advance(14), "Final advance rejected");
    require(window.empty() && window.unique_count() == 0 && window.event_count() == 0,
            "Final occurrences must expire");
}

void test_port_timestamp_ties_and_extreme_ports() {
    security::UniquePortWindow window{1ns};
    constexpr auto last_port = std::numeric_limits<std::uint16_t>::max();
    require(window.add(7, 0), "Port zero rejected");
    require(window.add(7, last_port), "Maximum port at identical timestamp rejected");
    require(window.add(7, 0), "Duplicate event rejected");
    require(window.unique_count() == 2 && window.event_count() == 3,
            "Equal timestamps must retain all occurrences");
    require(window.add(8, last_port), "Insertion at boundary rejected");
    require(window.unique_count() == 1 && window.event_count() == 1,
            "Insertion must expire all previous tied events");
}

void test_port_out_of_order() {
    security::UniquePortWindow window{10ns};
    require(window.add(4, 53), "Initial port rejected");
    require(window.advance(12), "Advance rejected");
    require(!window.advance(8), "Backward advance accepted");
    require(!window.add(9, 443), "Backward insertion accepted");
    require(!window.add(11, 53), "Rejected operation moved the time backward");
    require(window.unique_count() == 1 && window.event_count() == 1,
            "Rejected operations changed counts");
    require(window.advance(14), "Valid advance after rejection failed");
    require(window.empty() && window.unique_count() == 0, "Original occurrence did not expire");
}

void test_port_clear_and_reuse() {
    security::UniquePortWindow window{5ns};
    require(window.add(99, 80) && window.add(100, 80), "Initial occurrences rejected");
    window.clear();
    require(window.empty() && window.unique_count() == 0 && window.event_count() == 0,
            "Clear must reset both counts");
    require(window.add(0, 80), "Clear must reset time");
    require(window.unique_count() == 1 && window.event_count() == 1, "Incorrect reused counts");
    require(window.advance(5) && window.unique_count() == 0, "Stale reference count after clear");
}

void test_port_invalid_durations() {
    for (const auto duration : {0ns, -1ns}) {
        bool rejected = false;
        try {
            security::UniquePortWindow window{duration};
        } catch (const std::invalid_argument&) {
            rejected = true;
        }
        require(rejected, "Nonpositive port window accepted");
    }
}

void test_port_large_timestamps() {
    constexpr auto max = std::numeric_limits<std::uint64_t>::max();
    security::UniquePortWindow window{10ns};
    require(window.add(max - 10, 53) && window.add(max - 1, 80), "Large timestamps rejected");
    require(window.add(max, 80), "Maximum timestamp rejected");
    require(!window.advance(0), "Timestamp wraparound accepted");
    require(window.unique_count() == 1 && window.event_count() == 2,
            "Incorrect expiration near maximum timestamp");
}

void test_ipv4_packing() {
    require(security::pack_ipv4({0, 0, 0, 0}) == 0, "Incorrect zero IPv4 address");
    require(security::pack_ipv4({255, 255, 255, 255}) == 0xffffffffu, "Incorrect maximum IPv4 address");
    require(security::pack_ipv4({192, 0, 2, 129}) == 0xc0000281u, "Incorrect network byte order");
    require(security::pack_ipv4({1, 128, 0, 2}) == 0x01800002u, "Incorrect second octet");
}

void test_ip_pair_equality_and_hashes() {
    const security::IPv4Address source{192, 0, 2, 1};
    const security::IPv4Address destination{198, 51, 100, 2};
    const security::IpPair forward{source, destination};
    const security::IpPair equal{{192, 0, 2, 1}, {198, 51, 100, 2}};
    require(forward == equal, "Equal IP pairs differ");
    require(forward != security::IpPair{destination, source}, "Direction lost");
    require(forward != security::IpPair{source, source}, "Destination ignored");
    require(forward != security::IpPair{destination, destination}, "Source ignored");
    require(security::IPv4AddressHash{}(source) == security::IPv4AddressHash{}(equal.source),
            "Equal addresses must hash equally");
    require(security::IpPairHash{}(forward) == security::IpPairHash{}(equal),
            "Equal pairs must hash equally");
}


void test_default_configuration() {
    const security::DetectorConfig config{};

    require(
        config.port_scan.threshold == 20 &&
        config.port_scan.window == 10s,
        "Incorrect port scan defaults"
    );

    require(
        config.syn_flood.threshold == 100 &&
        config.syn_flood.window == 1s,
        "Incorrect SYN flood defaults"
    );

    require(
        config.icmp_flood.threshold == 100 &&
        config.icmp_flood.window == 1s,
        "Incorrect ICMP flood defaults"
    );

    require(
        config.malformed_traffic.threshold == 20 &&
        config.malformed_traffic.window == 10s,
        "Incorrect malformed traffic defaults"
    );
}

void test_security_alert() {
    const security::IPv4Address source{192, 0, 2, 1};

    const security::SecurityAlert alert{
        security::AlertType::PortScan,
        security::Severity::Medium,
        1'000,
        source,
        std::nullopt,
        25,
        20
    };

    require(
        alert.type == security::AlertType::PortScan,
        "Incorrect alert type"
    );

    require(
        alert.severity == security::Severity::Medium,
        "Incorrect severity"
    );

    require(
        alert.timestamp_ns == 1'000,
        "Incorrect alert timestamp"
    );

    require(
        alert.source_ip == source,
        "Incorrect source address"
    );

    require(
        !alert.destination_ip.has_value(),
        "Unexpected destination address"
    );

    require(
        alert.observed_count == 25,
        "Incorrect observed count"
    );

    require(
        alert.threshold == 20,
        "Incorrect alert threshold"
    );
}

}

int main() try {
    test_microsecond_timestamp();
    test_nanosecond_timestamp();
    test_timestamp_precision_equivalence();
    test_zero_timestamp();
    test_maximum_timestamp();
    test_invalid_timestamp_fraction();

    test_empty_window();
    test_add_events();
    test_expired_events();
    test_exact_window_boundary();
    test_identical_timestamps();
    test_out_of_order_event();
    test_advance_without_insertion();
    test_clear_window();
    test_invalid_window_duration();
    test_large_timestamps();

    test_port_occurrences_and_expiration();
    test_port_timestamp_ties_and_extreme_ports();
    test_port_out_of_order();
    test_port_clear_and_reuse();
    test_port_invalid_durations();
    test_port_large_timestamps();
    test_ipv4_packing();
    test_ip_pair_equality_and_hashes();

    test_default_configuration();
    test_security_alert();

    std::cout << "All security foundation tests passed.\n";

    return 0;
} catch (const std::exception& error) {
    std::cerr << "Test failed: " << error.what() << '\n';

    return 1;
}