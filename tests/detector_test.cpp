#include "security/detector.hpp"
#include "security/report.hpp"
#include <sstream>

#include <chrono>
#include <iostream>
#include <stdexcept>
#include <string>

namespace {
using namespace std::chrono_literals;
using capture::TimestampPrecision;
using security::DetectorConfig;
using security::SecurityDetector;

void check_stats(const SecurityDetector& detector, std::uint64_t processed,
                 std::uint64_t invalid, std::uint64_t unordered) {
    const auto& s = detector.statistics();
    if (s.processed_packets != processed || s.invalid_timestamps != invalid ||
        s.out_of_order_packets != unordered || s.generated_alerts != 0)
        throw std::runtime_error("Unexpected detector statistics");
}

void expect_invalid(const DetectorConfig& config) {
    try {
        SecurityDetector detector{config};
    } catch (const std::invalid_argument&) {
        return;
    }
    throw std::runtime_error("Invalid configuration accepted");
}

void test_construction() {
    check_stats(SecurityDetector{}, 0, 0, 0);
    DetectorConfig custom{{65536, 1ns}, {3, 2ns}, {4, 3ns}, {5, 4ns}};
    check_stats(SecurityDetector{custom}, 0, 0, 0);
    ++custom.port_scan.threshold;
    expect_invalid(custom);
}

void test_rule_validation() {
    for (auto rule : {&DetectorConfig::port_scan, &DetectorConfig::syn_flood,
                      &DetectorConfig::icmp_flood, &DetectorConfig::malformed_traffic}) {
        DetectorConfig config;
        (config.*rule).threshold = 0;
        expect_invalid(config);
        (config.*rule).threshold = 1;
        for (auto duration : {0ns, -1ns}) {
            (config.*rule).window = duration;
            expect_invalid(config);
        }
    }
}

void test_processing_and_reset() {
    SecurityDetector detector{DetectorConfig{{1, 1ns}, {1, 2ns}, {1, 3ns}, {1, 4ns}}};
    const auto send = [&](std::uint32_t seconds, std::uint32_t fraction, TimestampPrecision unit) {
        capture::PcapPacket packet{};
        packet.timestamp_seconds = seconds;
        packet.timestamp_fraction = fraction;
        if (!detector.process(packet, network::ParsedPacket{}, unit).empty())
            throw std::runtime_error("Unexpected alert");
    };
    const auto us = TimestampPrecision::Microseconds;
    const auto ns = TimestampPrecision::Nanoseconds;
    send(10, 1, us);
    send(10, 1000, ns);
    check_stats(detector, 2, 0, 0);
    send(100, 1000000, us);
    send(100, 1000000000, ns);
    check_stats(detector, 4, 2, 0);
    send(8, 0, ns);
    send(9, 0, ns);
    check_stats(detector, 6, 2, 2);
    send(10, 1000, ns);
    check_stats(detector, 7, 2, 2);
    detector.reset();
    check_stats(detector, 0, 0, 0);
    send(0, 0, ns);
    check_stats(detector, 1, 0, 0);
}

constexpr security::IPv4Address a{192, 0, 2, 1}, b{192, 0, 2, 2}, c{192, 0, 2, 3};

network::ParsedPacket syn(std::uint16_t port, security::IPv4Address source = a,
                          security::IPv4Address destination = b,
                          network::ParseStatus status = network::ParseStatus::Success) {
    network::ParsedPacket packet{status};
    packet.ethernet.emplace().ether_type = 0x0800;
    auto& ip = packet.ipv4.emplace();
    ip.protocol = 6;
    ip.source_ip = source;
    ip.destination_ip = destination;
    auto& tcp = packet.transport.emplace<network::TCPHeader>();
    tcp.destination_port = port;
    tcp.flags = static_cast<std::uint8_t>(network::TCPFlag::SYN);
    return packet;
}

struct ScanTest {
    SecurityDetector detector{DetectorConfig{{2, 10ns}}};

    void send(std::uint32_t fraction, const network::ParsedPacket& packet, bool expect_alert = false) {
        capture::PcapPacket capture{};
        capture.timestamp_seconds = 1;
        capture.timestamp_fraction = fraction;
        const auto before = detector.statistics().generated_alerts;
        const auto alerts = detector.process(capture, packet, TimestampPrecision::Nanoseconds);
        if (alerts.size() != (expect_alert ? 1u : 0u))
            throw std::runtime_error("Unexpected port scan alert count at fraction " + std::to_string(fraction));
        if (detector.statistics().generated_alerts != before + alerts.size())
            throw std::runtime_error("Generated alert statistics disagree with returned alerts");
        if (expect_alert) {
            const auto& alert = alerts.front();
            if (alert.type != security::AlertType::PortScan || alert.severity != security::Severity::Medium ||
                alert.timestamp_ns != 1'000'000'000ULL + fraction || alert.source_ip != packet.ipv4->source_ip ||
                alert.destination_ip != packet.ipv4->destination_ip || alert.observed_count != 2 || alert.threshold != 2)
                throw std::runtime_error("Incorrect port scan alert fields");
        }
    }
};

void test_threshold_and_repeated_ports() {
    ScanTest scan;
    scan.send(0, syn(80));
    auto repeated = syn(80);
    std::get<network::TCPHeader>(repeated.transport).source_port = 12345;
    scan.send(1, repeated);
    scan.send(2, syn(443), true);
    scan.send(3, syn(53));
    scan.send(4, syn(53));
}

void test_independent_pairs() {
    ScanTest scan;
    scan.send(0, syn(80, a, b));
    scan.send(1, syn(81, a, c));
    scan.send(2, syn(82, c, b));
    scan.send(3, syn(83, b, a));
    scan.send(4, syn(84, a, b), true);
    scan.send(5, syn(84, a, c), true);
    scan.send(6, syn(84, c, b), true);
    scan.send(7, syn(84, b, a), true);
}

void test_port_scan_filters() {
    ScanTest scan;
    scan.send(0, syn(80));
    auto packet = syn(81);
    auto& tcp = std::get<network::TCPHeader>(packet.transport);
    tcp.flags = 0x12; // SYN + ACK
    scan.send(1, packet);
    tcp.flags = 0x10; // ACK
    scan.send(2, packet);
    packet.ipv4->protocol = 17;
    packet.transport.emplace<network::UDPHeader>().destination_port = 81;
    scan.send(3, packet);
    packet.ipv4->protocol = 1;
    auto& echo = packet.transport.emplace<network::ICMPHeader>();
    echo.type = 8;
    echo.depth = network::ICMPValidationDepth::EchoHeader;
    scan.send(4, packet);
    scan.send(5, syn(81, a, b, network::ParseStatus::InsufficientCapture));
    scan.send(6, syn(81), true);
}

void test_port_scan_boundary_and_rearm() {
    ScanTest scan;
    scan.send(0, syn(80));
    scan.send(1, syn(81), true);
    scan.send(2, syn(82));
    scan.send(10, syn(82));       // Port 80 expired; two distinct ports remain.
    scan.send(11, syn(83), true); // Port 81 expires exactly now, leaving only 82.
}

void test_port_scan_rejected_times_and_reset() {
    ScanTest scan;
    scan.send(5, syn(80));
    scan.send(4, syn(81));
    scan.send(1'000'000'000, syn(82));
    scan.send(6, syn(80));
    scan.send(7, syn(83), true);
    scan.detector.reset();
    check_stats(scan.detector, 0, 0, 0);
    scan.send(7, syn(84));
    scan.send(8, syn(85), true);
}

struct FloodTest {
    SecurityDetector detector{DetectorConfig{{20, 10ns}, {2, 10ns}}};
    security::AlertType expected_type = security::AlertType::SynFlood;

    auto process(std::uint32_t ns, const network::ParsedPacket& packet) {
        capture::PcapPacket record{};
        record.timestamp_seconds = 1;
        record.timestamp_fraction = ns;
        const auto before = detector.statistics().generated_alerts;
        auto alerts = detector.process(record, packet, TimestampPrecision::Nanoseconds);
        if (detector.statistics().generated_alerts != before + alerts.size())
            throw std::runtime_error("Incorrect cumulative alert count");
        return alerts;
    }

    void send(std::uint32_t ns, const network::ParsedPacket& packet, bool expected = false) {
        const auto alerts = process(ns, packet);
        if (alerts.size() != (expected ? 1u : 0u))
            throw std::runtime_error("Unexpected flood alert count at " + std::to_string(ns));
        if (expected) {
            const auto& alert = alerts.front();
            if (alert.type != expected_type || alert.severity != security::Severity::High ||
                alert.source_ip.has_value() || alert.destination_ip != packet.ipv4->destination_ip ||
                alert.threshold != 2 || alert.observed_count != 2 || alert.timestamp_ns != 1'000'000'000ULL + ns)
                throw std::runtime_error("Incorrect flood alert fields");
        }
    }
};

void test_flood_destination_aggregation() {
    FloodTest flood;
    flood.send(0, syn(80, a, b));
    flood.send(1, syn(80, a, c));
    flood.send(2, syn(80, c, b), true);
    flood.send(3, syn(80, b, c), true);
}

void test_flood_filters() {
    FloodTest flood;
    flood.send(0, syn(80));
    auto packet = syn(80);
    std::get<network::TCPHeader>(packet.transport).flags = 0x12;
    flood.send(1, packet);
    std::get<network::TCPHeader>(packet.transport).flags = 0x10;
    flood.send(2, packet);
    packet.ipv4->protocol = 17;
    packet.transport.emplace<network::UDPHeader>();
    flood.send(3, packet);
    flood.send(4, syn(80, a, b, network::ParseStatus::InvalidTCP));
    flood.send(5, syn(80), true);
}

void test_flood_boundary_and_rearm() {
    FloodTest flood;
    flood.send(0, syn(80));
    flood.send(9, syn(80), true);
    flood.send(10, syn(80), true); // The first event expires before insertion.
    flood.send(11, syn(80));
    flood.send(12, syn(80));
}

void test_flood_rejected_times_and_reset() {
    FloodTest flood;
    flood.send(5, syn(80));
    flood.send(4, syn(80));
    flood.send(1'000'000'000, syn(80));
    check_stats(flood.detector, 3, 1, 1);
    flood.send(6, syn(80), true);
    flood.detector.reset();
    check_stats(flood.detector, 0, 0, 0);
    flood.send(0, syn(80));
    flood.send(10, syn(80)); // The custom 10 ns window still applies.
    flood.send(11, syn(80), true);
}

void test_simultaneous_scan_and_flood() {
    FloodTest both{SecurityDetector{DetectorConfig{{2, 10ns}, {2, 10ns}}}};
    both.send(0, syn(80));
    const auto alerts = both.process(1, syn(81));
    bool scan = false;
    bool flood = false;
    for (const auto& alert : alerts) {
        scan |= alert.type == security::AlertType::PortScan;
        flood |= alert.type == security::AlertType::SynFlood;
    }
    if (alerts.size() != 2 || !scan || !flood)
        throw std::runtime_error("Expected one port scan and one SYN flood alert");
}

FloodTest icmp_fixture() {
    return {SecurityDetector{DetectorConfig{{2, 10ns}, {2, 10ns}, {2, 10ns}}},
            security::AlertType::IcmpFlood};
}

network::ParsedPacket echo_request(security::IPv4Address source = a, security::IPv4Address destination = b,
                                   network::ParseStatus status = network::ParseStatus::Success) {
    auto packet = syn(0, source, destination, status);
    packet.ipv4->protocol = 1;
    auto& echo = packet.transport.emplace<network::ICMPHeader>();
    echo.type = 8;
    echo.depth = network::ICMPValidationDepth::EchoHeader;
    echo.identifier = 41;
    echo.sequence_number = 1;
    return packet;
}

void test_icmp_destinations() {
    auto flood = icmp_fixture();
    flood.send(0, echo_request(a, b));
    flood.send(1, echo_request(a, c));
    flood.send(2, echo_request(c, b), true);
    flood.send(3, echo_request(a, c), true);
}

void test_icmp_filters() {
    auto flood = icmp_fixture();
    flood.send(0, echo_request());
    auto packet = echo_request();
    auto& header = std::get<network::ICMPHeader>(packet.transport);
    header.type = 0;
    flood.send(1, packet);
    header.type = 3;
    flood.send(2, packet);
    header.type = 8;
    header.code = 1;
    flood.send(3, packet);
    for (const auto status : {network::ParseStatus::InvalidICMP, network::ParseStatus::ICMPCommonHeaderOnly,
                              network::ParseStatus::InsufficientCapture})
        flood.send(4, echo_request(a, b, status));
    flood.send(5, syn(80));
    packet.ipv4->protocol = 17;
    packet.transport.emplace<network::UDPHeader>();
    flood.send(6, packet);
    flood.send(7, echo_request(), true);
}

void test_icmp_boundary_and_rearm() {
    auto flood = icmp_fixture();
    flood.send(0, echo_request());
    flood.send(9, echo_request(), true);
    flood.send(10, echo_request(), true); // First event expires at exactly 10 ns.
    flood.send(11, echo_request());
    flood.send(12, echo_request());
}

void test_icmp_rejected_times_and_reset() {
    auto flood = icmp_fixture();
    flood.send(5, echo_request());
    flood.send(4, echo_request());
    flood.send(1'000'000'000, echo_request());
    check_stats(flood.detector, 3, 1, 1);
    flood.send(6, echo_request(), true);
    flood.detector.reset();
    check_stats(flood.detector, 0, 0, 0);
    flood.send(6, echo_request());
    flood.send(16, echo_request());
    flood.send(17, echo_request(), true);
}

void test_icmp_and_tcp_rule_independence() {
    auto flood = icmp_fixture();
    flood.send(0, syn(80));
    flood.send(1, echo_request());
    flood.send(2, echo_request(), true);
    const auto alerts = flood.process(3, syn(81));
    bool scan = false;
    bool syn_flood = false;
    for (const auto& alert : alerts) {
        scan |= alert.type == security::AlertType::PortScan;
        syn_flood |= alert.type == security::AlertType::SynFlood;
    }
    if (alerts.size() != 2 || !scan || !syn_flood || flood.detector.statistics().generated_alerts != 3)
        throw std::runtime_error("Expected independent ICMP, port scan and SYN flood alerts");
}

using Status = network::ParseStatus;

void check(bool condition, const char* message) {
    if (!condition) throw std::runtime_error(message);
}

DetectorConfig resource_config() {
    return DetectorConfig{{2, 10ns}, {2, 10ns}, {2, 10ns}, {2, 10ns}};
}

void resources(const SecurityDetector& detector, std::size_t states, std::size_t events,
               std::uint64_t state_drops = 0, std::uint64_t event_drops = 0) {
    const auto& s = detector.statistics();
    check(s.tracked_states == states, "Incorrect keyed state count");
    check(s.tracked_events == events, "Incorrect stored event count");
    check(s.state_limit_drops == state_drops, "Incorrect state-limit drops");
    check(s.event_limit_drops == event_drops, "Incorrect event-limit drops");
}

void test_malformed_classification() {
    auto config = resource_config();
    config.malformed_traffic.threshold = 5;
    FloodTest test{SecurityDetector{config}};
    for (auto status : {Status::UnsupportedEtherType, Status::UnsupportedIPProtocol,
                        Status::FragmentedIPv4, Status::InsufficientCapture,
                        Status::ICMPCommonHeaderOnly, Status::InvalidResult}) {
        check(test.process(0, network::ParsedPacket{status}).empty(), "Excluded status alerted");
        resources(test.detector, 0, 0);
    }
    std::size_t count = 0;
    for (auto status : {Status::InvalidEthernet, Status::InvalidIPv4, Status::InvalidTCP,
                        Status::InvalidUDP, Status::InvalidICMP}) {
        ++count;
        // Different endpoints must contribute to the same global count.
        auto packet = syn(80, count % 2 ? a : c, count % 2 ? b : a, status);
        auto alerts = test.process(1, packet);
        resources(test.detector, 0, count);
        check(alerts.size() == (count == 5 ? 1u : 0u), "Malformed threshold crossing");
        if (!alerts.empty()) {
            const auto& alert = alerts.front();
            check(alert.type == security::AlertType::MalformedTraffic &&
                  alert.severity == security::Severity::Medium && !alert.source_ip && !alert.destination_ip &&
                  alert.timestamp_ns == 1'000'000'001 && alert.observed_count == 5 && alert.threshold == 5,
                  "Malformed alert fields");
        }
    }
}

void test_malformed_lifecycle() {
    FloodTest test{SecurityDetector{resource_config()}};
    const network::ParsedPacket bad{Status::InvalidEthernet};
    check(test.process(4, bad).empty(), "Early malformed alert");
    check(test.process(3, bad).empty() && test.process(1'000'000'000, bad).empty(), "Rejected time alerted");
    resources(test.detector, 0, 1);
    check_stats(test.detector, 3, 1, 1);
    check(test.process(13, bad).size() == 1, "Malformed threshold missed");
    check(test.process(14, bad).size() == 1, "Malformed boundary failed to rearm");
    check(test.process(15, bad).empty(), "Duplicate malformed alert");
    test.detector.reset();
    check(test.process(0, bad).empty() && test.process(1, bad).size() == 1, "Malformed reset failed");
}

void test_resource_configuration() {
    auto boundary = resource_config();
    boundary.max_total_events = 2;
    boundary.max_states_per_rule = boundary.cleanup_interval_packets = 1;
    resources(SecurityDetector{boundary}, 0, 0);
    for (auto limit : {&DetectorConfig::max_total_events, &DetectorConfig::max_states_per_rule,
                       &DetectorConfig::cleanup_interval_packets}) {
        auto config = boundary;
        config.*limit = 0;
        expect_invalid(config);
    }
    for (auto rule : {&DetectorConfig::port_scan, &DetectorConfig::syn_flood,
                      &DetectorConfig::icmp_flood, &DetectorConfig::malformed_traffic}) {
        auto config = boundary;
        (config.*rule).threshold = 3;
        expect_invalid(config);
    }
}

void test_rule_state_limits_and_reset() {
    auto config = resource_config();
    config.max_states_per_rule = 1;
    config.max_total_events = 4;
    FloodTest test{SecurityDetector{config}};
    test.process(0, syn(80));
    resources(test.detector, 2, 2);
    test.process(1, echo_request());
    resources(test.detector, 3, 3);
    test.process(2, syn(81, a, c)); // Both keyed TCP maps are full.
    resources(test.detector, 3, 3, 2);
    test.process(3, echo_request(a, c));
    resources(test.detector, 3, 3, 3);
    test.process(4, network::ParsedPacket{Status::InvalidIPv4});
    resources(test.detector, 3, 4, 3);
    test.process(5, syn(81));
    resources(test.detector, 3, 4, 3, 2);
    test.detector.reset();
    resources(test.detector, 0, 0);
    check(test.process(0, syn(80, a, c)).empty(), "Residual TCP state after reset");
    test.process(1, echo_request(a, c));
    test.process(2, network::ParsedPacket{Status::InvalidIPv4});
    resources(test.detector, 3, 4);
}

void test_shared_budget_partial_admission() {
    auto config = resource_config();
    config.max_total_events = 5;
    FloodTest test{SecurityDetector{config}};
    test.process(0, syn(80));
    test.process(1, network::ParsedPacket{Status::InvalidTCP});
    test.process(2, echo_request());
    resources(test.detector, 3, 4);
    auto alerts = test.process(3, syn(81)); // One free slot for two observations.
    check(alerts.size() == 1, "Partial admission must produce one threshold crossing");
    resources(test.detector, 3, 5, 0, 1);
    test.process(4, echo_request(a, c)); // New key must not allocate an empty state.
    test.process(5, network::ParsedPacket{Status::InvalidUDP});
    resources(test.detector, 3, 5, 0, 3);
}

void test_periodic_cleanup_and_capacity_recovery() {
    auto config = resource_config();
    config.max_states_per_rule = 1;
    config.max_total_events = 4;
    config.cleanup_interval_packets = 6;
    FloodTest test{SecurityDetector{config}};
    const network::ParsedPacket neutral{Status::UnsupportedEtherType};
    test.process(0, syn(80));
    test.process(0, echo_request());
    test.process(0, network::ParsedPacket{Status::InvalidTCP});
    test.process(9, neutral);
    resources(test.detector, 3, 4);
    test.process(10, neutral); // Global window advances; untouched keyed windows await cleanup.
    resources(test.detector, 3, 3);
    test.process(10, neutral);
    resources(test.detector, 0, 0);
    test.process(10, syn(81, c, a));
    test.process(10, echo_request(c, a));
    test.process(10, network::ParsedPacket{Status::InvalidUDP});
    resources(test.detector, 3, 4);
}

void test_existing_state_expiration_and_repeated_ports() {
    auto config = resource_config();
    config.max_total_events = 4;
    FloodTest test{SecurityDetector{config}};
    test.process(0, syn(80));
    auto alerts = test.process(1, syn(80));
    check(alerts.size() == 1 && alerts.front().type == security::AlertType::SynFlood,
          "Repeated port must count as an event but not a new port");
    resources(test.detector, 2, 4);
    alerts = test.process(10, syn(81)); // Both existing windows reclaim one event before insertion.
    check(alerts.size() == 2, "Expected scan crossing and rearmed SYN flood");
    resources(test.detector, 2, 4);
}

void test_report_warning_conditions() {
    using Stats = security::DetectorStatistics;
    const auto verify = [](const Stats& stats, bool resource, bool timestamp) {
        std::ostringstream out;
        security::print_security_report(out, stats);
        const auto report = out.str();
        check((report.find("Warning: Resource limits") != std::string::npos) == resource, "Resource warning");
        check((report.find("Warning: Some packets were excluded") != std::string::npos) == timestamp,
              "Timestamp warning");
        if (!resource && !timestamp) check(report.find("Warning:") == std::string::npos, "Spurious warning");
    };
    Stats stats{};
    verify(stats, false, false);
    for (auto field : {&Stats::state_limit_drops, &Stats::event_limit_drops,
                       &Stats::invalid_timestamps, &Stats::out_of_order_packets}) {
        stats = {};
        stats.*field = 7;
        bool resource = field == &Stats::state_limit_drops || field == &Stats::event_limit_drops;
        verify(stats, resource, !resource);
    }
    stats.state_limit_drops = 3;
    verify(stats, true, true);
}

void test_low_severity_alert_report() {
    std::ostringstream out;
    security::print_alert(out, {security::AlertType::MalformedTraffic, security::Severity::Low,
                                5'000'000'001ULL, std::nullopt, std::nullopt, 71, 69});
    check(out.str() == "[SECURITY][LOW] Malformed traffic\n  Timestamp (ns): 5000000001\n"
                       "  Source: N/A\n  Destination: N/A\n  Observed count: 71\n  Threshold: 69\n\n",
          "Low severity report or numeric field mismatch");
}
}

int main() try {
    test_malformed_classification();
    test_malformed_lifecycle();
    test_resource_configuration();
    test_rule_state_limits_and_reset();
    test_shared_budget_partial_admission();
    test_periodic_cleanup_and_capacity_recovery();
    test_existing_state_expiration_and_repeated_ports();
    test_report_warning_conditions();
    test_low_severity_alert_report();
    test_icmp_destinations();
    test_icmp_filters();
    test_icmp_boundary_and_rearm();
    test_icmp_rejected_times_and_reset();
    test_icmp_and_tcp_rule_independence();
    test_flood_destination_aggregation();
    test_flood_filters();
    test_flood_boundary_and_rearm();
    test_flood_rejected_times_and_reset();
    test_simultaneous_scan_and_flood();
    test_threshold_and_repeated_ports();
    test_independent_pairs();
    test_port_scan_filters();
    test_port_scan_boundary_and_rearm();
    test_port_scan_rejected_times_and_reset();
    test_construction();
    test_rule_validation();
    test_processing_and_reset();
    return 0;
} catch (const std::exception& error) {
    std::cerr << error.what() << '\n';
    return 1;
}
