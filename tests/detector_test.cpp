#include "security/detector.hpp"

#include <chrono>
#include <iostream>
#include <stdexcept>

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
}

int main() try {
    test_construction();
    test_rule_validation();
    test_processing_and_reset();
    return 0;
} catch (const std::exception& error) {
    std::cerr << error.what() << '\n';
    return 1;
}
