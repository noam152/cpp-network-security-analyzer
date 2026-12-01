#include "random_input.hpp"

#include "capture/pcap.hpp"
#include "network/packet.hpp"
#include "security/detector.hpp"

#include <chrono>
#include <cstddef>
#include <cstdint>
#include <exception>
#include <iostream>
#include <stdexcept>
#include <vector>

namespace {

constexpr std::uint64_t SEED = 0x5EC0DCBAULL;
constexpr std::size_t ITERATIONS = 100'000;

void require(bool condition, const char* message) {
    if (!condition) {
        throw std::runtime_error(message);
    }
}

std::vector<network::ParsedPacket> load_seeds(
    const char* filename
) {
    capture::PcapReader reader(filename);

    require(
        reader.status() == capture::ReadStatus::Success,
        "Cannot open stress test seed"
    );

    std::vector<network::ParsedPacket> seeds;

    while (true) {
        const auto result = reader.read_next();

        if (result.status ==
            capture::ReadStatus::EndOfFile) {
            break;
        }

        require(
            result.status == capture::ReadStatus::Success,
            "Cannot read stress test seed"
        );

        require(
            result.packet.has_value(),
            "Missing seed packet"
        );

        const auto& packet = *result.packet;

        seeds.push_back(
            network::parse_packet(
                packet.frame_data(),
                packet.original_frame_length()
            )
        );
    }

    require(!seeds.empty(), "No stress test seeds");

    return seeds;
}

void validate_resources(
    const security::DetectorStatistics& stats,
    const security::DetectorConfig& config
) {
    require(
        stats.tracked_states <=
            3 * config.max_states_per_rule,
        "State budget exceeded"
    );

    require(
        stats.tracked_events <= config.max_total_events,
        "Event budget exceeded"
    );
}

void validate_alert(
    const security::SecurityAlert& alert
) {
    require(
        alert.threshold > 0,
        "Alert has zero threshold"
    );

    require(
        alert.observed_count >= alert.threshold,
        "Alert generated below threshold"
    );
}

void test_detector_stress(
    const std::vector<network::ParsedPacket>& seeds
) {
    security::DetectorConfig config;

    config.port_scan.threshold = 10;
    config.syn_flood.threshold = 20;
    config.icmp_flood.threshold = 20;
    config.malformed_traffic.threshold = 10;

    config.max_states_per_rule = 32;
    config.max_total_events = 256;
    config.cleanup_interval_packets = 64;

    security::SecurityDetector detector(config);

    fuzz::RandomInput random(SEED);

    std::uint64_t expected_alerts = 0;
    std::uint64_t timestamp_us = 0;

    for (std::size_t i = 0; i < ITERATIONS; ++i) {
        auto parsed = seeds[
            random.random_size(0, seeds.size() - 1)
        ];

        if (parsed.is_valid() && parsed.ipv4) {
            parsed.ipv4->source_ip[3] =
                random.random_byte();

            parsed.ipv4->destination_ip[3] =
                random.random_byte();
        }

        timestamp_us += random.random_size(0, 1000);

        if (i > 0 && i % 5000 == 0) {
            timestamp_us += 20'000'000;
        }

        capture::PcapPacket packet{};

        packet.timestamp_seconds =
            static_cast<std::uint32_t>(
                timestamp_us / 1'000'000
            );

        packet.timestamp_fraction =
            static_cast<std::uint32_t>(
                timestamp_us % 1'000'000
            );

        const auto alerts = detector.process(
            packet,
            parsed,
            capture::TimestampPrecision::Microseconds
        );

        expected_alerts += alerts.size();

        for (const auto& alert : alerts) {
            validate_alert(alert);
        }

        const auto& stats = detector.statistics();

        validate_resources(stats, config);

        require(
            stats.processed_packets == i + 1,
            "Processed packet counter mismatch"
        );

        require(
            stats.generated_alerts == expected_alerts,
            "Generated alert counter mismatch"
        );

        require(
            stats.invalid_timestamps == 0,
            "Valid timestamp rejected"
        );

        require(
            stats.out_of_order_packets == 0,
            "Ordered timestamp rejected"
        );
    }

    const auto stats = detector.statistics();

    require(
        stats.state_limit_drops > 0 ||
        stats.event_limit_drops > 0,
        "Stress test did not exercise resource limits"
    );

    std::cout
        << "Detector stress tests passed.\n"
        << "Processed packets: "
        << stats.processed_packets << '\n'
        << "Generated alerts: "
        << stats.generated_alerts << '\n'
        << "State limit drops: "
        << stats.state_limit_drops << '\n'
        << "Event limit drops: "
        << stats.event_limit_drops << '\n'
        << "Final tracked states: "
        << stats.tracked_states << '\n'
        << "Final tracked events: "
        << stats.tracked_events << '\n';

    detector.reset();

    const auto& reset = detector.statistics();

    require(
        reset.processed_packets == 0 &&
        reset.generated_alerts == 0 &&
        reset.invalid_timestamps == 0 &&
        reset.out_of_order_packets == 0 &&
        reset.state_limit_drops == 0 &&
        reset.event_limit_drops == 0 &&
        reset.tracked_states == 0 &&
        reset.tracked_events == 0,
        "Detector reset did not clear statistics"
    );
}

}

int main(int argc, char* argv[]) {
    if (argc != 2) {
        std::cerr
            << "Usage: detector_stress_tests "
            << "<capture.pcap>\n";

        return 1;
    }

    try {
        const auto seeds = load_seeds(argv[1]);

        test_detector_stress(seeds);

        return 0;

    } catch (const std::exception& error) {
        std::cerr
            << "Detector stress test failed: "
            << error.what() << '\n';

        return 1;
    }
}