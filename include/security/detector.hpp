#pragma once

#include "capture/pcap.hpp"
#include "network/packet.hpp"

#include "security/alert.hpp"
#include "security/config.hpp"
#include "security/ip_key.hpp"
#include "security/sliding_window.hpp"
#include "security/unique_port_window.hpp"

#include <cstddef>
#include <cstdint>
#include <optional>
#include <unordered_map>
#include <vector>

namespace security {

struct DetectorStatistics {
    std::uint64_t processed_packets = 0;
    std::uint64_t invalid_timestamps = 0;
    std::uint64_t out_of_order_packets = 0;
    std::uint64_t generated_alerts = 0;

    std::uint64_t state_limit_drops = 0;
    std::uint64_t event_limit_drops = 0;

    std::size_t tracked_states = 0;
    std::size_t tracked_events = 0;
};

class SecurityDetector {
public:
    explicit SecurityDetector(
        const DetectorConfig& config = DetectorConfig{}
    );

    [[nodiscard]] std::vector<SecurityAlert> process(
        const capture::PcapPacket& packet,
        const network::ParsedPacket& parsed,
        capture::TimestampPrecision precision
    );

    [[nodiscard]] const DetectorStatistics&
    statistics() const noexcept;

    void reset();

private:
    struct PortScanState {
        UniquePortWindow window;
        bool alert_active = false;
    };

    struct CounterState {
        SlidingWindow window;
        bool alert_active = false;
    };

    void detect_port_scan(
        std::uint64_t timestamp_ns,
        const network::ParsedPacket& parsed,
        std::vector<SecurityAlert>& alerts
    );

    void detect_syn_flood(
        std::uint64_t timestamp_ns,
        const network::ParsedPacket& parsed,
        std::vector<SecurityAlert>& alerts
    );

    void detect_icmp_flood(
        std::uint64_t timestamp_ns,
        const network::ParsedPacket& parsed,
        std::vector<SecurityAlert>& alerts
    );

    void detect_malformed_traffic(
        std::uint64_t timestamp_ns,
        const network::ParsedPacket& parsed,
        std::vector<SecurityAlert>& alerts
    );

    void cleanup_inactive_states(
        std::uint64_t timestamp_ns
    );

    DetectorConfig config_;
    DetectorStatistics statistics_;

    std::optional<std::uint64_t> last_timestamp_;

    std::size_t packets_since_cleanup_ = 0;

    std::unordered_map<
        IpPair,
        PortScanState,
        IpPairHash
    > port_scan_states_;

    std::unordered_map<
        IPv4Address,
        CounterState,
        IPv4AddressHash
    > syn_flood_states_;

    std::unordered_map<
        IPv4Address,
        CounterState,
        IPv4AddressHash
    > icmp_flood_states_;

    CounterState malformed_state_;
};

}