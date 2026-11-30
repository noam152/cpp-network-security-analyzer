#include "security/detector.hpp"
#include "security/timestamp.hpp"

#include <stdexcept>

namespace security {

namespace {

void validate_rule(const RuleConfig& rule) {
    if (rule.threshold == 0) {
        throw std::invalid_argument(
            "Detection threshold must be positive"
        );
    }

    if (rule.window.count() <= 0) {
        throw std::invalid_argument(
            "Detection window must be positive"
        );
    }
}

DetectorConfig validate_config(
    const DetectorConfig& config
) {
    validate_rule(config.port_scan);
    validate_rule(config.syn_flood);
    validate_rule(config.icmp_flood);
    validate_rule(config.malformed_traffic);

    if (config.port_scan.threshold > 65'536ULL) {
        throw std::invalid_argument(
            "Port scan threshold exceeds port range"
        );
    }

    return config;
}

}

SecurityDetector::SecurityDetector(
    const DetectorConfig& config
)
    : config_(validate_config(config)),
      malformed_state_{
          SlidingWindow{
              config_.malformed_traffic.window
          },
          false
      } {
}

std::vector<SecurityAlert> SecurityDetector::process(
    const capture::PcapPacket& packet,
    const network::ParsedPacket& parsed,
    capture::TimestampPrecision precision
) {
    ++statistics_.processed_packets;

    std::vector<SecurityAlert> alerts;

    const auto timestamp =
        normalize_timestamp(packet, precision);

    if (!timestamp) {
        ++statistics_.invalid_timestamps;
        return alerts;
    }

    if (last_timestamp_ &&
        *timestamp < *last_timestamp_) {
        ++statistics_.out_of_order_packets;
        return alerts;
    }

    last_timestamp_ = *timestamp;

    // Detection rules will be implemented later.
    static_cast<void>(parsed);

    return alerts;
}

const DetectorStatistics&
SecurityDetector::statistics() const noexcept {
    return statistics_;
}

void SecurityDetector::reset() {
    statistics_ = DetectorStatistics{};

    last_timestamp_.reset();

    port_scan_states_.clear();
    syn_flood_states_.clear();
    icmp_flood_states_.clear();

    malformed_state_.window.clear();
    malformed_state_.alert_active = false;
}

}