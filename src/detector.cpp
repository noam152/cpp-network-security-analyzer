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

    if (config.max_states_per_rule == 0 ||
        config.max_total_events == 0 ||
        config.cleanup_interval_packets == 0) {
        throw std::invalid_argument(
            "Resource limits must be positive"
        );
    }

    if (config.port_scan.threshold >
            config.max_total_events ||
        config.syn_flood.threshold >
            config.max_total_events ||
        config.icmp_flood.threshold >
            config.max_total_events ||
        config.malformed_traffic.threshold >
            config.max_total_events) {
        throw std::invalid_argument(
            "Detection threshold exceeds event budget"
        );
    }

    return config;
}

bool is_malformed(network::ParseStatus status) noexcept {
    switch (status) {
        case network::ParseStatus::InvalidEthernet:
        case network::ParseStatus::InvalidIPv4:
        case network::ParseStatus::InvalidTCP:
        case network::ParseStatus::InvalidUDP:
        case network::ParseStatus::InvalidICMP:
            return true;

        default:
            return false;
    }
}

const network::TCPHeader* get_initial_syn(
    const network::ParsedPacket& parsed
) noexcept {
    if (!parsed.is_valid() || !parsed.ipv4) {
        return nullptr;
    }

    const auto* tcp =
        std::get_if<network::TCPHeader>(
            &parsed.transport
        );

    if (!tcp ||
        !tcp->has_flag(network::TCPFlag::SYN) ||
         tcp->has_flag(network::TCPFlag::ACK)) {
        return nullptr;
    }

    return tcp;
}

std::size_t stored_events(
    const SlidingWindow& window
) noexcept {
    return window.size();
}

std::size_t stored_events(
    const UniquePortWindow& window
) noexcept {
    return window.event_count();
}

std::size_t detection_count(
    const SlidingWindow& window
) noexcept {
    return window.size();
}

std::size_t detection_count(
    const UniquePortWindow& window
) noexcept {
    return window.unique_count();
}

template <typename State>
bool advance_state(
    State& state,
    const RuleConfig& rule,
    std::uint64_t timestamp_ns,
    DetectorStatistics& statistics
) {
    const auto before =
        stored_events(state.window);

    if (!state.window.advance(timestamp_ns)) {
        return false;
    }

    const auto after =
        stored_events(state.window);

    statistics.tracked_events -= before - after;

    if (detection_count(state.window) <
        rule.threshold) {
        state.alert_active = false;
    }

    return true;
}

template <
    typename Window,
    typename Map,
    typename Key
>
auto* find_or_create_state(
    Map& states,
    const Key& key,
    const RuleConfig& rule,
    const DetectorConfig& config,
    DetectorStatistics& statistics
) {
    using State = typename Map::mapped_type;

    const auto existing = states.find(key);

    if (existing != states.end()) {
        return &existing->second;
    }

    if (states.size() >= config.max_states_per_rule) {
        ++statistics.state_limit_drops;
        return static_cast<State*>(nullptr);
    }

    if (statistics.tracked_events >=
        config.max_total_events) {
        ++statistics.event_limit_drops;
        return static_cast<State*>(nullptr);
    }

    auto [it, inserted] = states.try_emplace(
        key,
        State{
            Window{rule.window},
            false
        }
    );

    if (inserted) {
        ++statistics.tracked_states;
    }

    return &it->second;
}

template <typename State, typename... Args>
void observe_event(
    State& state,
    const RuleConfig& rule,
    const DetectorConfig& config,
    DetectorStatistics& statistics,
    std::uint64_t timestamp_ns,
    SecurityAlert alert,
    std::vector<SecurityAlert>& alerts,
    Args... args
) {
    if (!advance_state(
            state,
            rule,
            timestamp_ns,
            statistics
        )) {
        return;
    }

    if (statistics.tracked_events >=
        config.max_total_events) {
        ++statistics.event_limit_drops;
        return;
    }

    if (!state.window.add(
            timestamp_ns,
            args...
        )) {
        return;
    }

    ++statistics.tracked_events;

    const auto count =
        detection_count(state.window);

    if (count >= rule.threshold &&
        !state.alert_active) {

        alert.observed_count =
            static_cast<std::uint64_t>(count);

        alerts.push_back(alert);

        state.alert_active = true;
    }
}

template <typename Map>
void cleanup_map(
    Map& states,
    const RuleConfig& rule,
    std::uint64_t timestamp_ns,
    DetectorStatistics& statistics
) {
    auto it = states.begin();

    while (it != states.end()) {
        auto& state = it->second;

        if (!advance_state(
                state,
                rule,
                timestamp_ns,
                statistics
            )) {
            ++it;
            continue;
        }

        if (state.window.empty()) {
            it = states.erase(it);

            --statistics.tracked_states;
        } else {
            ++it;
        }
    }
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

void SecurityDetector::detect_port_scan(
    std::uint64_t timestamp_ns,
    const network::ParsedPacket& parsed,
    std::vector<SecurityAlert>& alerts
) {
    const auto* tcp = get_initial_syn(parsed);

    if (!tcp) {
        return;
    }

    const IpPair key{
        parsed.ipv4->source_ip,
        parsed.ipv4->destination_ip
    };

    auto* state =
        find_or_create_state<UniquePortWindow>(
            port_scan_states_,
            key,
            config_.port_scan,
            config_,
            statistics_
        );

    if (!state) {
        return;
    }

    observe_event(
        *state,
        config_.port_scan,
        config_,
        statistics_,
        timestamp_ns,
        SecurityAlert{
            AlertType::PortScan,
            Severity::Medium,
            timestamp_ns,
            key.source,
            key.destination,
            0,
            config_.port_scan.threshold
        },
        alerts,
        tcp->destination_port
    );
}

void SecurityDetector::detect_syn_flood(
    std::uint64_t timestamp_ns,
    const network::ParsedPacket& parsed,
    std::vector<SecurityAlert>& alerts
) {
    if (!get_initial_syn(parsed)) {
        return;
    }

    const auto& destination =
        parsed.ipv4->destination_ip;

    auto* state =
        find_or_create_state<SlidingWindow>(
            syn_flood_states_,
            destination,
            config_.syn_flood,
            config_,
            statistics_
        );

    if (!state) {
        return;
    }

    observe_event(
        *state,
        config_.syn_flood,
        config_,
        statistics_,
        timestamp_ns,
        SecurityAlert{
            AlertType::SynFlood,
            Severity::High,
            timestamp_ns,
            std::nullopt,
            destination,
            0,
            config_.syn_flood.threshold
        },
        alerts
    );
}

void SecurityDetector::detect_icmp_flood(
    std::uint64_t timestamp_ns,
    const network::ParsedPacket& parsed,
    std::vector<SecurityAlert>& alerts
) {
    if (!parsed.is_valid() || !parsed.ipv4) {
        return;
    }

    const auto* icmp =
        std::get_if<network::ICMPHeader>(
            &parsed.transport
        );

    if (!icmp ||
        !icmp->is_type(
            network::ICMPType::EchoRequest
        ) ||
        icmp->code != 0) {
        return;
    }

    const auto& destination =
        parsed.ipv4->destination_ip;

    auto* state =
        find_or_create_state<SlidingWindow>(
            icmp_flood_states_,
            destination,
            config_.icmp_flood,
            config_,
            statistics_
        );

    if (!state) {
        return;
    }

    observe_event(
        *state,
        config_.icmp_flood,
        config_,
        statistics_,
        timestamp_ns,
        SecurityAlert{
            AlertType::IcmpFlood,
            Severity::High,
            timestamp_ns,
            std::nullopt,
            destination,
            0,
            config_.icmp_flood.threshold
        },
        alerts
    );
}

void SecurityDetector::detect_malformed_traffic(
    std::uint64_t timestamp_ns,
    const network::ParsedPacket& parsed,
    std::vector<SecurityAlert>& alerts
) {
    if (!is_malformed(parsed.status())) {
        static_cast<void>(
            advance_state(
                malformed_state_,
                config_.malformed_traffic,
                timestamp_ns,
                statistics_
            )
        );

        return;
    }

    observe_event(
        malformed_state_,
        config_.malformed_traffic,
        config_,
        statistics_,
        timestamp_ns,
        SecurityAlert{
            AlertType::MalformedTraffic,
            Severity::Medium,
            timestamp_ns,
            std::nullopt,
            std::nullopt,
            0,
            config_.malformed_traffic.threshold
        },
        alerts
    );
}

void SecurityDetector::cleanup_inactive_states(
    std::uint64_t timestamp_ns
) {
    cleanup_map(
        port_scan_states_,
        config_.port_scan,
        timestamp_ns,
        statistics_
    );

    cleanup_map(
        syn_flood_states_,
        config_.syn_flood,
        timestamp_ns,
        statistics_
    );

    cleanup_map(
        icmp_flood_states_,
        config_.icmp_flood,
        timestamp_ns,
        statistics_
    );

    static_cast<void>(
        advance_state(
            malformed_state_,
            config_.malformed_traffic,
            timestamp_ns,
            statistics_
        )
    );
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

    ++packets_since_cleanup_;

    if (packets_since_cleanup_ >=
        config_.cleanup_interval_packets) {

        cleanup_inactive_states(*timestamp);

        packets_since_cleanup_ = 0;
    }

    detect_port_scan(*timestamp, parsed, alerts);
    detect_syn_flood(*timestamp, parsed, alerts);
    detect_icmp_flood(*timestamp, parsed, alerts);
    detect_malformed_traffic(*timestamp, parsed, alerts);

    statistics_.generated_alerts +=
        static_cast<std::uint64_t>(alerts.size());

    return alerts;
}

const DetectorStatistics&
SecurityDetector::statistics() const noexcept {
    return statistics_;
}

void SecurityDetector::reset() {
    statistics_ = DetectorStatistics{};

    last_timestamp_.reset();

    packets_since_cleanup_ = 0;

    port_scan_states_.clear();
    syn_flood_states_.clear();
    icmp_flood_states_.clear();

    malformed_state_.window.clear();
    malformed_state_.alert_active = false;
}

}