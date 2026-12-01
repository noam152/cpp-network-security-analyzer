#pragma once

#include <chrono>
#include <cstddef>
#include <cstdint>

namespace security {

struct RuleConfig {
    std::uint64_t threshold;
    std::chrono::nanoseconds window;
};

struct DetectorConfig {
    RuleConfig port_scan{
        20, std::chrono::seconds{10}
    };

    RuleConfig syn_flood{
        100, std::chrono::seconds{1}
    };

    RuleConfig icmp_flood{
        100, std::chrono::seconds{1}
    };

    RuleConfig malformed_traffic{
        20, std::chrono::seconds{10}
    };

    std::size_t max_states_per_rule = 1'024;

    std::size_t max_total_events = 262'144;

    std::size_t cleanup_interval_packets = 1'024;
};

}