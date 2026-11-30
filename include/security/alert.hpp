#pragma once

#include <array>
#include <cstdint>
#include <optional>

namespace security {

using IPv4Address = std::array<std::uint8_t, 4>;

enum class AlertType {
    PortScan,
    SynFlood,
    IcmpFlood,
    MalformedTraffic
};

enum class Severity {
    Low,
    Medium,
    High
};

struct SecurityAlert {
    AlertType type;
    Severity severity;

    std::uint64_t timestamp_ns;

    std::optional<IPv4Address> source_ip;
    std::optional<IPv4Address> destination_ip;

    std::uint64_t observed_count;
    std::uint64_t threshold;
};

}