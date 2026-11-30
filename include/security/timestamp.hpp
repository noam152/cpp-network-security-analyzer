#pragma once

#include "capture/pcap.hpp"

#include <cstdint>
#include <optional>

namespace security {

inline constexpr std::uint64_t NANOSECONDS_PER_SECOND =
    1'000'000'000ULL;

inline constexpr std::uint64_t MICROSECONDS_PER_SECOND =
    1'000'000ULL;

inline constexpr std::uint64_t NANOSECONDS_PER_MICROSECOND =
    1'000ULL;

[[nodiscard]] inline std::optional<std::uint64_t>
normalize_timestamp(
    const capture::PcapPacket& packet,
    capture::TimestampPrecision precision
) noexcept {
    const std::uint64_t seconds = packet.timestamp_seconds;
    const std::uint64_t fraction = packet.timestamp_fraction;

    switch (precision) {
        case capture::TimestampPrecision::Microseconds:
            if (fraction >= MICROSECONDS_PER_SECOND) {
                return std::nullopt;
            }

            return seconds * NANOSECONDS_PER_SECOND +
                   fraction * NANOSECONDS_PER_MICROSECOND;

        case capture::TimestampPrecision::Nanoseconds:
            if (fraction >= NANOSECONDS_PER_SECOND) {
                return std::nullopt;
            }

            return seconds * NANOSECONDS_PER_SECOND +
                   fraction;
    }

    return std::nullopt;
}

}