#pragma once

#include <array>
#include <cstddef>
#include <cstdint>
#include <optional>
#include <span>

namespace network {

inline constexpr std::size_t ETHERNET_HEADER_SIZE = 14;

struct EthernetHeader {
    std::array<std::uint8_t, 6> destination_mac;
    std::array<std::uint8_t, 6> source_mac;
    std::uint16_t ether_type;
};

std::optional<EthernetHeader> parse_ethernet(
    std::span<const std::uint8_t> packet
);

}