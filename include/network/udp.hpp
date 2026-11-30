#pragma once

#include <cstddef>
#include <cstdint>
#include <optional>
#include <span>

namespace network {

inline constexpr std::size_t UDP_HEADER_SIZE = 8;

struct UDPHeader {
    std::uint16_t source_port;
    std::uint16_t destination_port;
    std::uint16_t length;
    std::uint16_t checksum;
};

std::optional<UDPHeader> parse_udp(
    std::span<const std::uint8_t> datagram
);

std::optional<UDPHeader> parse_udp(
    std::span<const std::uint8_t> datagram,
    std::size_t original_length
);

}