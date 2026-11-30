#pragma once

#include <array>
#include <cstddef>
#include <cstdint>
#include <optional>
#include <span>

namespace network {

inline constexpr std::size_t IPV4_MIN_HEADER_SIZE = 20;
inline constexpr std::size_t IPV4_MAX_HEADER_SIZE = 60;

struct IPv4Header {
    std::uint8_t version;
    std::uint8_t header_length;
    std::uint8_t dscp;
    std::uint8_t ecn;
    std::uint16_t total_length;
    std::uint16_t identification;
    std::uint8_t flags;
    std::uint16_t fragment_offset;
    std::uint8_t ttl;
    std::uint8_t protocol;
    std::uint16_t checksum;
    std::array<std::uint8_t, 4> source_ip;
    std::array<std::uint8_t, 4> destination_ip;
};

std::optional<IPv4Header> parse_ipv4(
    std::span<const std::uint8_t> packet
);

std::optional<IPv4Header> parse_ipv4(
    std::span<const std::uint8_t> packet,
    std::size_t original_length
);

}