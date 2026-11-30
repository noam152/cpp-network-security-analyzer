#pragma once

#include <cstddef>
#include <cstdint>
#include <optional>
#include <span>

namespace network {

inline constexpr std::size_t TCP_MIN_HEADER_SIZE = 20;
inline constexpr std::size_t TCP_MAX_HEADER_SIZE = 60;

enum class TCPFlag : std::uint8_t {
    FIN = 0x01,
    SYN = 0x02,
    RST = 0x04,
    PSH = 0x08,
    ACK = 0x10,
    URG = 0x20,
    ECE = 0x40,
    CWR = 0x80
};

struct TCPHeader {
    std::uint16_t source_port;
    std::uint16_t destination_port;
    std::uint32_t sequence_number;
    std::uint32_t acknowledgment_number;
    std::uint8_t header_length;
    std::uint8_t reserved;
    std::uint8_t flags;
    std::uint16_t window_size;
    std::uint16_t checksum;
    std::uint16_t urgent_pointer;
    bool ae = false;

    [[nodiscard]] bool has_flag(TCPFlag flag) const noexcept {
    return (flags & static_cast<std::uint8_t>(flag)) != 0;
}
};

std::optional<TCPHeader> parse_tcp(
    std::span<const std::uint8_t> segment
);

}