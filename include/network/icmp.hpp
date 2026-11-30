#pragma once

#include <cstddef>
#include <cstdint>
#include <optional>
#include <span>

namespace network {

inline constexpr std::size_t ICMP_COMMON_HEADER_SIZE = 4;
inline constexpr std::size_t ICMP_ECHO_HEADER_SIZE = 8;

enum class ICMPType : std::uint8_t {
    EchoReply = 0,
    DestinationUnreachable = 3,
    Redirect = 5,
    EchoRequest = 8,
    TimeExceeded = 11,
    ParameterProblem = 12
};

enum class ICMPValidationDepth { CommonHeader, EchoHeader };

struct ICMPHeader {
    std::uint8_t type;
    std::uint8_t code;
    std::uint16_t checksum;

    std::optional<std::uint16_t> identifier;
    std::optional<std::uint16_t> sequence_number;

    ICMPValidationDepth depth = ICMPValidationDepth::CommonHeader;

    [[nodiscard]] bool is_type(ICMPType value) const noexcept {
        return type == static_cast<std::uint8_t>(value);
    }

    [[nodiscard]] bool is_echo() const noexcept {
        return is_type(ICMPType::EchoRequest) ||
               is_type(ICMPType::EchoReply);
    }
};

std::optional<ICMPHeader> parse_icmp(
    std::span<const std::uint8_t> message
);

}