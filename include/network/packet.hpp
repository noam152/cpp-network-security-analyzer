#pragma once

#include "network/ethernet.hpp"
#include "network/ipv4.hpp"
#include "network/tcp.hpp"
#include "network/udp.hpp"
#include "network/icmp.hpp"

#include <cstdint>
#include <optional>
#include <span>
#include <variant>

namespace network {

enum class ParseStatus {
    Success,
    InvalidEthernet,
    UnsupportedEtherType,
    InvalidIPv4,
    FragmentedIPv4,
    UnsupportedIPProtocol,
    InvalidTCP,
    InvalidUDP,
    InvalidICMP,
    InsufficientCapture,
    InvalidResult,
    ICMPCommonHeaderOnly
};

using TransportHeader = std::variant<
    std::monostate,
    TCPHeader,
    UDPHeader,
    ICMPHeader
>;

struct ParsedPacket {
    ParsedPacket() = default;
    explicit ParsedPacket(ParseStatus state) noexcept : state_(state) {}

    [[nodiscard]] ParseStatus status() const noexcept;

    std::optional<EthernetHeader> ethernet;
    std::optional<IPv4Header> ipv4;

    TransportHeader transport;

    [[nodiscard]] bool is_valid() const noexcept {
        return status() == ParseStatus::Success;
    }

private:
    ParseStatus state_ = ParseStatus::InvalidResult;
    friend ParsedPacket parse_packet(std::span<const std::uint8_t>, std::size_t);
};

[[nodiscard]] ParsedPacket parse_packet(
    std::span<const std::uint8_t> frame
);

[[nodiscard]] ParsedPacket parse_packet(
    std::span<const std::uint8_t> frame, std::size_t original_length
);

}