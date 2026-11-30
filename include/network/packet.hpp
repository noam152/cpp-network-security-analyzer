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
    InvalidICMP
};

using TransportHeader = std::variant<
    std::monostate,
    TCPHeader,
    UDPHeader,
    ICMPHeader
>;

struct ParsedPacket {
    ParseStatus status;

    std::optional<EthernetHeader> ethernet;
    std::optional<IPv4Header> ipv4;

    TransportHeader transport;

    [[nodiscard]] bool is_valid() const noexcept {
        return status == ParseStatus::Success;
    }
};

[[nodiscard]] ParsedPacket parse_packet(
    std::span<const std::uint8_t> frame
);

}