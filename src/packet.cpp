#include "network/packet.hpp"

#include <algorithm>

namespace network {

namespace {

constexpr std::uint16_t ETHERTYPE_IPV4 = 0x0800;

constexpr std::uint8_t IP_PROTOCOL_ICMP = 1;
constexpr std::uint8_t IP_PROTOCOL_TCP = 6;
constexpr std::uint8_t IP_PROTOCOL_UDP = 17;

constexpr std::uint8_t IPV4_MORE_FRAGMENTS = 0x01;

bool quotes_ipv4(std::uint8_t type) noexcept {
    switch (static_cast<ICMPType>(type)) {
        case ICMPType::DestinationUnreachable:
        case ICMPType::Redirect:
        case ICMPType::TimeExceeded:
        case ICMPType::ParameterProblem:
            return true;
        default:
            return false;
    }
}

}

ParseStatus ParsedPacket::status() const noexcept {
    if (state_ != ParseStatus::Success) return state_;
    if (!ethernet || ethernet->ether_type != ETHERTYPE_IPV4 || !ipv4)
        return ParseStatus::InvalidResult;
    if (ipv4->protocol == IP_PROTOCOL_ICMP) {
        const auto* icmp = std::get_if<ICMPHeader>(&transport);
        if (icmp && icmp->depth == ICMPValidationDepth::CommonHeader)
            return ParseStatus::ICMPCommonHeaderOnly;
    }
    const bool matches =
        (ipv4->protocol == IP_PROTOCOL_TCP && std::holds_alternative<TCPHeader>(transport)) ||
        (ipv4->protocol == IP_PROTOCOL_UDP && std::holds_alternative<UDPHeader>(transport)) ||
        (ipv4->protocol == IP_PROTOCOL_ICMP && std::holds_alternative<ICMPHeader>(transport));
    return matches ? ParseStatus::Success : ParseStatus::InvalidResult;
}

ParsedPacket parse_packet(std::span<const std::uint8_t> frame) {
    return parse_packet(frame, frame.size());
}

ParsedPacket parse_packet(
    std::span<const std::uint8_t> frame, std::size_t original_length
) {
    ParsedPacket result{};
    if (original_length < frame.size()) return result;
    result.state_ = original_length >= ETHERNET_HEADER_SIZE
        ? ParseStatus::InsufficientCapture : ParseStatus::InvalidEthernet;

    result.ethernet = parse_ethernet(frame);

    if (!result.ethernet.has_value()) {
        return result;
    }

    if (result.ethernet->ether_type != ETHERTYPE_IPV4) {
        result.state_ = ParseStatus::UnsupportedEtherType;
        return result;
    }

    const auto ip_packet =
        frame.subspan(ETHERNET_HEADER_SIZE);

    const auto wire_ip = original_length - ETHERNET_HEADER_SIZE;
    result.ipv4 = parse_ipv4(ip_packet, wire_ip);

    if (!result.ipv4.has_value()) {
        const std::size_t header_size = ip_packet.empty()
            ? IPV4_MIN_HEADER_SIZE : (ip_packet[0] & 15u) * 4u;
        bool possible = wire_ip >= header_size && (ip_packet.empty() ||
            (ip_packet[0] >> 4 == 4 && header_size >= IPV4_MIN_HEADER_SIZE));
        if (ip_packet.size() >= 4) {
            const std::size_t total = (ip_packet[2] << 8) | ip_packet[3];
            possible = possible && total >= header_size && total <= wire_ip;
        }
        result.state_ = possible && ip_packet.size() < header_size
            ? ParseStatus::InsufficientCapture : ParseStatus::InvalidIPv4;
        return result;
    }

    const auto& ip = *result.ipv4;

    if ((ip.flags & IPV4_MORE_FRAGMENTS) != 0 ||
        ip.fragment_offset != 0) {

        result.state_ = ParseStatus::FragmentedIPv4;
        return result;
    }

    const std::size_t payload_size = ip.total_length - ip.header_length;
    const auto transport_data = ip_packet.first(
        std::min<std::size_t>(ip_packet.size(), ip.total_length)
    ).subspan(ip.header_length);
    const auto missing_header = [&](std::size_t required, ParseStatus malformed) {
        return transport_data.size() < required && required <= payload_size
            ? ParseStatus::InsufficientCapture : malformed;
    };

    switch (ip.protocol) {
        case IP_PROTOCOL_TCP: {
            const auto tcp = parse_tcp(transport_data);

            if (!tcp.has_value()) {
                const std::size_t required = transport_data.size() > 12
                    ? (transport_data[12] >> 4) * 4u : TCP_MIN_HEADER_SIZE;
                result.state_ = required < TCP_MIN_HEADER_SIZE
                    ? ParseStatus::InvalidTCP : missing_header(required, ParseStatus::InvalidTCP);
                return result;
            }

            result.transport = *tcp;
            break;
        }

        case IP_PROTOCOL_UDP: {
            const auto udp = parse_udp(transport_data, payload_size);

            if (!udp.has_value()) {
                result.state_ = missing_header(UDP_HEADER_SIZE, ParseStatus::InvalidUDP);
                if (transport_data.size() >= 6) {
                    const std::size_t length = (transport_data[4] << 8) | transport_data[5];
                    if (length < UDP_HEADER_SIZE || length > payload_size)
                        result.state_ = ParseStatus::InvalidUDP;
                }
                return result;
            }

            result.transport = *udp;
            break;
        }

        case IP_PROTOCOL_ICMP: {
            const bool short_error = !transport_data.empty() && quotes_ipv4(transport_data[0]) &&
                payload_size < 8 + IPV4_MIN_HEADER_SIZE;
            const auto icmp = parse_icmp(transport_data);

            if (!icmp.has_value()) {
                const bool echo = !transport_data.empty() &&
                    (transport_data[0] == 0 || transport_data[0] == 8);
                result.state_ = missing_header(echo ? ICMP_ECHO_HEADER_SIZE : ICMP_COMMON_HEADER_SIZE,
                                              ParseStatus::InvalidICMP);
                if (short_error || (echo && transport_data.size() >= 2 && transport_data[1] != 0))
                    result.state_ = ParseStatus::InvalidICMP;
                return result;
            }

            result.transport = *icmp;
            if (icmp->depth == ICMPValidationDepth::CommonHeader) {
                if (short_error) {
                    result.state_ = ParseStatus::InvalidICMP;
                } else if (transport_data.size() < payload_size) {
                    result.state_ = ParseStatus::InsufficientCapture;
                } else {
                    result.state_ = ParseStatus::ICMPCommonHeaderOnly;
                }
                return result;
            }
            break;
        }

        default:
            result.state_ = ParseStatus::UnsupportedIPProtocol;
            return result;
    }

    result.state_ = transport_data.size() == payload_size
        ? ParseStatus::Success : ParseStatus::InsufficientCapture;

    return result;
}

}