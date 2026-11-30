#include "network/packet.hpp"

namespace network {

namespace {

constexpr std::uint16_t ETHERTYPE_IPV4 = 0x0800;

constexpr std::uint8_t IP_PROTOCOL_ICMP = 1;
constexpr std::uint8_t IP_PROTOCOL_TCP = 6;
constexpr std::uint8_t IP_PROTOCOL_UDP = 17;

constexpr std::uint8_t IPV4_MORE_FRAGMENTS = 0x01;

}

ParsedPacket parse_packet(
    std::span<const std::uint8_t> frame
) {
    ParsedPacket result{};
    result.status = ParseStatus::InvalidEthernet;

    result.ethernet = parse_ethernet(frame);

    if (!result.ethernet.has_value()) {
        return result;
    }

    if (result.ethernet->ether_type != ETHERTYPE_IPV4) {
        result.status = ParseStatus::UnsupportedEtherType;
        return result;
    }

    const auto ip_packet =
        frame.subspan(ETHERNET_HEADER_SIZE);

    result.ipv4 = parse_ipv4(ip_packet);

    if (!result.ipv4.has_value()) {
        result.status = ParseStatus::InvalidIPv4;
        return result;
    }

    const auto& ip = *result.ipv4;

    if ((ip.flags & IPV4_MORE_FRAGMENTS) != 0 ||
        ip.fragment_offset != 0) {

        result.status = ParseStatus::FragmentedIPv4;
        return result;
    }

    const auto transport_data = ip_packet.subspan(
        ip.header_length,
        ip.total_length - ip.header_length
    );

    switch (ip.protocol) {
        case IP_PROTOCOL_TCP: {
            const auto tcp = parse_tcp(transport_data);

            if (!tcp.has_value()) {
                result.status = ParseStatus::InvalidTCP;
                return result;
            }

            result.transport = *tcp;
            break;
        }

        case IP_PROTOCOL_UDP: {
            const auto udp = parse_udp(transport_data);

            if (!udp.has_value()) {
                result.status = ParseStatus::InvalidUDP;
                return result;
            }

            result.transport = *udp;
            break;
        }

        case IP_PROTOCOL_ICMP: {
            const auto icmp = parse_icmp(transport_data);

            if (!icmp.has_value()) {
                result.status = ParseStatus::InvalidICMP;
                return result;
            }

            result.transport = *icmp;
            break;
        }

        default:
            result.status = ParseStatus::UnsupportedIPProtocol;
            return result;
    }

    result.status = ParseStatus::Success;

    return result;
}

}