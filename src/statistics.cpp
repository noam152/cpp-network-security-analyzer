#include "analysis/statistics.hpp"

#include <variant>

namespace analysis {

void PacketStatistics::record(
    const capture::PcapPacket& captured,
    const network::ParsedPacket& parsed
) noexcept {
    ++total_packets;

    captured_bytes += captured.captured_length;
    original_bytes += captured.original_length;

    if (captured.captured_length < captured.original_length) {
        ++truncated_captures;
    }

    if (parsed.ethernet.has_value()) {
        ++ethernet_packets;
    }

    if (parsed.ethernet && parsed.ipv4) {
        ++ipv4_packets;
    }

    if (parsed.is_valid()) {
        ++parsed_packets;

        if (std::holds_alternative<network::TCPHeader>(
                parsed.transport)) {

            ++tcp_packets;

        } else if (std::holds_alternative<network::UDPHeader>(
                       parsed.transport)) {

            ++udp_packets;

        } else if (std::holds_alternative<network::ICMPHeader>(
                       parsed.transport)) {

            ++icmp_packets;
        }

    } else {
        ++unparsed_packets;
    }

    switch (parsed.status()) {
        case network::ParseStatus::ICMPCommonHeaderOnly:
            ++icmp_common_header_only;
            break;
        case network::ParseStatus::InsufficientCapture:
            ++insufficient_capture;
            break;
        case network::ParseStatus::InvalidResult:
            ++invalid_results;
            break;
        case network::ParseStatus::Success:
            break;

        case network::ParseStatus::InvalidEthernet:
            ++invalid_ethernet;
            break;

        case network::ParseStatus::UnsupportedEtherType:
            ++unsupported_ether_type;
            break;

        case network::ParseStatus::InvalidIPv4:
            ++invalid_ipv4;
            break;

        case network::ParseStatus::FragmentedIPv4:
            ++fragmented_ipv4;
            break;

        case network::ParseStatus::UnsupportedIPProtocol:
            ++unsupported_ip_protocol;
            break;

        case network::ParseStatus::InvalidTCP:
            ++invalid_tcp;
            break;

        case network::ParseStatus::InvalidUDP:
            ++invalid_udp;
            break;

        case network::ParseStatus::InvalidICMP:
            ++invalid_icmp;
            break;
    }
}

double PacketStatistics::success_rate() const noexcept {
    if (total_packets == 0) {
        return 0.0;
    }

    return
        static_cast<double>(parsed_packets) /
        static_cast<double>(total_packets) * 100.0;
}

double PacketStatistics::average_packet_size() const noexcept {
    if (total_packets == 0) {
        return 0.0;
    }

    return
        static_cast<double>(captured_bytes) /
        static_cast<double>(total_packets);
}

}