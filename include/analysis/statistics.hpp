#pragma once

#include "capture/pcap.hpp"
#include "network/packet.hpp"

#include <cstdint>

namespace analysis {

struct PacketStatistics {
    std::uint64_t total_packets = 0;

    std::uint64_t captured_bytes = 0;
    std::uint64_t original_bytes = 0;
    std::uint64_t truncated_captures = 0;

    std::uint64_t parsed_packets = 0;
    std::uint64_t unparsed_packets = 0;

    std::uint64_t ethernet_packets = 0;
    std::uint64_t ipv4_packets = 0;

    std::uint64_t tcp_packets = 0;
    std::uint64_t udp_packets = 0;
    std::uint64_t icmp_packets = 0;

    std::uint64_t insufficient_capture = 0;
    std::uint64_t icmp_common_header_only = 0;
    std::uint64_t invalid_results = 0;
    std::uint64_t invalid_ethernet = 0;
    std::uint64_t unsupported_ether_type = 0;

    std::uint64_t invalid_ipv4 = 0;
    std::uint64_t fragmented_ipv4 = 0;
    std::uint64_t unsupported_ip_protocol = 0;

    std::uint64_t invalid_tcp = 0;
    std::uint64_t invalid_udp = 0;
    std::uint64_t invalid_icmp = 0;

    void record(
        const capture::PcapPacket& captured,
        const network::ParsedPacket& parsed
    ) noexcept;

    [[nodiscard]] double success_rate() const noexcept;

    [[nodiscard]] double average_packet_size() const noexcept;
};

}