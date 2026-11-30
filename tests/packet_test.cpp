#include "network/packet.hpp"

#include <algorithm>
#include <cstddef>
#include <cstdint>
#include <cstdlib>
#include <iostream>
#include <span>
#include <string_view>
#include <variant>
#include <vector>

namespace {

using Bytes = std::vector<std::uint8_t>;

void require(bool condition, std::string_view message) {
    if (!condition) {
        std::cerr << "Test failed: " << message << '\n';
        std::exit(EXIT_FAILURE);
    }
}

void update_ipv4_checksum(Bytes& frame) {
    constexpr std::size_t offset = network::ETHERNET_HEADER_SIZE;

    const std::size_t header_length =
        (frame[offset] & 0x0F) * 4;

    frame[offset + 10] = 0;
    frame[offset + 11] = 0;

    std::uint32_t sum = 0;

    for (std::size_t i = 0; i < header_length; i += 2) {
        sum +=
            (static_cast<std::uint32_t>(frame[offset + i]) << 8)
            | frame[offset + i + 1];
    }

    while (sum >> 16) {
        sum = (sum & 0xFFFF) + (sum >> 16);
    }

    const auto checksum = static_cast<std::uint16_t>(~sum);

    frame[offset + 10] =
        static_cast<std::uint8_t>(checksum >> 8);

    frame[offset + 11] =
        static_cast<std::uint8_t>(checksum & 0xFF);
}

Bytes make_frame(
    std::uint8_t protocol,
    const Bytes& payload
) {
    Bytes frame{
        // Ethernet header
        0xAA, 0xBB, 0xCC, 0xDD, 0xEE, 0xFF,
        0x11, 0x22, 0x33, 0x44, 0x55, 0x66,
        0x08, 0x00,

        // IPv4 header
        0x45, 0x00, 0x00, 0x00,
        0x12, 0x34, 0x40, 0x00,
        0x40, protocol, 0x00, 0x00,
        0xC0, 0xA8, 0x01, 0x01,
        0xC0, 0xA8, 0x01, 0x02
    };

    require(
        payload.size() <= 65515,
        "Test payload exceeds IPv4 maximum length"
    );

    const auto total_length =
        static_cast<std::uint16_t>(20 + payload.size());

    frame[16] = static_cast<std::uint8_t>(total_length >> 8);
    frame[17] = static_cast<std::uint8_t>(total_length & 0xFF);

    frame.insert(frame.end(), payload.begin(), payload.end());

    update_ipv4_checksum(frame);

    return frame;
}

Bytes make_tcp_segment() {
    return {
        0xC0, 0x00, 0x01, 0xBB,
        0x12, 0x34, 0x56, 0x78,
        0x00, 0x00, 0x00, 0x00,
        0x50, 0x02, 0xFA, 0xF0,
        0xAB, 0xCD, 0x00, 0x00
    };
}

Bytes make_udp_datagram() {
    return {
        0xC0, 0x00,
        0x00, 0x35,
        0x00, 0x08,
        0x00, 0x00
    };
}

Bytes make_icmp_message() {
    return {
        0x08, 0x00,
        0xAB, 0xCD,
        0x12, 0x34,
        0x00, 0x01
    };
}

void test_valid_tcp_packet() {
    const auto frame = make_frame(6, make_tcp_segment());
    const auto packet = network::parse_packet(frame);

    require(packet.is_valid(), "TCP packet must be valid");
    require(packet.ethernet.has_value(), "Ethernet header missing");
    require(packet.ipv4.has_value(), "IPv4 header missing");

    require(
        packet.ethernet->ether_type == 0x0800,
        "Incorrect EtherType"
    );

    require(packet.ipv4->protocol == 6, "Incorrect IP protocol");
    require(packet.ipv4->total_length == 40, "Incorrect IP length");

    require(
        std::holds_alternative<network::TCPHeader>(packet.transport),
        "TCP header missing"
    );

    const auto& tcp =
        std::get<network::TCPHeader>(packet.transport);

    require(tcp.source_port == 49152, "Incorrect source port");
    require(tcp.destination_port == 443, "Incorrect destination port");

    require(
        tcp.has_flag(network::TCPFlag::SYN),
        "SYN flag missing"
    );
}

void test_valid_udp_packet() {
    const auto frame = make_frame(17, make_udp_datagram());
    const auto packet = network::parse_packet(frame);

    require(packet.is_valid(), "UDP packet must be valid");

    require(
        std::holds_alternative<network::UDPHeader>(packet.transport),
        "UDP header missing"
    );

    const auto& udp =
        std::get<network::UDPHeader>(packet.transport);

    require(udp.source_port == 49152, "Incorrect source port");
    require(udp.destination_port == 53, "Incorrect destination port");
    require(udp.length == 8, "Incorrect UDP length");
}

void test_valid_icmp_packet() {
    const auto frame = make_frame(1, make_icmp_message());
    const auto packet = network::parse_packet(frame);

    require(packet.is_valid(), "ICMP packet must be valid");

    require(
        std::holds_alternative<network::ICMPHeader>(packet.transport),
        "ICMP header missing"
    );

    const auto& icmp =
        std::get<network::ICMPHeader>(packet.transport);

    require(icmp.is_echo(), "Expected ICMP echo message");
    require(icmp.identifier == 0x1234, "Incorrect identifier");
    require(icmp.sequence_number == 1, "Incorrect sequence number");
}

void test_invalid_ethernet() {
    const Bytes frame(13, 0);
    const auto packet = network::parse_packet(frame);

    require(
        packet.status() == network::ParseStatus::InvalidEthernet,
        "Expected InvalidEthernet"
    );

    require(!packet.ethernet.has_value(), "Unexpected Ethernet header");
    require(!packet.ipv4.has_value(), "Unexpected IPv4 header");
    require(!packet.is_valid(), "Invalid frame must not be valid");
}

void test_unsupported_ether_type() {
    auto frame = make_frame(6, make_tcp_segment());

    frame[12] = 0x86;
    frame[13] = 0xDD;

    const auto packet = network::parse_packet(frame);

    require(
        packet.status() == network::ParseStatus::UnsupportedEtherType,
        "Expected UnsupportedEtherType"
    );

    require(packet.ethernet.has_value(), "Ethernet header must be retained");
    require(!packet.ipv4.has_value(), "Unexpected IPv4 header");
}

void test_invalid_ipv4() {
    auto frame = make_frame(6, make_tcp_segment());

    frame[22] ^= 0x01;

    const auto packet = network::parse_packet(frame);

    require(
        packet.status() == network::ParseStatus::InvalidIPv4,
        "Expected InvalidIPv4"
    );

    require(packet.ethernet.has_value(), "Ethernet header must be retained");
    require(!packet.ipv4.has_value(), "Unexpected IPv4 header");
}

void test_fragmented_ipv4() {
    auto frame = make_frame(6, make_tcp_segment());

    frame[20] = 0x20;
    frame[21] = 0x00;

    update_ipv4_checksum(frame);

    const auto packet = network::parse_packet(frame);

    require(
        packet.status() == network::ParseStatus::FragmentedIPv4,
        "Expected FragmentedIPv4"
    );

    require(packet.ipv4.has_value(), "IPv4 header must be retained");

    require(
        std::holds_alternative<std::monostate>(packet.transport),
        "Fragment must not be parsed as transport header"
    );
}

void test_nonzero_fragment_offset() {
    auto frame = make_frame(6, make_tcp_segment());

    frame[20] = 0x00;
    frame[21] = 0x01;

    update_ipv4_checksum(frame);

    const auto packet = network::parse_packet(frame);

    require(
        packet.status() == network::ParseStatus::FragmentedIPv4,
        "Nonzero fragment offset must be detected"
    );
}

void test_unsupported_ip_protocol() {
    const auto frame = make_frame(99, {});
    const auto packet = network::parse_packet(frame);

    require(
        packet.status() == network::ParseStatus::UnsupportedIPProtocol,
        "Expected UnsupportedIPProtocol"
    );

    require(packet.ipv4.has_value(), "IPv4 header must be retained");

    require(
        std::holds_alternative<std::monostate>(packet.transport),
        "Unexpected transport header"
    );
}

void test_invalid_tcp() {
    const auto frame = make_frame(6, Bytes(19, 0));
    const auto packet = network::parse_packet(frame);

    require(
        packet.status() == network::ParseStatus::InvalidTCP,
        "Expected InvalidTCP"
    );

    require(packet.ipv4.has_value(), "IPv4 header must be retained");

    require(
        std::holds_alternative<std::monostate>(packet.transport),
        "Unexpected TCP header"
    );
}

void test_invalid_udp() {
    const auto frame = make_frame(17, Bytes(7, 0));
    const auto packet = network::parse_packet(frame);

    require(
        packet.status() == network::ParseStatus::InvalidUDP,
        "Expected InvalidUDP"
    );
}

void test_icmp_validation_depth() {
    using network::ParseStatus;
    Bytes error(36, 0);
    error[0] = 3;
    error[1] = 1;
    error[8] = 0x45;
    const auto frame = make_frame(1, error);
    for (const auto size : {38u, 42u, 70u}) {
        const auto packet = network::parse_packet(std::span{frame}.first(size), frame.size());
        require(packet.status() == (size < frame.size() ? ParseStatus::InsufficientCapture
                                                        : ParseStatus::ICMPCommonHeaderOnly),
                "Captured ICMP error depth");
        const auto* header = std::get_if<network::ICMPHeader>(&packet.transport);
        require(header && header->type == 3 && header->code == 1 &&
                header->depth == network::ICMPValidationDepth::CommonHeader, "Preserved observations");
    }
    error.resize(4);
    require(network::parse_packet(make_frame(1, error)).status() == ParseStatus::InvalidICMP,
            "Declared error body too short");
    error[0] = 255;
    require(network::parse_packet(make_frame(1, error)).status() == ParseStatus::ICMPCommonHeaderOnly,
            "Unknown ICMP type");
}

void test_invalid_icmp() {
    const auto frame = make_frame(1, Bytes(3, 0));
    const auto packet = network::parse_packet(frame);

    require(
        packet.status() == network::ParseStatus::InvalidICMP,
        "Expected InvalidICMP"
    );
}

void test_ethernet_padding() {
    auto frame = make_frame(17, make_udp_datagram());

    frame.resize(60, 0);

    const auto packet = network::parse_packet(frame);

    require(packet.is_valid(), "Ethernet padding must be accepted");
    require(packet.ipv4->total_length == 28, "Padding affected IP length");

    const auto& udp =
        std::get<network::UDPHeader>(packet.transport);

    require(udp.length == 8, "Padding affected UDP length");
}

void test_padding_cannot_complete_transport_header() {
    auto frame = make_frame(6, {});

    const auto fake_tcp = make_tcp_segment();

    frame.insert(frame.end(), fake_tcp.begin(), fake_tcp.end());

    const auto packet = network::parse_packet(frame);

    require(
        packet.status() == network::ParseStatus::InvalidTCP,
        "Trailing bytes must not complete TCP header"
    );
}

void test_ipv4_options() {
    auto frame = make_frame(6, make_tcp_segment());

    frame.insert(frame.begin() + 34, 4, 0x01);

    frame[14] = 0x46;
    frame[17] = 44;

    update_ipv4_checksum(frame);

    const auto packet = network::parse_packet(frame);

    require(packet.is_valid(), "IPv4 options must be accepted");
    require(packet.ipv4->header_length == 24, "Incorrect header length");

    const auto& tcp =
        std::get<network::TCPHeader>(packet.transport);

    require(
        tcp.destination_port == 443,
        "Incorrect TCP offset after IPv4 options"
    );
}

void test_all_truncated_frames() {
    const auto frame = make_frame(6, make_tcp_segment());

    for (std::size_t size = 0; size < frame.size(); ++size) {
        const auto truncated = std::span{frame}.first(size);
        const auto packet = network::parse_packet(truncated);

        const auto expected =
            size < network::ETHERNET_HEADER_SIZE
                ? network::ParseStatus::InvalidEthernet
                : network::ParseStatus::InvalidIPv4;

        require(!packet.is_valid(), "Truncated frame must be rejected");
        require(packet.status() == expected, "Incorrect truncation status");

        require(
            std::holds_alternative<std::monostate>(packet.transport),
            "Truncated frame must not contain transport header"
        );
    }
}

void test_capture_boundaries() {
    auto frame = make_frame(6, make_tcp_segment());
    const auto prefix = [&](std::size_t size) {
        return network::parse_packet(std::span{frame}.first(size), frame.size());
    };
    for (std::size_t size = 0; size < frame.size(); ++size) {
        const auto packet = prefix(size);
        require(packet.status() == network::ParseStatus::InsufficientCapture, "Missing capture");
        require(packet.ethernet.has_value() == (size >= 14), "Ethernet retention");
        require(packet.ipv4.has_value() == (size >= 34), "IPv4 retention");
    }
    frame[46] = 0x40;
    require(prefix(47).status() == network::ParseStatus::InvalidTCP, "Bad captured TCP offset");
    frame[24] ^= 1;
    require(prefix(34).status() == network::ParseStatus::InvalidIPv4, "Bad captured checksum");
    frame[14] = 0x65;
    require(prefix(15).status() == network::ParseStatus::InvalidIPv4, "Bad captured version");

    frame = make_frame(17, make_udp_datagram());
    frame.resize(frame.size() + 6, 0);
    require(prefix(frame.size() - 6).is_valid(), "Only padding missing");
    frame[39] = 7;
    require(prefix(40).status() == network::ParseStatus::InvalidUDP, "Bad captured UDP length");
}

void test_result_owns_parsed_data() {
    auto frame = make_frame(6, make_tcp_segment());

    const auto packet = network::parse_packet(frame);

    require(packet.is_valid(), "Packet must be valid");

    std::fill(frame.begin(), frame.end(), 0);

    const auto& tcp =
        std::get<network::TCPHeader>(packet.transport);

    require(tcp.destination_port == 443, "Parsed data was modified");
    require(packet.ipv4->source_ip[0] == 192, "Parsed IP was modified");
}

}

int main() {
    test_valid_tcp_packet();
    test_valid_udp_packet();
    test_valid_icmp_packet();
    test_invalid_ethernet();
    test_unsupported_ether_type();
    test_invalid_ipv4();
    test_fragmented_ipv4();
    test_nonzero_fragment_offset();
    test_unsupported_ip_protocol();
    test_invalid_tcp();
    test_invalid_udp();
    test_invalid_icmp();
    test_icmp_validation_depth();
    test_ethernet_padding();
    test_padding_cannot_complete_transport_header();
    test_ipv4_options();
    test_all_truncated_frames();
    test_capture_boundaries();
    test_result_owns_parsed_data();

    std::cout << "All packet integration tests passed.\n";

    return EXIT_SUCCESS;
}