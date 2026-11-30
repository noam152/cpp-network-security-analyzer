#include "network/ipv4.hpp"

#include <array>
#include <cstddef>
#include <cstdint>
#include <cstdlib>
#include <iostream>
#include <span>
#include <string_view>
#include <vector>

namespace {

void require(bool condition, std::string_view message) {
    if (!condition) {
        std::cerr << "Test failed: " << message << '\n';
        std::exit(EXIT_FAILURE);
    }
}

std::vector<std::uint8_t> make_valid_packet() {
    return {
        0x45, 0x00, 0x00, 0x14,
        0x12, 0x34, 0x40, 0x00,
        0x40, 0x06, 0xA5, 0x5C,
        0xC0, 0xA8, 0x01, 0x01,
        0xC0, 0xA8, 0x01, 0x02
    };
}

void update_checksum(
    std::vector<std::uint8_t>& packet
) {
    const std::size_t header_length =
        (packet[0] & 0x0F) * 4;

    packet[10] = 0;
    packet[11] = 0;

    std::uint32_t sum = 0;

    for (std::size_t i = 0; i < header_length; i += 2) {
        sum +=
            (static_cast<std::uint32_t>(packet[i]) << 8)
            | packet[i + 1];
    }

    while (sum >> 16) {
        sum = (sum & 0xFFFF) + (sum >> 16);
    }

    const auto checksum =
        static_cast<std::uint16_t>(~sum);

    packet[10] = static_cast<std::uint8_t>(checksum >> 8);
    packet[11] = static_cast<std::uint8_t>(checksum & 0xFF);
}

void test_valid_ipv4_header() {
    const auto packet = make_valid_packet();

    const auto header = network::parse_ipv4(packet);

    require(header.has_value(), "Header must exist");

    require(header->version == 4, "Incorrect version");
    require(header->header_length == 20, "Incorrect header length");
    require(header->dscp == 0, "Incorrect DSCP");
    require(header->ecn == 0, "Incorrect ECN");
    require(header->total_length == 20, "Incorrect total length");
    require(header->identification == 0x1234, "Incorrect identification");
    require(header->flags == 2, "Incorrect flags");
    require(header->fragment_offset == 0, "Incorrect fragment offset");
    require(header->ttl == 64, "Incorrect TTL");
    require(header->protocol == 6, "Incorrect protocol");
    require(header->checksum == 0xA55C, "Incorrect checksum");

    const std::array<std::uint8_t, 4> expected_source{
        192, 168, 1, 1
    };

    const std::array<std::uint8_t, 4> expected_destination{
        192, 168, 1, 2
    };

    require(
        header->source_ip == expected_source,
        "Incorrect source IP"
    );

    require(
        header->destination_ip == expected_destination,
        "Incorrect destination IP"
    );
}

void test_invalid_checksum() {
    auto packet = make_valid_packet();

    packet[8] ^= 0x01;

    const auto header = network::parse_ipv4(packet);

    require(
        !header.has_value(),
        "Invalid checksum must be rejected"
    );
}

void test_invalid_version() {
    auto packet = make_valid_packet();

    packet[0] = 0x65;
    update_checksum(packet);

    require(
        !network::parse_ipv4(packet).has_value(),
        "Invalid IP version must be rejected"
    );
}

void test_invalid_ihl() {
    auto packet = make_valid_packet();

    packet[0] = 0x44;
    update_checksum(packet);

    require(
        !network::parse_ipv4(packet).has_value(),
        "Invalid IHL must be rejected"
    );
}

void test_all_truncated_headers() {
    const auto packet = make_valid_packet();

    for (std::size_t size = 0;
         size < network::IPV4_MIN_HEADER_SIZE;
         ++size) {

        const auto truncated =
            std::span{packet}.first(size);

        require(
            !network::parse_ipv4(truncated).has_value(),
            "Truncated IPv4 header must be rejected"
        );
    }
}

void test_variable_header_lengths() {
    for (std::uint8_t ihl = 5; ihl <= 15; ++ihl) {
        auto packet = make_valid_packet();

        const std::size_t header_length = ihl * 4;

        packet.resize(header_length, 0);

        packet[0] = 0x40 | ihl;
        packet[2] = 0;
        packet[3] = static_cast<std::uint8_t>(header_length);

        update_checksum(packet);

        const auto header = network::parse_ipv4(packet);

        require(header.has_value(), "Valid IHL must be accepted");

        require(
            header->header_length == header_length,
            "Incorrect variable header length"
        );
    }
}

void test_truncated_options() {
    auto packet = make_valid_packet();

    packet[0] = 0x46;

    require(
        !network::parse_ipv4(packet).has_value(),
        "Truncated options must be rejected"
    );
}

void test_total_length_too_small() {
    auto packet = make_valid_packet();

    packet[3] = 19;
    update_checksum(packet);

    require(
        !network::parse_ipv4(packet).has_value(),
        "Total length smaller than header must be rejected"
    );
}

void test_total_length_too_large() {
    auto packet = make_valid_packet();

    packet[3] = 40;
    update_checksum(packet);

    require(
        !network::parse_ipv4(packet).has_value(),
        "Truncated IPv4 packet must be rejected"
    );
}

void test_packet_with_payload() {
    auto packet = make_valid_packet();

    packet.resize(40, 0xAB);
    packet[3] = 40;

    update_checksum(packet);

    const auto header = network::parse_ipv4(packet);

    require(header.has_value(), "Packet with payload must be accepted");
    require(header->header_length == 20, "Incorrect header length");
    require(header->total_length == 40, "Incorrect total length");
}

void test_packet_with_padding() {
    auto packet = make_valid_packet();

    packet.resize(46, 0);

    const auto header = network::parse_ipv4(packet);

    require(header.has_value(), "Packet with padding must be accepted");
    require(header->total_length == 20, "Padding must not affect total length");
}


void test_bit_fields() {
    auto packet = make_valid_packet();

    packet[1] = 0xB9;

    packet[6] = 0x20;
    packet[7] = 0x14;

    packet[9] = 17;

    packet.resize(28, 0);
    packet[3] = 28;

    update_checksum(packet);

    const auto header = network::parse_ipv4(packet);

    require(header.has_value(), "Header must exist");

    require(header->dscp == 46, "Incorrect DSCP");
    require(header->ecn == 1, "Incorrect ECN");
    require(header->flags == 1, "Incorrect flags");
    require(header->fragment_offset == 20, "Incorrect fragment offset");
    require(header->protocol == 17, "Incorrect protocol");
}

void test_options_checksum() {
    auto packet = make_valid_packet();

    packet.resize(24, 0x01);
    packet[0] = 0x46;
    packet[3] = 24;

    update_checksum(packet);

    require(
        network::parse_ipv4(packet).has_value(),
        "Valid options checksum must be accepted"
    );

    packet[23] ^= 0x01;

    require(
        !network::parse_ipv4(packet).has_value(),
        "Modified options must invalidate checksum"
    );
}
}

int main() {
    test_valid_ipv4_header();
    test_invalid_checksum();
    test_invalid_version();
    test_invalid_ihl();
    test_all_truncated_headers();
    test_variable_header_lengths();
    test_truncated_options();
    test_total_length_too_small();
    test_total_length_too_large();
    test_packet_with_payload();
    test_packet_with_padding();
    test_bit_fields();
    test_options_checksum();

    std::cout << "All IPv4 tests passed.\n";

    return EXIT_SUCCESS;
}