#include "network/ethernet.hpp"

#include <array>
#include <cstdlib>
#include <iostream>
#include <string_view>
#include <cstddef>
#include <cstdint>
#include <span>

void require(bool condition, std::string_view message) {
    if (!condition) {
        std::cerr << "Test failed: " << message << '\n';
        std::exit(EXIT_FAILURE);
    }
}

void test_valid_ethernet_header() {
    const std::array<std::uint8_t, 14> packet{
        0xAA, 0xBB, 0xCC, 0xDD, 0xEE, 0xFF,
        0x11, 0x22, 0x33, 0x44, 0x55, 0x66,
        0x08, 0x00
    };

    const auto header = network::parse_ethernet(packet);

    require(header.has_value(), "Header must exist");

    const std::array<std::uint8_t, 6> expected_destination{
        0xAA, 0xBB, 0xCC, 0xDD, 0xEE, 0xFF
    };

    const std::array<std::uint8_t, 6> expected_source{
        0x11, 0x22, 0x33, 0x44, 0x55, 0x66
    };

    require(
        header->destination_mac == expected_destination,
        "Incorrect destination MAC"
    );

    require(
        header->source_mac == expected_source,
        "Incorrect source MAC"
    );

    require(
        header->ether_type == 0x0800,
        "Incorrect EtherType"
    );
}

void test_truncated_ethernet_header() {
    const std::array<std::uint8_t, 13> packet{};

    const auto header = network::parse_ethernet(packet);

    require(
        !header.has_value(),
        "Truncated header must be rejected"
    );
}

void test_empty_packet() {
    const std::array<std::uint8_t, 0> packet{};

    const auto header = network::parse_ethernet(packet);

    require(
        !header.has_value(),
        "Empty packet must be rejected"
    );
}

void test_all_truncated_headers() {
    const std::array<std::uint8_t, 14> packet{};

    for (std::size_t size = 0;
         size < network::ETHERNET_HEADER_SIZE;
         ++size) {

        const auto truncated = std::span{packet}.first(size);

        const auto header = network::parse_ethernet(truncated);

        require(
            !header.has_value(),
            "Truncated header must be rejected"
        );
    }
}

void test_ethernet_with_payload() {
    const std::array<std::uint8_t, 18> packet{
        0xAA, 0xBB, 0xCC, 0xDD, 0xEE, 0xFF,
        0x11, 0x22, 0x33, 0x44, 0x55, 0x66,
        0x08, 0x00,
        0xDE, 0xAD, 0xBE, 0xEF
    };

    const auto header = network::parse_ethernet(packet);

    require(header.has_value(), "Header must exist");

    require(
        header->ether_type == 0x0800,
        "Payload must not affect EtherType"
    );
}

void test_different_ether_types() {
    std::array<std::uint8_t, 14> packet{};

    const std::array<std::uint16_t, 5> types{
        0x0800,
        0x0806,
        0x86DD,
        0x8100,
        0xFFFF
    };

    for (const auto type : types) {
        packet[12] = static_cast<std::uint8_t>(type >> 8);

        packet[13] = static_cast<std::uint8_t>(type & 0xFF);

        const auto header = network::parse_ethernet(packet);

        require(header.has_value(), "Header must exist");

        require(
            header->ether_type == type,
            "Incorrect EtherType decoding"
        );
    }
}

int main() {
    test_valid_ethernet_header();
    test_truncated_ethernet_header();
    test_empty_packet();
    test_all_truncated_headers();
    test_ethernet_with_payload();
    test_different_ether_types();

    std::cout << "All Ethernet tests passed.\n";

    return EXIT_SUCCESS;
}