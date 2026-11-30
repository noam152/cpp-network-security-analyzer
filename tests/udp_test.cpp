#include "network/udp.hpp"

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

std::vector<std::uint8_t> make_valid_datagram() {
    return {
        0xC0, 0x00,
        0x00, 0x35,
        0x00, 0x08,
        0xAB, 0xCD
    };
}

void test_valid_udp_header() {
    const auto datagram = make_valid_datagram();

    const auto header = network::parse_udp(datagram);

    require(header.has_value(), "Header must exist");

    require(header->source_port == 49152, "Incorrect source port");
    require(header->destination_port == 53, "Incorrect destination port");
    require(header->length == 8, "Incorrect UDP length");
    require(header->checksum == 0xABCD, "Incorrect checksum");
}

void test_all_truncated_headers() {
    const auto datagram = make_valid_datagram();

    for (std::size_t size = 0;
         size < network::UDP_HEADER_SIZE;
         ++size) {

        const auto truncated =
            std::span{datagram}.first(size);

        require(
            !network::parse_udp(truncated).has_value(),
            "Truncated UDP header must be rejected"
        );
    }
}

void test_invalid_lengths() {
    auto datagram = make_valid_datagram();

    for (std::uint8_t length = 0; length < 8; ++length) {
        datagram[4] = 0;
        datagram[5] = length;

        require(
            !network::parse_udp(datagram).has_value(),
            "Invalid UDP length must be rejected"
        );
    }
}

void test_truncated_payload() {
    auto datagram = make_valid_datagram();

    datagram[5] = 20;

    require(
        !network::parse_udp(datagram).has_value(),
        "Truncated UDP payload must be rejected"
    );
}

void test_datagram_with_payload() {
    auto datagram = make_valid_datagram();

    datagram.resize(24, 0xAB);
    datagram[5] = 24;

    const auto header = network::parse_udp(datagram);

    require(header.has_value(), "Datagram with payload must be accepted");
    require(header->length == 24, "Incorrect UDP length");
    require(header->source_port == 49152, "Incorrect source port");
    require(header->destination_port == 53, "Incorrect destination port");
}

void test_trailing_bytes() {
    auto datagram = make_valid_datagram();

    datagram.resize(20, 0);

    const auto header = network::parse_udp(datagram);

    require(header.has_value(), "Trailing bytes must be accepted");
    require(header->length == 8, "Trailing bytes must not affect length");
}

void test_zero_checksum() {
    auto datagram = make_valid_datagram();

    datagram[6] = 0;
    datagram[7] = 0;

    const auto header = network::parse_udp(datagram);

    require(header.has_value(), "Zero checksum must be accepted");
    require(header->checksum == 0, "Incorrect zero checksum");
}

void test_integer_boundary_values() {
    auto datagram = make_valid_datagram();

    datagram[0] = 0xFF;
    datagram[1] = 0xFF;

    datagram[2] = 0xFF;
    datagram[3] = 0xFF;

    datagram[6] = 0xFF;
    datagram[7] = 0xFF;

    const auto header = network::parse_udp(datagram);

    require(header.has_value(), "Header must exist");

    require(header->source_port == 0xFFFF, "Incorrect maximum source port");
    require(header->destination_port == 0xFFFF, "Incorrect maximum destination port");
    require(header->checksum == 0xFFFF, "Incorrect maximum checksum");
}

void test_multibyte_length() {
    auto datagram = make_valid_datagram();

    datagram.resize(256, 0);

    datagram[4] = 0x01;
    datagram[5] = 0x00;

    const auto header = network::parse_udp(datagram);

    require(header.has_value(), "Datagram must be accepted");
    require(header->length == 256, "Incorrect multibyte length");
}

void test_maximum_declared_length() {
    auto datagram = make_valid_datagram();

    datagram.resize(65535, 0);

    datagram[4] = 0xFF;
    datagram[5] = 0xFF;

    const auto header = network::parse_udp(datagram);

    require(header.has_value(), "Maximum declared length must be accepted");
    require(header->length == 65535, "Incorrect maximum declared length");

    datagram.pop_back();

    require(
        !network::parse_udp(datagram).has_value(),
        "Truncated maximum-length datagram must be rejected"
    );
}

}

int main() {
    test_valid_udp_header();
    test_all_truncated_headers();
    test_invalid_lengths();
    test_truncated_payload();
    test_datagram_with_payload();
    test_trailing_bytes();
    test_zero_checksum();
    test_integer_boundary_values();
    test_multibyte_length();
    test_maximum_declared_length();

    std::cout << "All UDP tests passed.\n";

    return EXIT_SUCCESS;
}