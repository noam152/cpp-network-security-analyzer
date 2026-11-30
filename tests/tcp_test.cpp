#include "network/tcp.hpp"

#include <cstddef>
#include <cstdint>
#include <cstdlib>
#include <iostream>
#include <span>
#include <string_view>
#include <vector>
#include <array>

namespace {

void require(bool condition, std::string_view message) {
    if (!condition) {
        std::cerr << "Test failed: " << message << '\n';
        std::exit(EXIT_FAILURE);
    }
}

std::vector<std::uint8_t> make_valid_segment() {
    return {
        0xC0, 0x00, 0x01, 0xBB,
        0x12, 0x34, 0x56, 0x78,
        0x00, 0x00, 0x00, 0x00,
        0x50, 0x02, 0xFA, 0xF0,
        0xAB, 0xCD, 0x00, 0x00
    };
}

void test_valid_tcp_header() {
    const auto segment = make_valid_segment();

    const auto header = network::parse_tcp(segment);

    require(header.has_value(), "Header must exist");

    require(header->source_port == 49152, "Incorrect source port");
    require(header->destination_port == 443, "Incorrect destination port");

    require(
        header->sequence_number == 0x12345678,
        "Incorrect sequence number"
    );

    require(
        header->acknowledgment_number == 0,
        "Incorrect acknowledgment number"
    );

    require(header->header_length == 20, "Incorrect header length");
    require(header->reserved == 0, "Incorrect reserved bits");
    require(header->flags == 0x02, "Incorrect flags");
    require(header->window_size == 64240, "Incorrect window size");
    require(header->checksum == 0xABCD, "Incorrect checksum");
    require(header->urgent_pointer == 0, "Incorrect urgent pointer");

    require(
        header->has_flag(network::TCPFlag::SYN),
        "SYN flag must be set"
    );

    require(
        !header->has_flag(network::TCPFlag::ACK),
        "ACK flag must not be set"
    );
}

void test_all_truncated_headers() {
    const auto segment = make_valid_segment();

    for (std::size_t size = 0;
         size < network::TCP_MIN_HEADER_SIZE;
         ++size) {

        const auto truncated =
            std::span{segment}.first(size);

        require(
            !network::parse_tcp(truncated).has_value(),
            "Truncated TCP header must be rejected"
        );
    }
}

void test_invalid_data_offsets() {
    auto segment = make_valid_segment();

    for (std::uint8_t offset = 0; offset < 5; ++offset) {
        segment[12] = static_cast<std::uint8_t>(offset << 4);

        require(
            !network::parse_tcp(segment).has_value(),
            "Invalid data offset must be rejected"
        );
    }
}

void test_variable_header_lengths() {
    for (std::uint8_t offset = 5; offset <= 15; ++offset) {
        auto segment = make_valid_segment();

        const std::size_t header_length = offset * 4;

        segment.resize(header_length, 0);

        segment[12] = static_cast<std::uint8_t>(offset << 4);

        const auto header = network::parse_tcp(segment);

        require(
            header.has_value(),
            "Valid data offset must be accepted"
        );

        require(
            header->header_length == header_length,
            "Incorrect variable header length"
        );
    }
}
void test_truncated_options() {
    auto segment = make_valid_segment();

    segment[12] = 0x60;

    require(
        !network::parse_tcp(segment).has_value(),
        "Truncated TCP options must be rejected"
    );
}

void test_segment_with_payload() {
    auto segment = make_valid_segment();

    segment.resize(100, 0xAB);

    const auto header = network::parse_tcp(segment);

    require(header.has_value(), "Segment with payload must be accepted");

    require(
        header->header_length == 20,
        "Payload must not affect header length"
    );

    require(
        header->destination_port == 443,
        "Payload must not affect destination port"
    );

    require(
        header->sequence_number == 0x12345678,
        "Payload must not affect sequence number"
    );
}

void test_all_flag_combinations() {
    auto segment = make_valid_segment();

    constexpr std::array flag_types{
        network::TCPFlag::FIN,
        network::TCPFlag::SYN,
        network::TCPFlag::RST,
        network::TCPFlag::PSH,
        network::TCPFlag::ACK,
        network::TCPFlag::URG,
        network::TCPFlag::ECE,
        network::TCPFlag::CWR
    };

    for (unsigned int value = 0; value < 256; ++value) {
        segment[13] = static_cast<std::uint8_t>(value);

        const auto header = network::parse_tcp(segment);

        require(header.has_value(), "Header must exist");

        require(
            header->flags == value,
            "Incorrect flags decoding"
        );

        for (const auto flag : flag_types) {
            const bool expected =
                (value & static_cast<std::uint8_t>(flag)) != 0;

            require(
                header->has_flag(flag) == expected,
                "Incorrect flag detection"
            );
        }
    }
}

void test_integer_boundary_values() {
    auto segment = make_valid_segment();

    for (std::size_t i = 0; i < 12; ++i) {
        segment[i] = 0xFF;
    }

    for (std::size_t i = 14; i < 20; ++i) {
        segment[i] = 0xFF;
    }

    const auto header = network::parse_tcp(segment);

    require(header.has_value(), "Header must exist");

    require(
        header->source_port == 0xFFFF,
        "Incorrect maximum source port"
    );

    require(
        header->destination_port == 0xFFFF,
        "Incorrect maximum destination port"
    );

    require(
        header->sequence_number == 0xFFFFFFFFu,
        "Incorrect maximum sequence number"
    );

    require(
        header->acknowledgment_number == 0xFFFFFFFFu,
        "Incorrect maximum acknowledgment number"
    );

    require(header->window_size == 0xFFFF, "Incorrect window size");
    require(header->checksum == 0xFFFF, "Incorrect checksum");
    require(header->urgent_pointer == 0xFFFF, "Incorrect urgent pointer");
}

void test_reserved_bits() {
    auto segment = make_valid_segment();

    segment[12] = 0x5F;

    const auto header = network::parse_tcp(segment);

    require(header.has_value(), "Header must exist");
    require(header->header_length == 20, "Incorrect header length");
    require(header->reserved == 0x07, "Incorrect reserved bits");
}
}

int main() {
    test_valid_tcp_header();
    test_all_truncated_headers();
    test_invalid_data_offsets();
    test_variable_header_lengths();
    test_truncated_options();
    test_segment_with_payload();
    test_all_flag_combinations();
    test_integer_boundary_values();
    test_reserved_bits();
    for (const auto flags : {0x00, 0x92}) {
        auto segment = make_valid_segment();
        segment[12] = 0x51;
        segment[13] = flags;
        const auto tcp = network::parse_tcp(segment);
        require(tcp && tcp->ae && tcp->reserved == 0 && tcp->flags == flags,
                "AE must be independent of byte 13 flags and reserved bits");
    }

    std::cout << "All TCP tests passed.\n";

    return EXIT_SUCCESS;
}