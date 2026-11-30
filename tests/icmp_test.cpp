#include "network/icmp.hpp"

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

std::vector<std::uint8_t> make_echo_request() {
    return {
        0x08, 0x00,
        0xAB, 0xCD,
        0x12, 0x34,
        0x00, 0x01
    };
}

void test_valid_echo_request() {
    const auto message = make_echo_request();
    const auto header = network::parse_icmp(message);

    require(header.has_value(), "Header must exist");
    require(header->type == 8, "Incorrect type");
    require(header->code == 0, "Incorrect code");
    require(header->checksum == 0xABCD, "Incorrect checksum");

    require(
        header->identifier.has_value(),
        "Identifier must exist"
    );

    require(
        header->sequence_number.has_value(),
        "Sequence number must exist"
    );

    require(*header->identifier == 0x1234, "Incorrect identifier");
    require(*header->sequence_number == 1, "Incorrect sequence number");

    require(
        header->is_type(network::ICMPType::EchoRequest),
        "Incorrect message type"
    );

    require(header->is_echo(), "Message must be an echo message");
}

void test_valid_echo_reply() {
    auto message = make_echo_request();

    message[0] = 0;

    const auto header = network::parse_icmp(message);

    require(header.has_value(), "Echo reply must be accepted");

    require(
        header->is_type(network::ICMPType::EchoReply),
        "Incorrect echo reply type"
    );

    require(header->is_echo(), "Echo reply must be an echo message");
    require(header->identifier == 0x1234, "Incorrect identifier");
    require(header->sequence_number == 1, "Incorrect sequence number");
}

void test_truncated_common_headers() {
    const auto message = make_echo_request();

    for (std::size_t size = 0;
         size < network::ICMP_COMMON_HEADER_SIZE;
         ++size) {

        const auto truncated = std::span{message}.first(size);

        require(
            !network::parse_icmp(truncated).has_value(),
            "Truncated common header must be rejected"
        );
    }
}

void test_truncated_echo_headers() {
    auto message = make_echo_request();

    for (const std::uint8_t type : {std::uint8_t{0}, std::uint8_t{8}}) {
        message[0] = type;

        for (std::size_t size = network::ICMP_COMMON_HEADER_SIZE;
             size < network::ICMP_ECHO_HEADER_SIZE;
             ++size) {

            const auto truncated = std::span{message}.first(size);

            require(
                !network::parse_icmp(truncated).has_value(),
                "Truncated echo header must be rejected"
            );
        }
    }
}

void test_invalid_echo_codes() {
    auto message = make_echo_request();

    for (const std::uint8_t type : {std::uint8_t{0}, std::uint8_t{8}}) {
        message[0] = type;

        for (unsigned int code = 1; code < 256; ++code) {
            message[1] = static_cast<std::uint8_t>(code);

            require(
                !network::parse_icmp(message).has_value(),
                "Invalid echo code must be rejected"
            );
        }
    }
}

void test_destination_unreachable() {
    const std::vector<std::uint8_t> message{
        0x03, 0x03,
        0x12, 0x34,
        0x00, 0x00, 0x00, 0x00
    };

    const auto header = network::parse_icmp(message);

    require(header.has_value(), "Header must exist");

    require(
        header->is_type(network::ICMPType::DestinationUnreachable),
        "Incorrect message type"
    );

    require(header->code == 3, "Incorrect message code");
    require(header->checksum == 0x1234, "Incorrect checksum");

    require(!header->is_echo(), "Message must not be an echo message");
    require(!header->identifier.has_value(), "Identifier must not exist");

    require(
        !header->sequence_number.has_value(),
        "Sequence number must not exist"
    );
}

void test_unknown_message_type() {
    const std::vector<std::uint8_t> message{
        0xFF, 0x00,
        0x12, 0x34
    };

    const auto header = network::parse_icmp(message);

    require(header.has_value(), "Unknown type must be parsed");
    require(header->type == 255, "Incorrect unknown type");
    require(!header->is_echo(), "Unknown type must not be an echo message");
    require(!header->identifier.has_value(), "Identifier must not exist");
    require(!header->sequence_number.has_value(), "Sequence must not exist");
}

void test_echo_with_payload() {
    auto message = make_echo_request();

    message.resize(64, 0xAB);

    const auto header = network::parse_icmp(message);

    require(header.has_value(), "Echo with payload must be accepted");
    require(header->identifier == 0x1234, "Payload affected identifier");
    require(header->sequence_number == 1, "Payload affected sequence");
}

void test_zero_echo_fields() {
    auto message = make_echo_request();

    for (std::size_t i = 4; i < 8; ++i) {
        message[i] = 0;
    }

    const auto header = network::parse_icmp(message);

    require(header.has_value(), "Header must exist");
    require(header->identifier.has_value(), "Identifier must exist");
    require(header->sequence_number.has_value(), "Sequence must exist");

    require(*header->identifier == 0, "Incorrect zero identifier");
    require(*header->sequence_number == 0, "Incorrect zero sequence");
}

void test_integer_boundary_values() {
    auto message = make_echo_request();

    for (std::size_t i = 2; i < 8; ++i) {
        message[i] = 0xFF;
    }

    const auto header = network::parse_icmp(message);

    require(header.has_value(), "Header must exist");
    require(header->checksum == 0xFFFF, "Incorrect maximum checksum");
    require(header->identifier == 0xFFFF, "Incorrect maximum identifier");
    require(header->sequence_number == 0xFFFF, "Incorrect maximum sequence");
}

void test_all_message_types() {
    std::vector<std::uint8_t> message(8, 0);

    for (unsigned int type = 0; type < 256; ++type) {
        message[0] = static_cast<std::uint8_t>(type);

        const auto header = network::parse_icmp(message);

        require(header.has_value(), "Header must exist");
        require(header->type == type, "Incorrect type decoding");

        const bool expected_echo = type == 0 || type == 8;

        require(
            header->is_echo() == expected_echo,
            "Incorrect echo classification"
        );

        require(
            header->identifier.has_value() == expected_echo,
            "Incorrect identifier presence"
        );

        require(
            header->sequence_number.has_value() == expected_echo,
            "Incorrect sequence number presence"
        );
    }
}

}

int main() {
    test_valid_echo_request();
    test_valid_echo_reply();
    test_truncated_common_headers();
    test_truncated_echo_headers();
    test_invalid_echo_codes();
    test_destination_unreachable();
    test_unknown_message_type();
    test_echo_with_payload();
    test_zero_echo_fields();
    test_integer_boundary_values();
    test_all_message_types();

    std::cout << "All ICMP tests passed.\n";

    return EXIT_SUCCESS;
}