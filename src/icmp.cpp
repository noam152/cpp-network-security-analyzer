#include "network/icmp.hpp"

namespace network {

namespace {

std::uint16_t read_uint16_be(
    std::span<const std::uint8_t> data,
    std::size_t offset
) {
    return static_cast<std::uint16_t>(
        (static_cast<std::uint16_t>(data[offset]) << 8)
        | data[offset + 1]
    );
}

}

std::optional<ICMPHeader> parse_icmp(
    std::span<const std::uint8_t> message
) {
    if (message.size() < ICMP_COMMON_HEADER_SIZE) {
        return std::nullopt;
    }

    ICMPHeader header{};

    header.type = message[0];
    header.code = message[1];
    header.checksum = read_uint16_be(message, 2);

    if (header.is_echo()) {
        if (message.size() < ICMP_ECHO_HEADER_SIZE) {
            return std::nullopt;
        }

        if (header.code != 0) {
            return std::nullopt;
        }

        header.depth = ICMPValidationDepth::EchoHeader;
        header.identifier = read_uint16_be(message, 4);
        header.sequence_number = read_uint16_be(message, 6);
    }

    return header;
}

}