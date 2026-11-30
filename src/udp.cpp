#include "network/udp.hpp"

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

std::optional<UDPHeader> parse_udp(
    std::span<const std::uint8_t> datagram
) {
    return parse_udp(datagram, datagram.size());
}

std::optional<UDPHeader> parse_udp(
    std::span<const std::uint8_t> datagram,
    std::size_t original_length
) {
    if (datagram.size() < UDP_HEADER_SIZE) {
        return std::nullopt;
    }

    UDPHeader header{};

    header.source_port = read_uint16_be(datagram, 0);
    header.destination_port = read_uint16_be(datagram, 2);
    header.length = read_uint16_be(datagram, 4);
    header.checksum = read_uint16_be(datagram, 6);

    if (header.length < UDP_HEADER_SIZE ||
        header.length > original_length) {
        return std::nullopt;
    }

    return header;
}

}