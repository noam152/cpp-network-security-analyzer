#include "network/tcp.hpp"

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

std::uint32_t read_uint32_be(
    std::span<const std::uint8_t> data,
    std::size_t offset
) {
    return
        (static_cast<std::uint32_t>(data[offset]) << 24)
        | (static_cast<std::uint32_t>(data[offset + 1]) << 16)
        | (static_cast<std::uint32_t>(data[offset + 2]) << 8)
        | static_cast<std::uint32_t>(data[offset + 3]);
}

}

std::optional<TCPHeader> parse_tcp(
    std::span<const std::uint8_t> segment
) {
    if (segment.size() < TCP_MIN_HEADER_SIZE) {
        return std::nullopt;
    }

    TCPHeader header{};

    const std::uint8_t data_offset = segment[12] >> 4;

    if (data_offset < 5) {
        return std::nullopt;
    }

    header.header_length = data_offset * 4;

    if (segment.size() < header.header_length) {
        return std::nullopt;
    }

    header.source_port = read_uint16_be(segment, 0);
    header.destination_port = read_uint16_be(segment, 2);

    header.sequence_number = read_uint32_be(segment, 4);
    header.acknowledgment_number = read_uint32_be(segment, 8);

    header.reserved = (segment[12] >> 1) & 0x07;
    header.ae = (segment[12] & 0x01) != 0;
    header.flags = segment[13];

    header.window_size = read_uint16_be(segment, 14);
    header.checksum = read_uint16_be(segment, 16);
    header.urgent_pointer = read_uint16_be(segment, 18);

    return header;
}

}