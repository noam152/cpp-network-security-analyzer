#include "network/ipv4.hpp"

#include <algorithm>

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

bool validate_ipv4_checksum(
    std::span<const std::uint8_t> header
) {
    std::uint32_t sum = 0;

    for (std::size_t i = 0; i < header.size(); i += 2) {
        sum += read_uint16_be(header, i);
    }

    while (sum >> 16) {
        sum = (sum & 0xFFFF) + (sum >> 16);
    }

    return sum == 0xFFFF;
}

}

std::optional<IPv4Header> parse_ipv4(
    std::span<const std::uint8_t> packet
) {
    return parse_ipv4(packet, packet.size());
}

std::optional<IPv4Header> parse_ipv4(
    std::span<const std::uint8_t> packet,
    std::size_t original_length
) {
    if (packet.size() < IPV4_MIN_HEADER_SIZE) {
        return std::nullopt;
    }

    IPv4Header header{};

    header.version = packet[0] >> 4;

    const std::uint8_t ihl = packet[0] & 0x0F;

    if (header.version != 4 || ihl < 5) {
        return std::nullopt;
    }

    header.header_length = ihl * 4;

    if (packet.size() < header.header_length) {
        return std::nullopt;
    }

    header.dscp = packet[1] >> 2;
    header.ecn = packet[1] & 0x03;

    header.total_length = read_uint16_be(packet, 2);

    if (header.total_length < header.header_length ||
        header.total_length > original_length) {
        return std::nullopt;
    }

    if (!validate_ipv4_checksum(
        packet.first(header.header_length))) {
    return std::nullopt;
}

    header.identification = read_uint16_be(packet, 4);

    const std::uint16_t fragment_field =
        read_uint16_be(packet, 6);

    header.flags = fragment_field >> 13;
    header.fragment_offset = fragment_field & 0x1FFF;

    header.ttl = packet[8];
    header.protocol = packet[9];
    header.checksum = read_uint16_be(packet, 10);

    std::copy_n(
        packet.begin() + 12,
        4,
        header.source_ip.begin()
    );

    std::copy_n(
        packet.begin() + 16,
        4,
        header.destination_ip.begin()
    );

    return header;
}

}