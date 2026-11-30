#include "network/ethernet.hpp"

#include <algorithm>

namespace network {

std::optional<EthernetHeader> parse_ethernet(
    std::span<const std::uint8_t> packet
) {
    if (packet.size() < ETHERNET_HEADER_SIZE) {
        return std::nullopt;
    }

    EthernetHeader header{};

    std::copy_n(
        packet.begin(),
        6,
        header.destination_mac.begin()
    );

    std::copy_n(
        packet.begin() + 6,
        6,
        header.source_mac.begin()
    );

    header.ether_type = static_cast<std::uint16_t>(
        (static_cast<std::uint16_t>(packet[12]) << 8)
        | packet[13]
    );

    return header;
}

}