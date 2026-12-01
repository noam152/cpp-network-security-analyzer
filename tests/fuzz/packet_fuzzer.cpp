#include "network/ethernet.hpp"
#include "network/ipv4.hpp"
#include "network/tcp.hpp"
#include "network/udp.hpp"
#include "network/icmp.hpp"
#include "network/packet.hpp"

#include <cstddef>
#include <cstdint>
#include <cstdlib>
#include <span>
#include <variant>

namespace {

void require(bool condition) {
    if (!condition) {
        std::abort();
    }
}

void validate_packet(
    const network::ParsedPacket& parsed
) {
    require(
        parsed.is_valid() ==
            (parsed.status() ==
                network::ParseStatus::Success)
    );

    if (parsed.is_valid()) {
        require(parsed.ethernet.has_value());
        require(parsed.ipv4.has_value());

        require(
            !std::holds_alternative<std::monostate>(
                parsed.transport
            )
        );
    }
}

}

extern "C" int LLVMFuzzerTestOneInput(
    const std::uint8_t* data,
    std::size_t size
) {
    const std::span<const std::uint8_t> input(
        data,
        size
    );

    const auto parsed = network::parse_packet(input);

    validate_packet(parsed);

    const auto ethernet = network::parse_ethernet(input);
    const auto ipv4 = network::parse_ipv4(input);
    const auto tcp = network::parse_tcp(input);
    const auto udp = network::parse_udp(input);
    const auto icmp = network::parse_icmp(input);

    if (ethernet) {
        require(size >= network::ETHERNET_HEADER_SIZE);
    }

    if (ipv4) {
        require(
            ipv4->header_length >=
                network::IPV4_MIN_HEADER_SIZE
        );

        require(ipv4->header_length <= size);
        require(ipv4->total_length <= size);

        require(
            ipv4->total_length >= ipv4->header_length
        );
    }

    if (tcp) {
        require(
            tcp->header_length >=
                network::TCP_MIN_HEADER_SIZE
        );

        require(tcp->header_length <= size);
    }

    if (udp) {
        require(udp->length >= network::UDP_HEADER_SIZE);
        require(udp->length <= size);
    }

    if (icmp) {
        require(
            size >= network::ICMP_COMMON_HEADER_SIZE
        );

        if (icmp->is_echo()) {
            require(
                size >= network::ICMP_ECHO_HEADER_SIZE
            );

            require(icmp->code == 0);
            require(icmp->identifier.has_value());
            require(icmp->sequence_number.has_value());
        }
    }

    return 0;
}