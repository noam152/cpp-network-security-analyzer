#pragma once

#include "security/alert.hpp"

#include <cstddef>
#include <cstdint>
#include <functional>

namespace security {

[[nodiscard]] constexpr std::uint32_t
pack_ipv4(const IPv4Address& address) noexcept {
    return
        (static_cast<std::uint32_t>(address[0]) << 24) |
        (static_cast<std::uint32_t>(address[1]) << 16) |
        (static_cast<std::uint32_t>(address[2]) << 8)  |
         static_cast<std::uint32_t>(address[3]);
}

struct IpPair {
    IPv4Address source;
    IPv4Address destination;

    bool operator==(const IpPair&) const noexcept = default;
};

struct IPv4AddressHash {
    [[nodiscard]] std::size_t operator()(
        const IPv4Address& address
    ) const noexcept {
        return std::hash<std::uint32_t>{}(
            pack_ipv4(address)
        );
    }
};

struct IpPairHash {
    [[nodiscard]] std::size_t operator()(
        const IpPair& pair
    ) const noexcept {
        const std::uint64_t source =
            pack_ipv4(pair.source);

        const std::uint64_t destination =
            pack_ipv4(pair.destination);

        const std::uint64_t combined =
            (source << 32) | destination;

        return std::hash<std::uint64_t>{}(combined);
    }
};

}