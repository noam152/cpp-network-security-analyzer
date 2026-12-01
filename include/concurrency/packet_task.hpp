#pragma once

#include "capture/pcap.hpp"
#include "network/packet.hpp"

#include <cstdint>
#include <utility>

namespace concurrency {

using SequenceNumber = std::uint64_t;

struct PacketTask {
    SequenceNumber sequence;
    capture::PcapPacket packet;
};

struct PacketResult {
    SequenceNumber sequence;
    capture::PcapPacket packet;
    network::ParsedPacket parsed;
};

[[nodiscard]] inline PacketResult parse_task(
    PacketTask task
) {
    auto parsed = network::parse_packet(
        task.packet.frame_data(),
        task.packet.original_frame_length()
    );

    return PacketResult{
        task.sequence,
        std::move(task.packet),
        std::move(parsed)
    };
}

}