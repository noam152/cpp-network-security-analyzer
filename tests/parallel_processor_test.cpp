#include "capture/pcap.hpp"
#include "concurrency/parallel_processor.hpp"
#include "network/packet.hpp"

#include <cstddef>
#include <cstdint>
#include <exception>
#include <iostream>
#include <stdexcept>
#include <utility>
#include <vector>

namespace {

using concurrency::ParallelConfig;
using concurrency::ParallelProcessor;
using concurrency::PacketResult;

void require(bool condition, const char* message) {
    if (!condition) {
        throw std::runtime_error(message);
    }
}

template <typename Exception, typename Function>
void require_throws(
    Function&& function,
    const char* message
) {
    bool caught = false;

    try {
        std::forward<Function>(function)();

    } catch (const Exception&) {
        caught = true;
    }

    require(caught, message);
}

std::vector<capture::PcapPacket> load_packets(
    const char* filename
) {
    capture::PcapReader reader(filename);

    require(
        reader.status() == capture::ReadStatus::Success,
        "Cannot open packet fixture"
    );

    std::vector<capture::PcapPacket> packets;

    while (true) {
        auto result = reader.read_next();

        if (result.status ==
            capture::ReadStatus::EndOfFile) {
            break;
        }

        require(
            result.status == capture::ReadStatus::Success,
            "Cannot read packet fixture"
        );

        require(
            result.packet.has_value(),
            "Missing packet record"
        );

        packets.push_back(
            std::move(*result.packet)
        );
    }

    require(!packets.empty(), "Empty packet fixture");

    return packets;
}

void compare_results(
    const PacketResult& actual,
    const capture::PcapPacket& expected_packet,
    const network::ParsedPacket& expected_parsed,
    std::uint64_t expected_sequence
) {
    require(
        actual.sequence == expected_sequence,
        "Packet sequence mismatch"
    );

    require(
        actual.packet.timestamp_seconds ==
            expected_packet.timestamp_seconds,
        "Timestamp seconds mismatch"
    );

    require(
        actual.packet.timestamp_fraction ==
            expected_packet.timestamp_fraction,
        "Timestamp fraction mismatch"
    );

    require(
        actual.packet.captured_length ==
            expected_packet.captured_length,
        "Captured length mismatch"
    );

    require(
        actual.packet.original_length ==
            expected_packet.original_length,
        "Original length mismatch"
    );

    require(
        actual.packet.data == expected_packet.data,
        "Packet bytes changed"
    );
    require(actual.packet.fcs_length_bytes == expected_packet.fcs_length_bytes,
            "FCS metadata changed");

    require(
        actual.parsed.status() ==
            expected_parsed.status(),
        "Parse status mismatch"
    );

    require(
        actual.parsed.is_valid() ==
            expected_parsed.is_valid(),
        "Parse validity mismatch"
    );

    require(
        actual.parsed.ethernet.has_value() ==
            expected_parsed.ethernet.has_value(),
        "Ethernet availability mismatch"
    );

    if (expected_parsed.ethernet) {
        const auto& first = *actual.parsed.ethernet;
        const auto& second = *expected_parsed.ethernet;

        require(
            first.source_mac == second.source_mac &&
            first.destination_mac ==
                second.destination_mac &&
            first.ether_type == second.ether_type,
            "Ethernet header mismatch"
        );
    }

    require(
        actual.parsed.ipv4.has_value() ==
            expected_parsed.ipv4.has_value(),
        "IPv4 availability mismatch"
    );

    if (expected_parsed.ipv4) {
        const auto& first = *actual.parsed.ipv4;
        const auto& second = *expected_parsed.ipv4;

        require(
            first.version == second.version &&
            first.header_length == second.header_length &&
            first.dscp == second.dscp &&
            first.ecn == second.ecn &&
            first.total_length == second.total_length &&
            first.identification == second.identification &&
            first.flags == second.flags &&
            first.fragment_offset == second.fragment_offset &&
            first.ttl == second.ttl &&
            first.protocol == second.protocol &&
            first.checksum == second.checksum &&
            first.source_ip == second.source_ip &&
            first.destination_ip == second.destination_ip,
            "IPv4 header mismatch"
        );
    }

    require(
        actual.parsed.transport.index() ==
            expected_parsed.transport.index(),
        "Transport type mismatch"
    );

    if (const auto* expected =
        std::get_if<network::TCPHeader>(
            &expected_parsed.transport
        )) {

        const auto& actual_header =
            std::get<network::TCPHeader>(
                actual.parsed.transport
            );

        require(
            actual_header.source_port ==
                expected->source_port &&
            actual_header.destination_port ==
                expected->destination_port &&
            actual_header.sequence_number ==
                expected->sequence_number &&
            actual_header.acknowledgment_number ==
                expected->acknowledgment_number &&
            actual_header.header_length ==
                expected->header_length &&
            actual_header.reserved == expected->reserved &&
            actual_header.flags == expected->flags &&
            actual_header.window_size ==
                expected->window_size &&
            actual_header.checksum == expected->checksum &&
            actual_header.urgent_pointer ==
                expected->urgent_pointer &&
            actual_header.ae == expected->ae,
            "TCP header mismatch"
        );
    }

    if (const auto* expected =
        std::get_if<network::UDPHeader>(
            &expected_parsed.transport
        )) {

        const auto& actual_header =
            std::get<network::UDPHeader>(
                actual.parsed.transport
            );

        require(
            actual_header.source_port ==
                expected->source_port &&
            actual_header.destination_port ==
                expected->destination_port &&
            actual_header.length == expected->length &&
            actual_header.checksum == expected->checksum,
            "UDP header mismatch"
        );
    }

    if (const auto* expected =
        std::get_if<network::ICMPHeader>(
            &expected_parsed.transport
        )) {

        const auto& actual_header =
            std::get<network::ICMPHeader>(
                actual.parsed.transport
            );

        require(
            actual_header.type == expected->type &&
            actual_header.code == expected->code &&
            actual_header.checksum == expected->checksum &&
            actual_header.identifier ==
                expected->identifier &&
            actual_header.sequence_number ==
                expected->sequence_number &&
            actual_header.depth == expected->depth,
            "ICMP header mismatch"
        );
    }
}

void test_invalid_configuration() {
    require_throws<std::invalid_argument>(
        [] {
            ParallelProcessor processor({0, 4, 8});
        },
        "Zero worker count accepted"
    );

    require_throws<std::invalid_argument>(
        [] {
            ParallelProcessor processor({2, 0, 8});
        },
        "Zero queue capacity accepted"
    );

    require_throws<std::invalid_argument>(
        [] {
            ParallelProcessor processor({2, 4, 0});
        },
        "Zero in-flight limit accepted"
    );
}

void test_empty_processor() {
    ParallelProcessor processor({2, 4, 8});

    require(processor.empty(), "Processor is not empty");

    require(
        processor.can_submit(),
        "Empty processor rejected submissions"
    );

    require(
        processor.pending_count() == 0,
        "Incorrect pending count"
    );

    require(
        !processor.take_next().has_value(),
        "Empty processor returned a result"
    );
}

void test_close_empty_processor() {
    ParallelProcessor processor({2, 4, 8});

    processor.close();
    processor.close();

    require(processor.is_closed(), "Processor not closed");

    require(
        !processor.can_submit(),
        "Closed processor accepts submissions"
    );

    require(
        !processor.take_next().has_value(),
        "Closed empty processor returned a result"
    );

    require_throws<std::logic_error>(
        [&] {
            processor.submit(capture::PcapPacket{});
        },
        "Submission succeeded after close"
    );
}

void test_in_flight_limit(
    const capture::PcapPacket& packet
) {
    ParallelProcessor processor({2, 2, 2});

    processor.submit(packet);
    processor.submit(packet);

    require(
        processor.pending_count() == 2,
        "Incorrect pending count"
    );

    require(
        !processor.can_submit(),
        "In-flight limit not enforced"
    );

    require_throws<std::logic_error>(
        [&] {
            processor.submit(packet);
        },
        "In-flight limit exceeded"
    );

    const auto first = processor.take_next();

    require(
        first && first->sequence == 0,
        "Incorrect first result"
    );

    require(
        processor.can_submit(),
        "Capacity was not restored"
    );

    processor.submit(packet);

    processor.close();

    for (std::uint64_t i = 1; i <= 2; ++i) {
        const auto result = processor.take_next();

        require(
            result && result->sequence == i,
            "Pending result was lost"
        );
    }

    require(processor.empty(), "Processor was not drained");
}

void test_configuration(
    const std::vector<capture::PcapPacket>& packets,
    ParallelConfig config,
    std::size_t repetitions,
    std::uint64_t& verified_packets
) {
    ParallelProcessor processor(config);

    std::vector<network::ParsedPacket> expected;

    expected.reserve(packets.size());

    for (const auto& packet : packets) {
        expected.push_back(
            network::parse_packet(
                packet.frame_data(),
                packet.original_frame_length()
            )
        );
    }

    std::uint64_t next_result = 0;

    const auto consume = [&] {
        const auto result = processor.take_next();

        require(result.has_value(), "Missing packet result");

        const auto index = static_cast<std::size_t>(
            next_result % packets.size()
        );

        compare_results(
            *result,
            packets[index],
            expected[index],
            next_result
        );

        ++next_result;
        ++verified_packets;
    };

    for (std::size_t repeat = 0;
         repeat < repetitions;
         ++repeat) {

        for (const auto& packet : packets) {
            if (!processor.can_submit()) {
                consume();
            }

            require(
                processor.can_submit(),
                "Capacity was not restored"
            );

            processor.submit(packet);

            require(
                processor.pending_count() <=
                    config.max_in_flight,
                "In-flight packet limit exceeded"
            );
        }
    }

    processor.close();

    while (!processor.empty()) {
        consume();
    }

    require(
        next_result == packets.size() * repetitions,
        "Packet count mismatch"
    );

    require(
        !processor.take_next().has_value(),
        "Unexpected extra result"
    );
}

void test_partial_fcs() {
    ParallelProcessor processor({2, 1, 1});
    for (const auto frame_length : {13u, 14u}) {
        capture::PcapPacket packet{};
        packet.fcs_length_bytes = 4;
        packet.original_length = frame_length + 4;
        packet.captured_length = frame_length + 2;
        packet.data.resize(packet.captured_length);
        processor.submit(packet);
        const auto result = processor.take_next();
        require(result.has_value(), "Missing partial-FCS result");
        const auto expected = network::parse_packet(packet.frame_data(), frame_length);
        compare_results(*result, packet, expected, frame_length - 13);
        require(result->parsed.ethernet.has_value() == (frame_length == 14),
                "Partial FCS changed Ethernet header boundary");
    }
}

void test_multiple_configurations(
    const std::vector<capture::PcapPacket>& packets,
    std::uint64_t& verified_packets
) {
    const ParallelConfig configurations[] = {
        {1, 1, 1},
        {2, 1, 2},
        {4, 2, 8},
        {4, 32, 64},
        {8, 4, 16}
    };

    for (const auto& config : configurations) {
        test_configuration(
            packets,
            config,
            20,
            verified_packets
        );
    }
}

}

int main(int argc, char* argv[]) {
    if (argc < 2) {
        std::cerr
            << "Usage: parallel_processor_tests "
            << "<capture.pcap> [capture.pcap ...]\n";

        return 1;
    }

    try {
        test_invalid_configuration();
        test_partial_fcs();
        test_empty_processor();
        test_close_empty_processor();

        std::uint64_t verified_packets = 0;

        for (int i = 1; i < argc; ++i) {
            const auto packets = load_packets(argv[i]);

            test_in_flight_limit(packets.front());

            test_multiple_configurations(
                packets,
                verified_packets
            );
        }

        std::cout
            << "Parallel processor tests passed.\n"
            << "Configurations per fixture: 5\n"
            << "Repetitions per configuration: 20\n"
            << "Equivalence packets verified: "
            << verified_packets << '\n';

        return 0;

    } catch (const std::exception& error) {
        std::cerr
            << "Parallel processor test failed: "
            << error.what() << '\n';

        return 1;
    }
}
