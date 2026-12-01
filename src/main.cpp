#include "analysis/statistics.hpp"
#include "capture/pcap.hpp"
#include "network/packet.hpp"
#include "security/detector.hpp"
#include "security/report.hpp"

#include <cstdlib>
#include <exception>
#include <iomanip>
#include <iostream>
#include <string_view>

namespace {

constexpr std::string_view VERSION = "0.1.0";

void print_usage(const char* program_name) {
    std::cout
        << "Usage:\n"
        << "  " << program_name << " <capture.pcap>\n"
        << "  " << program_name << " --help\n"
        << "  " << program_name << " --version\n";
}

std::string_view status_to_string(
    capture::ReadStatus status
) noexcept {
    switch (status) {
        case capture::ReadStatus::Success:
            return "Success";

        case capture::ReadStatus::EndOfFile:
            return "End of file";

        case capture::ReadStatus::FileOpenError:
            return "Cannot open capture file";

        case capture::ReadStatus::InvalidGlobalHeader:
            return "Invalid PCAP global header";

        case capture::ReadStatus::UnsupportedVersion:
            return "Unsupported PCAP version";

        case capture::ReadStatus::UnsupportedLinkType:
            return "Unsupported link type";

        case capture::ReadStatus::InvalidRecordHeader:
            return "Invalid packet record header";

        case capture::ReadStatus::InvalidPacketLength:
            return "Invalid packet length";

        case capture::ReadStatus::InvalidTimestamp:
            return "Invalid packet timestamp";

        case capture::ReadStatus::TruncatedPacket:
            return "Truncated packet data";

        case capture::ReadStatus::IoError:
            return "File input/output error";
    }

    return "Unknown error";
}

void print_global_header(
    const capture::PcapGlobalHeader& header
) {
    std::cout
        << "\nCapture information:\n"
        << "  PCAP version: "
        << header.version_major << '.'
        << header.version_minor << '\n'

        << "  Byte order: "
        << (header.byte_order == capture::ByteOrder::BigEndian
                ? "Big Endian"
                : "Little Endian")
        << '\n'

        << "  Timestamp precision: "
        << (header.timestamp_precision ==
                capture::TimestampPrecision::Microseconds
                ? "Microseconds"
                : "Nanoseconds")
        << '\n'

        << "  Snapshot length: "
        << header.snap_length << " bytes\n"

        << "  Link type: Ethernet\n";
}

template <typename T>
void print_metric(std::string_view label, T value) {
    std::cout
        << "  "
        << std::left
        << std::setw(30)
        << label
        << std::right
        << std::setw(14)
        << value
        << '\n';
}

void print_statistics(
    const analysis::PacketStatistics& stats
) {
    std::cout << "\nCapture statistics:\n";

    print_metric("Total packets:", stats.total_packets);
    print_metric("Captured bytes:", stats.captured_bytes);
    print_metric("Original bytes:", stats.original_bytes);
    print_metric("Truncated captures:", stats.truncated_captures);

    print_metric("Parsed packets:", stats.parsed_packets);
    print_metric("Unparsed packets:", stats.unparsed_packets);

    std::cout << std::fixed << std::setprecision(2);

    print_metric("Success rate (%):", stats.success_rate());

    print_metric(
        "Average captured size (B):",
        stats.average_packet_size()
    );

    std::cout << "\nProtocol statistics:\n";

    print_metric("Ethernet:", stats.ethernet_packets);
    print_metric("IPv4:", stats.ipv4_packets);
    print_metric("TCP:", stats.tcp_packets);
    print_metric("UDP:", stats.udp_packets);
    print_metric("ICMP:", stats.icmp_packets);

    std::cout << "\nUnparsed packet breakdown:\n";

    print_metric(
        "Insufficient capture:",
        stats.insufficient_capture
    );

    print_metric(
        "ICMP common header only:",
        stats.icmp_common_header_only
    );

    print_metric(
        "Invalid parse result:",
        stats.invalid_results
    );

    print_metric("Invalid Ethernet:", stats.invalid_ethernet);

    print_metric(
        "Unsupported EtherType:",
        stats.unsupported_ether_type
    );

    print_metric("Invalid IPv4:", stats.invalid_ipv4);
    print_metric("Fragmented IPv4:", stats.fragmented_ipv4);

    print_metric(
        "Unsupported IP protocol:",
        stats.unsupported_ip_protocol
    );

    print_metric("Invalid TCP:", stats.invalid_tcp);
    print_metric("Invalid UDP:", stats.invalid_udp);
    print_metric("Invalid ICMP:", stats.invalid_icmp);
}

int analyze_file(const char* filename) {
    capture::PcapReader reader(filename);

    if (reader.status() != capture::ReadStatus::Success) {
        std::cerr
            << "Error: "
            << status_to_string(reader.status())
            << '\n';

        return EXIT_FAILURE;
    }

    const auto& header = *reader.global_header();

    std::cout
        << "Network Security Analyzer\n"
        << "=========================\n"
        << "File: " << filename << '\n';

    print_global_header(header);

    analysis::PacketStatistics statistics;
    security::SecurityDetector detector;

    std::cout << '\n';

    while (true) {
        const auto result = reader.read_next();

        if (result.status == capture::ReadStatus::EndOfFile) {
            break;
        }

        if (result.status != capture::ReadStatus::Success) {
            std::cerr
                << "\nCapture read error after "
                << statistics.total_packets
                << " packets: "
                << status_to_string(result.status)
                << '\n';

            std::cout << "\nPartial analysis results:\n";

            print_statistics(statistics);

            security::print_security_report(
                std::cout,
                detector.statistics()
            );

            return EXIT_FAILURE;
        }

        const auto& captured = *result.packet;

        const auto parsed = network::parse_packet(
            captured.frame_data(),
            captured.original_frame_length()
        );

        statistics.record(captured, parsed);

        const auto alerts = detector.process(
            captured,
            parsed,
            header.timestamp_precision
        );

        for (const auto& alert : alerts) {
            security::print_alert(
                std::cout,
                alert
            );
        }
    }

    print_statistics(statistics);

    security::print_security_report(
        std::cout,
        detector.statistics()
    );

    std::cout
        << "\nAnalysis completed successfully.\n";

    return EXIT_SUCCESS;
}

}

int main(int argc, char* argv[]) {
    if (argc != 2) {
        print_usage(argv[0]);
        return EXIT_FAILURE;
    }

    const std::string_view argument = argv[1];

    if (argument == "--help" || argument == "-h") {
        print_usage(argv[0]);
        return EXIT_SUCCESS;
    }

    if (argument == "--version") {
        std::cout
            << "Network Security Analyzer v"
            << VERSION
            << '\n';

        return EXIT_SUCCESS;
    }

    if (argument.starts_with('-')) {
        std::cerr
            << "Unknown option: "
            << argument
            << '\n';

        print_usage(argv[0]);

        return EXIT_FAILURE;
    }

    try {
        return analyze_file(argv[1]);

    } catch (const std::exception& error) {
        std::cerr
            << "Fatal error: "
            << error.what()
            << '\n';

        return EXIT_FAILURE;
    }
}