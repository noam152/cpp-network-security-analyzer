#include "analysis/statistics.hpp"
#include "capture/pcap.hpp"
#include "concurrency/parallel_processor.hpp"
#include "network/packet.hpp"
#include "security/detector.hpp"
#include "security/report.hpp"

#include <charconv>
#include <cstddef>
#include <cstdlib>
#include <exception>
#include <iomanip>
#include <iostream>
#include <optional>
#include <stdexcept>
#include <string>
#include <string_view>
#include <system_error>
#include <utility>

namespace {

constexpr std::string_view VERSION = "0.1.0";

constexpr std::size_t MAX_WORKERS = 64;
constexpr std::size_t MAX_QUEUE_CAPACITY = 1024;
constexpr std::size_t MAX_IN_FLIGHT = 1024;

struct CommandLineOptions {
    const char* filename = nullptr;

    std::size_t threads = 1;
    std::size_t queue_capacity = 32;
    std::size_t max_in_flight = 64;

    bool help = false;
    bool version = false;
};

void print_usage(const char* program_name) {
    std::cout
        << "Usage:\n"
        << "  " << program_name << " <capture.pcap>\n"
        << "  " << program_name
        << " [options] <capture.pcap>\n"
        << "  " << program_name << " --help\n"
        << "  " << program_name << " --version\n"
        << "\nOptions:\n"
        << "  --threads N"
        << "           Worker count (1-64, default: 1)\n"
        << "  --queue-capacity N"
        << "    Task queue capacity (1-1024, default: 32)\n"
        << "  --max-in-flight N"
        << "     Outstanding packet limit (1-1024, default: 64)\n"
        << "  --help, -h"
        << "            Show this help message\n"
        << "  --version"
        << "             Show program version\n";
}

std::size_t parse_positive_integer(
    std::string_view value,
    std::size_t maximum,
    std::string_view option
) {
    if (value.empty()) {
        throw std::invalid_argument(
            "Invalid value for " +
            std::string(option) +
            ": empty value"
        );
    }

    std::size_t parsed = 0;

    const auto result = std::from_chars(
        value.data(),
        value.data() + value.size(),
        parsed
    );

    if (
        result.ec != std::errc{} ||
        result.ptr != value.data() + value.size() ||
        parsed == 0 ||
        parsed > maximum
    ) {
        throw std::invalid_argument(
            "Invalid value for " +
            std::string(option) +
            ": " +
            std::string(value)
        );
    }

    return parsed;
}

CommandLineOptions parse_arguments(
    int argc,
    char* argv[]
) {
    CommandLineOptions options;

    bool threads_seen = false;
    bool queue_seen = false;
    bool in_flight_seen = false;
    bool positional_only = false;

    for (int i = 1; i < argc; ++i) {
        const std::string_view argument = argv[i];

        if (!positional_only && argument == "--") {
            positional_only = true;
            continue;
        }

        if (
            !positional_only &&
            (argument == "--help" || argument == "-h")
        ) {
            options.help = true;
            continue;
        }

        if (
            !positional_only &&
            argument == "--version"
        ) {
            options.version = true;
            continue;
        }

        if (
            !positional_only &&
            (
                argument == "--threads" ||
                argument == "--queue-capacity" ||
                argument == "--max-in-flight"
            )
        ) {
            if (i + 1 >= argc) {
                throw std::invalid_argument(
                    "Missing value for " +
                    std::string(argument)
                );
            }

            const std::string_view value = argv[++i];

            if (argument == "--threads") {
                if (threads_seen) {
                    throw std::invalid_argument(
                        "Duplicate --threads option"
                    );
                }

                options.threads =
                    parse_positive_integer(
                        value,
                        MAX_WORKERS,
                        argument
                    );

                threads_seen = true;

            } else if (
                argument == "--queue-capacity"
            ) {
                if (queue_seen) {
                    throw std::invalid_argument(
                        "Duplicate --queue-capacity option"
                    );
                }

                options.queue_capacity =
                    parse_positive_integer(
                        value,
                        MAX_QUEUE_CAPACITY,
                        argument
                    );

                queue_seen = true;

            } else {
                if (in_flight_seen) {
                    throw std::invalid_argument(
                        "Duplicate --max-in-flight option"
                    );
                }

                options.max_in_flight =
                    parse_positive_integer(
                        value,
                        MAX_IN_FLIGHT,
                        argument
                    );

                in_flight_seen = true;
            }

            continue;
        }

        if (
            !positional_only &&
            argument.starts_with('-')
        ) {
            throw std::invalid_argument(
                "Unknown option: " +
                std::string(argument)
            );
        }

        if (options.filename != nullptr) {
            throw std::invalid_argument(
                "Multiple capture files specified"
            );
        }

        options.filename = argv[i];
    }

    if (options.help || options.version) {
        if (argc != 2) {
            throw std::invalid_argument(
                "Help and version must be used independently"
            );
        }

        return options;
    }

    if (options.filename == nullptr) {
        throw std::invalid_argument(
            "No capture file specified"
        );
    }

    return options;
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
        << (
            header.byte_order ==
                capture::ByteOrder::BigEndian
                ? "Big Endian"
                : "Little Endian"
        )
        << '\n'

        << "  Timestamp precision: "
        << (
            header.timestamp_precision ==
                capture::TimestampPrecision::Microseconds
                ? "Microseconds"
                : "Nanoseconds"
        )
        << '\n'

        << "  Snapshot length: "
        << header.snap_length << " bytes\n"

        << "  Link type: Ethernet\n";
}

template <typename T>
void print_metric(
    std::string_view label,
    T value
) {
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

    print_metric(
        "Invalid Ethernet:",
        stats.invalid_ethernet
    );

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

void process_packet(
    const capture::PcapPacket& captured,
    const network::ParsedPacket& parsed,
    capture::TimestampPrecision precision,
    analysis::PacketStatistics& statistics,
    security::SecurityDetector& detector
) {
    statistics.record(captured, parsed);

    const auto alerts = detector.process(
        captured,
        parsed,
        precision
    );

    for (const auto& alert : alerts) {
        security::print_alert(
            std::cout,
            alert
        );
    }
}

capture::ReadStatus analyze_sequential(
    capture::PcapReader& reader,
    capture::TimestampPrecision precision,
    analysis::PacketStatistics& statistics,
    security::SecurityDetector& detector
) {
    while (true) {
        const auto result = reader.read_next();

        if (
            result.status !=
            capture::ReadStatus::Success
        ) {
            return result.status;
        }

        if (!result.packet.has_value()) {
            throw std::logic_error(
                "Successful read without a packet"
            );
        }

        const auto& captured = *result.packet;

        const auto parsed = network::parse_packet(
            captured.frame_data(),
            captured.original_frame_length()
        );

        process_packet(
            captured,
            parsed,
            precision,
            statistics,
            detector
        );
    }
}

capture::ReadStatus analyze_parallel(
    capture::PcapReader& reader,
    capture::TimestampPrecision precision,
    analysis::PacketStatistics& statistics,
    security::SecurityDetector& detector,
    const CommandLineOptions& options
) {
    concurrency::ParallelProcessor processor({
        options.threads,
        options.queue_capacity,
        options.max_in_flight
    });

    const auto consume_next = [&] {
        auto result = processor.take_next();

        if (!result.has_value()) {
            throw std::logic_error(
                "Missing pending packet result"
            );
        }

        process_packet(
            result->packet,
            result->parsed,
            precision,
            statistics,
            detector
        );
    };

    capture::ReadStatus terminal_status =
        capture::ReadStatus::EndOfFile;

    while (true) {
        if (!processor.can_submit()) {
            consume_next();
        }

        auto result = reader.read_next();

        if (
            result.status !=
            capture::ReadStatus::Success
        ) {
            terminal_status = result.status;
            break;
        }

        if (!result.packet.has_value()) {
            throw std::logic_error(
                "Successful read without a packet"
            );
        }

        processor.submit(
            std::move(*result.packet)
        );
    }

    processor.close();

    while (!processor.empty()) {
        consume_next();
    }

    return terminal_status;
}

int analyze_file(
    const CommandLineOptions& options
) {
    capture::PcapReader reader(options.filename);

    if (
        reader.status() !=
        capture::ReadStatus::Success
    ) {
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
        << "File: " << options.filename << '\n';

    print_global_header(header);

    analysis::PacketStatistics statistics;
    security::SecurityDetector detector;

    std::cout << '\n';

    capture::ReadStatus status;

    if (options.threads == 1) {
        status = analyze_sequential(
            reader,
            header.timestamp_precision,
            statistics,
            detector
        );

    } else {
        status = analyze_parallel(
            reader,
            header.timestamp_precision,
            statistics,
            detector,
            options
        );
    }

    if (status != capture::ReadStatus::EndOfFile) {
        std::cerr
            << "\nCapture read error after "
            << statistics.total_packets
            << " packets: "
            << status_to_string(status)
            << '\n';

        std::cout << "\nPartial analysis results:\n";

        print_statistics(statistics);

        security::print_security_report(
            std::cout,
            detector.statistics()
        );

        return EXIT_FAILURE;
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
    if (argc == 1) {
        print_usage(argv[0]);
        return EXIT_FAILURE;
    }

    CommandLineOptions options;

    try {
        options = parse_arguments(argc, argv);

    } catch (const std::invalid_argument& error) {
        std::cerr << error.what() << '\n';

        print_usage(argv[0]);

        return EXIT_FAILURE;
    }

    if (options.help) {
        print_usage(argv[0]);

        return EXIT_SUCCESS;
    }

    if (options.version) {
        std::cout
            << "Network Security Analyzer v"
            << VERSION
            << '\n';

        return EXIT_SUCCESS;
    }

    try {
        return analyze_file(options);

    } catch (const std::exception& error) {
        std::cerr
            << "Fatal error: "
            << error.what()
            << '\n';

        return EXIT_FAILURE;
    }
}