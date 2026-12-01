#include "security/report.hpp"

#include <string_view>

namespace security {

namespace {

std::string_view alert_type_name(
    AlertType type
) noexcept {
    switch (type) {
        case AlertType::PortScan:
            return "Potential port scan";

        case AlertType::SynFlood:
            return "Potential SYN flood";

        case AlertType::IcmpFlood:
            return "Potential ICMP flood";

        case AlertType::MalformedTraffic:
            return "Malformed traffic";
    }

    return "Unknown";
}

std::string_view severity_name(
    Severity severity
) noexcept {
    switch (severity) {
        case Severity::Low:
            return "LOW";

        case Severity::Medium:
            return "MEDIUM";

        case Severity::High:
            return "HIGH";
    }

    return "UNKNOWN";
}

void print_ip(
    std::ostream& output,
    const IPv4Address& address
) {
    output
        << static_cast<unsigned int>(address[0]) << '.'
        << static_cast<unsigned int>(address[1]) << '.'
        << static_cast<unsigned int>(address[2]) << '.'
        << static_cast<unsigned int>(address[3]);
}

}

void print_alert(
    std::ostream& output,
    const SecurityAlert& alert
) {
    output << "[SECURITY]["

           << severity_name(alert.severity)
           << "] "
           << alert_type_name(alert.type)
           << '\n';

    output << "  Timestamp (ns): "
           << alert.timestamp_ns << '\n';

    output << "  Source: ";

    if (alert.source_ip) {
        print_ip(output, *alert.source_ip);
    } else {
        output << "N/A";
    }

    output << '\n';

    output << "  Destination: ";

    if (alert.destination_ip) {
        print_ip(output, *alert.destination_ip);
    } else {
        output << "N/A";
    }

    output << '\n';

    output << "  Observed count: "
           << alert.observed_count << '\n';

    output << "  Threshold: "
           << alert.threshold << '\n';

    output << '\n';
}

void print_security_report(
    std::ostream& output,
    const DetectorStatistics& statistics
) {
    output << "\nSecurity Analysis\n";
    output << "-----------------\n";

    output << "  Processed packets: "
           << statistics.processed_packets << '\n';

    output << "  Invalid timestamps: "
           << statistics.invalid_timestamps << '\n';

    output << "  Out-of-order packets: "
           << statistics.out_of_order_packets << '\n';

    output << "  Generated alerts: "
           << statistics.generated_alerts << '\n';

    output << "  State limit drops: "
           << statistics.state_limit_drops << '\n';

    output << "  Event limit drops: "
           << statistics.event_limit_drops << '\n';

    output << "  Tracked states: "
           << statistics.tracked_states << '\n';

    output << "  Tracked events: "
           << statistics.tracked_events << '\n';

    if (statistics.state_limit_drops > 0 ||
        statistics.event_limit_drops > 0) {

        output << "\nWarning: Resource limits were reached. "
               << "Detection coverage may be incomplete.\n";
    }

    if (statistics.invalid_timestamps > 0 ||
        statistics.out_of_order_packets > 0) {

        output << "\nWarning: Some packets were excluded "
               << "from security analysis due to "
               << "timestamp validation.\n";
    }

    output << '\n';
}

}