#include "capture/pcap.hpp"
#include "network/packet.hpp"

#include <stdexcept>
#include <cstddef>
#include <cstdint>
#include <cstdlib>
#include <filesystem>
#include <fstream>
#include <iostream>
#include <string>
#include <string_view>
#include <vector>

namespace {

using Bytes = std::vector<std::uint8_t>;

using capture::ByteOrder;
using capture::TimestampPrecision;
using capture::ReadStatus;

void require(bool condition, std::string_view message) {
    if (!condition) {
        throw std::runtime_error(std::string(message));
    }
}

class TemporaryDirectory {
public:
    TemporaryDirectory()
        : path_((std::filesystem::temp_directory_path() / "network_analyzer_XXXXXX").string()) {
        require(::mkdtemp(path_.data()) != nullptr, "Cannot create private temporary directory");
    }

    TemporaryDirectory(const TemporaryDirectory&) = delete;
    TemporaryDirectory& operator=(const TemporaryDirectory&) = delete;

    ~TemporaryDirectory() {
        std::error_code error;
        std::filesystem::remove_all(path_, error);
    }

    const std::string& path() const noexcept { return path_; }

private:
    std::string path_;
};

class TemporaryFile {
public:
    explicit TemporaryFile(const Bytes& data)
        : path_(std::filesystem::path(directory_.path()) / "capture.pcap") {
        std::ofstream file(path_, std::ios::binary);

        require(file.is_open(), "Cannot create temporary file");

        if (!data.empty()) {
            file.write(
                reinterpret_cast<const char*>(data.data()),
                static_cast<std::streamsize>(data.size())
            );
        }

        file.close();

        require(file.good(), "Cannot write temporary file");
    }

    TemporaryFile(const TemporaryFile&) = delete;
    TemporaryFile& operator=(const TemporaryFile&) = delete;

    [[nodiscard]] std::string filename() const {
        return path_.string();
    }

private:
    TemporaryDirectory directory_;
    std::filesystem::path path_;
};

void append_uint16(
    Bytes& data,
    std::uint16_t value,
    ByteOrder order
) {
    if (order == ByteOrder::BigEndian) {
        data.push_back(static_cast<std::uint8_t>(value >> 8));
        data.push_back(static_cast<std::uint8_t>(value));
    } else {
        data.push_back(static_cast<std::uint8_t>(value));
        data.push_back(static_cast<std::uint8_t>(value >> 8));
    }
}

void append_uint32(
    Bytes& data,
    std::uint32_t value,
    ByteOrder order
) {
    if (order == ByteOrder::BigEndian) {
        for (int shift = 24; shift >= 0; shift -= 8) {
            data.push_back(
                static_cast<std::uint8_t>(value >> shift)
            );
        }
    } else {
        for (int shift = 0; shift <= 24; shift += 8) {
            data.push_back(
                static_cast<std::uint8_t>(value >> shift)
            );
        }
    }
}

Bytes make_global_header(
    ByteOrder order = ByteOrder::LittleEndian,
    TimestampPrecision precision =
        TimestampPrecision::Microseconds,
    std::uint32_t snap_length = 65535,
    std::uint32_t link_type = 1,
    std::uint16_t major = 2,
    std::uint16_t minor = 4
) {
    Bytes data;

    const std::uint32_t magic =
        precision == TimestampPrecision::Microseconds
            ? 0xA1B2C3D4u
            : 0xA1B23C4Du;

    append_uint32(data, magic, order);
    append_uint16(data, major, order);
    append_uint16(data, minor, order);

    append_uint32(data, 0, order);
    append_uint32(data, 0, order);

    append_uint32(data, snap_length, order);
    append_uint32(data, link_type, order);

    return data;
}

void append_record(
    Bytes& file,
    ByteOrder order,
    std::uint32_t seconds,
    std::uint32_t fraction,
    std::uint32_t captured_length,
    std::uint32_t original_length,
    const Bytes& payload
) {
    append_uint32(file, seconds, order);
    append_uint32(file, fraction, order);
    append_uint32(file, captured_length, order);
    append_uint32(file, original_length, order);

    file.insert(
        file.end(),
        payload.begin(),
        payload.end()
    );
}

void test_fcs_metadata() {
    for (const auto order : {ByteOrder::BigEndian, ByteOrder::LittleEndian}) {
        auto data = make_global_header(order, TimestampPrecision::Microseconds, 64, 0x24000001);
        for (const auto cap : {64u, 62u, 60u, 58u})
            append_record(data, order, 0, 0, cap, 64, Bytes(cap, 0x42));
        append_record(data, order, 0, 0, 2, 2, Bytes(2));
        const TemporaryFile file(data);
        capture::PcapReader reader(file.filename());
        require(reader.global_header() && reader.global_header()->link_type == 1 &&
                reader.global_header()->fcs_length_bytes == 4, "Ethernet FCS metadata");
        for (const auto cap : {64u, 62u, 60u, 58u}) {
            const auto record = reader.read_next();
            require(record.packet.has_value(), "FCS record missing");
            const auto& packet = *record.packet;
            require(packet.data.size() == cap && packet.captured_length == cap &&
                    packet.original_length == 64, "Keep raw FCS accounting");
            require(packet.original_frame_length() == 60 &&
                    packet.frame_data().size() == (cap < 60 ? cap : 60) &&
                    packet.frame_data().data() == packet.data.data(), "Bounded frame prefix");
        }
        require(reader.read_next().status == ReadStatus::InvalidPacketLength, "Impossible FCS length");
    }
    for (const auto info : {0x08000001u, 0x00010001u}) {
        const TemporaryFile file(make_global_header(ByteOrder::LittleEndian,
            TimestampPrecision::Microseconds, 64, info));
        require(capture::PcapReader(file.filename()).status() == ReadStatus::InvalidGlobalHeader,
                "Reserved link metadata");
    }
    for (const auto info : {0x20000001u, 0x04000001u}) {
        const TemporaryFile file(make_global_header(ByteOrder::LittleEndian,
            TimestampPrecision::Microseconds, 64, info));
        capture::PcapReader reader(file.filename());
        require(reader.global_header().has_value(), "Valid metadata");
        const auto length = reader.global_header()->fcs_length_bytes;
        require(info == 0x04000001u ? length == 0 : !length, "Explicit zero versus unknown FCS");
    }
}

void test_all_pcap_formats() {
    for (const auto order : {
            ByteOrder::LittleEndian,
            ByteOrder::BigEndian}) {

        for (const auto precision : {
                TimestampPrecision::Microseconds,
                TimestampPrecision::Nanoseconds}) {

            auto data = make_global_header(order, precision);

            const Bytes payload{0xAA, 0xBB, 0xCC};

            append_record(
                data, order,
                123456, 789,
                3, 3, payload
            );

            const TemporaryFile file(data);
            capture::PcapReader reader(file.filename());

            require(
                reader.status() == ReadStatus::Success,
                "Valid PCAP format must be accepted"
            );

            require(
                reader.global_header().has_value(),
                "Global header must exist"
            );

            const auto& global = *reader.global_header();

            require(global.byte_order == order, "Incorrect byte order");
            require(
                global.timestamp_precision == precision,
                "Incorrect timestamp precision"
            );

            require(global.version_major == 2, "Incorrect major version");
            require(global.version_minor == 4, "Incorrect minor version");
            require(global.snap_length == 65535, "Incorrect snap length");
            require(global.link_type == 1, "Incorrect link type");

            const auto result = reader.read_next();

            require(result.status == ReadStatus::Success, "Read failed");
            require(result.packet.has_value(), "Packet must exist");
            require(result.packet->data == payload, "Incorrect packet data");

            require(
                result.packet->timestamp_seconds == 123456,
                "Incorrect timestamp seconds"
            );

            require(
                result.packet->timestamp_fraction == 789,
                "Incorrect timestamp fraction"
            );
        }
    }
}

void test_multiple_packets() {
    auto data = make_global_header();

    const auto order = ByteOrder::LittleEndian;

    append_record(data, order, 1, 100, 3, 3, {1, 2, 3});
    append_record(data, order, 2, 200, 2, 5, {4, 5});
    append_record(data, order, 3, 300, 1, 1, {6});

    const TemporaryFile file(data);
    capture::PcapReader reader(file.filename());

    const auto first = reader.read_next();
    const auto second = reader.read_next();
    const auto third = reader.read_next();

    require(first.packet.has_value(), "First packet missing");
    require(second.packet.has_value(), "Second packet missing");
    require(third.packet.has_value(), "Third packet missing");

    require(first.packet->data == Bytes{1, 2, 3}, "Incorrect first packet");
    require(second.packet->data == Bytes{4, 5}, "Incorrect second packet");
    require(third.packet->data == Bytes{6}, "Incorrect third packet");

    require(
        second.packet->captured_length == 2,
        "Incorrect captured length"
    );

    require(
        second.packet->original_length == 5,
        "Incorrect original length"
    );

    require(
        reader.read_next().status == ReadStatus::EndOfFile,
        "Expected end of file"
    );
}

void test_empty_capture() {
    const TemporaryFile file(make_global_header());
    capture::PcapReader reader(file.filename());

    require(
        reader.status() == ReadStatus::Success,
        "Empty capture must be accepted"
    );

    require(
        reader.read_next().status == ReadStatus::EndOfFile,
        "Expected end of file"
    );

    require(
        reader.read_next().status == ReadStatus::EndOfFile,
        "Repeated EOF must remain stable"
    );
}

void test_missing_file() {
    const TemporaryFile file({});
    std::filesystem::remove(file.filename());

    capture::PcapReader reader(file.filename());

    require(
        reader.status() == ReadStatus::FileOpenError,
        "Missing file must be rejected"
    );
}

void test_truncated_global_headers() {
    const auto header = make_global_header();

    for (std::size_t size = 0; size < header.size(); ++size) {
        const Bytes truncated(
            header.begin(),
            header.begin() + size
        );

        const TemporaryFile file(truncated);
        capture::PcapReader reader(file.filename());

        require(
            reader.status() == ReadStatus::InvalidGlobalHeader,
            "Truncated global header must be rejected"
        );
    }
}

void test_invalid_magic() {
    auto data = make_global_header();

    data[0] = 0x00;

    const TemporaryFile file(data);
    capture::PcapReader reader(file.filename());

    require(
        reader.status() == ReadStatus::InvalidGlobalHeader,
        "Invalid magic must be rejected"
    );
}

void test_unsupported_version() {
    const auto data = make_global_header(
        ByteOrder::LittleEndian,
        TimestampPrecision::Microseconds,
        65535, 1, 3, 0
    );

    const TemporaryFile file(data);
    capture::PcapReader reader(file.filename());

    require(
        reader.status() == ReadStatus::UnsupportedVersion,
        "Unsupported version must be rejected"
    );
}

void test_unsupported_link_type() {
    const auto data = make_global_header(
        ByteOrder::LittleEndian,
        TimestampPrecision::Microseconds,
        65535, 101
    );

    const TemporaryFile file(data);
    capture::PcapReader reader(file.filename());

    require(
        reader.status() == ReadStatus::UnsupportedLinkType,
        "Unsupported link type must be rejected"
    );
}

void test_zero_snap_length() {
    const auto data = make_global_header(
        ByteOrder::LittleEndian,
        TimestampPrecision::Microseconds,
        0
    );

    const TemporaryFile file(data);
    capture::PcapReader reader(file.filename());

    require(
        reader.status() == ReadStatus::InvalidGlobalHeader,
        "Zero snap length must be rejected"
    );
}

void test_truncated_record_headers() {
    for (std::size_t size = 1;
         size < capture::PCAP_RECORD_HEADER_SIZE;
         ++size) {

        auto data = make_global_header();

        data.resize(data.size() + size, 0);

        const TemporaryFile file(data);
        capture::PcapReader reader(file.filename());

        require(
            reader.read_next().status ==
                ReadStatus::InvalidRecordHeader,
            "Truncated record header must be rejected"
        );
    }
}

void test_truncated_packet_data() {
    auto data = make_global_header();

    append_record(
        data, ByteOrder::LittleEndian,
        1, 0, 10, 10,
        {1, 2, 3}
    );

    const TemporaryFile file(data);
    capture::PcapReader reader(file.filename());

    const auto result = reader.read_next();

    require(
        result.status == ReadStatus::TruncatedPacket,
        "Truncated packet data must be rejected"
    );

    require(!result.packet.has_value(), "Unexpected partial packet");
}

void test_captured_length_exceeds_original() {
    auto data = make_global_header();

    append_record(
        data, ByteOrder::LittleEndian,
        1, 0, 100, 50, {}
    );

    const TemporaryFile file(data);
    capture::PcapReader reader(file.filename());

    require(
        reader.read_next().status ==
            ReadStatus::InvalidPacketLength,
        "Captured length exceeds original length"
    );
}

void test_captured_length_exceeds_snap_length() {
    auto data = make_global_header(
        ByteOrder::LittleEndian,
        TimestampPrecision::Microseconds,
        64
    );

    append_record(
        data, ByteOrder::LittleEndian,
        1, 0, 128, 128, {}
    );

    const TemporaryFile file(data);
    capture::PcapReader reader(file.filename());

    require(
        reader.read_next().status ==
            ReadStatus::InvalidPacketLength,
        "Captured length exceeds snap length"
    );
}

void test_capture_memory_limit() {
    constexpr auto oversized =
        capture::MAX_CAPTURE_SIZE + 1;

    auto data = make_global_header(
        ByteOrder::LittleEndian,
        TimestampPrecision::Microseconds,
        oversized
    );

    append_record(
        data, ByteOrder::LittleEndian,
        1, 0, oversized, oversized, {}
    );

    const TemporaryFile file(data);
    capture::PcapReader reader(file.filename());

    require(
        reader.read_next().status ==
            ReadStatus::InvalidPacketLength,
        "Oversized allocation must be rejected"
    );
}

void test_invalid_timestamps() {
    for (const auto precision : {
            TimestampPrecision::Microseconds,
            TimestampPrecision::Nanoseconds}) {

        const std::uint32_t invalid_fraction =
            precision == TimestampPrecision::Microseconds
                ? 1000000u
                : 1000000000u;

        auto data = make_global_header(
            ByteOrder::LittleEndian,
            precision
        );

        append_record(
            data, ByteOrder::LittleEndian,
            1, invalid_fraction, 0, 0, {}
        );

        const TemporaryFile file(data);
        capture::PcapReader reader(file.filename());

        require(
            reader.read_next().status ==
                ReadStatus::InvalidTimestamp,
            "Invalid timestamp must be rejected"
        );
    }
}

void test_valid_timestamp_boundaries() {
    for (const auto precision : {
            TimestampPrecision::Microseconds,
            TimestampPrecision::Nanoseconds}) {

        const std::uint32_t maximum =
            precision == TimestampPrecision::Microseconds
                ? 999999u
                : 999999999u;

        auto data = make_global_header(
            ByteOrder::LittleEndian,
            precision
        );

        append_record(
            data, ByteOrder::LittleEndian,
            1, maximum, 1, 1, {0xAA}
        );

        const TemporaryFile file(data);
        capture::PcapReader reader(file.filename());

        const auto result = reader.read_next();

        require(
            result.status == ReadStatus::Success,
            "Valid timestamp boundary must be accepted"
        );

        require(result.packet.has_value(), "Packet missing");

        require(
            result.packet->timestamp_fraction == maximum,
            "Incorrect timestamp fraction"
        );
    }
}

void test_zero_length_packet() {
    auto data = make_global_header();

    append_record(
        data, ByteOrder::LittleEndian,
        1, 0, 0, 0, {}
    );

    const TemporaryFile file(data);
    capture::PcapReader reader(file.filename());

    const auto result = reader.read_next();

    require(result.status == ReadStatus::Success, "Read failed");
    require(result.packet.has_value(), "Packet must exist");
    require(result.packet->data.empty(), "Packet data must be empty");

    require(
        reader.read_next().status == ReadStatus::EndOfFile,
        "Expected end of file"
    );
}

void test_error_status_is_stable() {
    auto data = make_global_header();

    append_record(
        data, ByteOrder::LittleEndian,
        1, 0, 10, 5, {}
    );

    const TemporaryFile file(data);
    capture::PcapReader reader(file.filename());

    const auto first = reader.read_next();
    const auto second = reader.read_next();

    require(
        first.status == ReadStatus::InvalidPacketLength,
        "Expected invalid packet length"
    );

    require(
        second.status == first.status,
        "Reader must preserve terminal error status"
    );
}

void test_packet_parser_integration() {
    const Bytes frame{
        // Ethernet header
        0xAA, 0xBB, 0xCC, 0xDD, 0xEE, 0xFF,
        0x11, 0x22, 0x33, 0x44, 0x55, 0x66,
        0x08, 0x00,

        // IPv4 header
        0x45, 0x00, 0x00, 0x1C,
        0x12, 0x34, 0x40, 0x00,
        0x40, 0x11, 0xA5, 0x49,
        0xC0, 0xA8, 0x01, 0x01,
        0xC0, 0xA8, 0x01, 0x02,

        // UDP header
        0xC0, 0x00, 0x00, 0x35,
        0x00, 0x08, 0x00, 0x00
    };

    auto data = make_global_header();

    const auto size =
        static_cast<std::uint32_t>(frame.size());

    append_record(
        data, ByteOrder::LittleEndian,
        1, 0, size, size, frame
    );

    const TemporaryFile file(data);
    capture::PcapReader reader(file.filename());

    const auto result = reader.read_next();

    require(result.status == ReadStatus::Success, "PCAP read failed");
    require(result.packet.has_value(), "Captured packet missing");
    require(result.packet->data == frame, "Frame data mismatch");

    const auto parsed =
        network::parse_packet(result.packet->data);

    require(parsed.is_valid(), "Packet parsing failed");

    require(
        std::holds_alternative<network::UDPHeader>(parsed.transport),
        "Expected UDP header"
    );

    const auto& udp =
        std::get<network::UDPHeader>(parsed.transport);

    require(udp.destination_port == 53, "Incorrect UDP port");
}

}

int main() try {
    test_fcs_metadata();
    test_all_pcap_formats();
    test_multiple_packets();
    test_empty_capture();
    test_missing_file();
    test_truncated_global_headers();
    test_invalid_magic();
    test_unsupported_version();
    test_unsupported_link_type();
    test_zero_snap_length();
    test_truncated_record_headers();
    test_truncated_packet_data();
    test_captured_length_exceeds_original();
    test_captured_length_exceeds_snap_length();
    test_capture_memory_limit();
    test_invalid_timestamps();
    test_valid_timestamp_boundaries();
    test_zero_length_packet();
    test_error_status_is_stable();
    test_packet_parser_integration();

    std::cout << "All PCAP tests passed.\n";

    return EXIT_SUCCESS;
} catch (const std::exception& error) {
    std::cerr << "Test failed: " << error.what() << '\n';
    return EXIT_FAILURE;
}
