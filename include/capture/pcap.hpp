#pragma once

#include <cstddef>
#include <cstdint>
#include <fstream>
#include <optional>
#include <span>
#include <string>
#include <vector>

namespace capture {

inline constexpr std::size_t PCAP_GLOBAL_HEADER_SIZE = 24;
inline constexpr std::size_t PCAP_RECORD_HEADER_SIZE = 16;

inline constexpr std::uint32_t MAX_CAPTURE_SIZE =
    16 * 1024 * 1024;

enum class ByteOrder {
    LittleEndian,
    BigEndian
};

enum class TimestampPrecision {
    Microseconds,
    Nanoseconds
};

enum class ReadStatus {
    Success,
    EndOfFile,
    FileOpenError,
    InvalidGlobalHeader,
    UnsupportedVersion,
    UnsupportedLinkType,
    InvalidRecordHeader,
    InvalidPacketLength,
    InvalidTimestamp,
    TruncatedPacket,
    IoError
};

struct PcapGlobalHeader {
    ByteOrder byte_order;
    TimestampPrecision timestamp_precision;

    std::uint16_t version_major;
    std::uint16_t version_minor;

    std::uint32_t snap_length;
    std::uint32_t link_type;
    std::optional<std::uint8_t> fcs_length_bytes;
};

struct PcapPacket {
    std::uint32_t timestamp_seconds;
    std::uint32_t timestamp_fraction;

    std::uint32_t captured_length;
    std::uint32_t original_length;

    std::vector<std::uint8_t> data;
    std::uint8_t fcs_length_bytes = 0;

    [[nodiscard]] std::uint32_t original_frame_length() const noexcept;
    [[nodiscard]] std::span<const std::uint8_t> frame_data() const noexcept;
};

struct PcapReadResult {
    ReadStatus status;
    std::optional<PcapPacket> packet;
};

class PcapReader {
public:
    explicit PcapReader(const std::string& filename);

    [[nodiscard]] ReadStatus status() const noexcept;

    [[nodiscard]] const std::optional<PcapGlobalHeader>&
    global_header() const noexcept;

    [[nodiscard]] PcapReadResult read_next();

private:
    std::ifstream file_;

    std::optional<PcapGlobalHeader> global_header_;

    ReadStatus status_;

    void read_global_header();
};

}