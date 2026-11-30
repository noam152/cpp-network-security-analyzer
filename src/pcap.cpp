#include "capture/pcap.hpp"

#include <algorithm>
#include <array>
#include <span>
#include <utility>

namespace capture {

namespace {

std::uint16_t read_uint16(
    std::span<const std::uint8_t> data,
    std::size_t offset,
    ByteOrder order
) {
    const auto a = static_cast<std::uint16_t>(data[offset]);
    const auto b = static_cast<std::uint16_t>(data[offset + 1]);

    if (order == ByteOrder::BigEndian) {
        return static_cast<std::uint16_t>((a << 8) | b);
    }

    return static_cast<std::uint16_t>(a | (b << 8));
}

std::uint32_t read_uint32(
    std::span<const std::uint8_t> data,
    std::size_t offset,
    ByteOrder order
) {
    const auto a = static_cast<std::uint32_t>(data[offset]);
    const auto b = static_cast<std::uint32_t>(data[offset + 1]);
    const auto c = static_cast<std::uint32_t>(data[offset + 2]);
    const auto d = static_cast<std::uint32_t>(data[offset + 3]);

    if (order == ByteOrder::BigEndian) {
        return (a << 24) | (b << 16) | (c << 8) | d;
    }

    return a | (b << 8) | (c << 16) | (d << 24);
}

}

std::uint32_t PcapPacket::original_frame_length() const noexcept {
    return original_length >= fcs_length_bytes ? original_length - fcs_length_bytes : 0;
}

std::span<const std::uint8_t> PcapPacket::frame_data() const noexcept {
    // Capture truncation removes a suffix, which can include part or all of the FCS.
    return std::span{data}.first(std::min<std::size_t>(data.size(), original_frame_length()));
}

PcapReader::PcapReader(const std::string& filename)
    : file_(filename, std::ios::binary),
      status_(ReadStatus::Success) {

    if (!file_.is_open()) {
        status_ = ReadStatus::FileOpenError;
        return;
    }

    read_global_header();
}

ReadStatus PcapReader::status() const noexcept {
    return status_;
}

const std::optional<PcapGlobalHeader>&
PcapReader::global_header() const noexcept {
    return global_header_;
}

void PcapReader::read_global_header() {
    std::array<std::uint8_t, PCAP_GLOBAL_HEADER_SIZE> buffer{};

    file_.read(
        reinterpret_cast<char*>(buffer.data()),
        static_cast<std::streamsize>(buffer.size())
    );

    if (file_.bad()) {
        status_ = ReadStatus::IoError;
        return;
    }

    if (file_.gcount() !=
        static_cast<std::streamsize>(buffer.size())) {

        status_ = ReadStatus::InvalidGlobalHeader;
        return;
    }

    PcapGlobalHeader header{};

    const std::array<std::uint8_t, 4> magic{
        buffer[0], buffer[1], buffer[2], buffer[3]
    };

    if (magic == std::array<std::uint8_t, 4>{
            0xA1, 0xB2, 0xC3, 0xD4}) {

        header.byte_order = ByteOrder::BigEndian;
        header.timestamp_precision =
            TimestampPrecision::Microseconds;

    } else if (magic == std::array<std::uint8_t, 4>{
                   0xD4, 0xC3, 0xB2, 0xA1}) {

        header.byte_order = ByteOrder::LittleEndian;
        header.timestamp_precision =
            TimestampPrecision::Microseconds;

    } else if (magic == std::array<std::uint8_t, 4>{
                   0xA1, 0xB2, 0x3C, 0x4D}) {

        header.byte_order = ByteOrder::BigEndian;
        header.timestamp_precision =
            TimestampPrecision::Nanoseconds;

    } else if (magic == std::array<std::uint8_t, 4>{
                   0x4D, 0x3C, 0xB2, 0xA1}) {

        header.byte_order = ByteOrder::LittleEndian;
        header.timestamp_precision =
            TimestampPrecision::Nanoseconds;

    } else {
        status_ = ReadStatus::InvalidGlobalHeader;
        return;
    }

    header.version_major =
        read_uint16(buffer, 4, header.byte_order);

    header.version_minor =
        read_uint16(buffer, 6, header.byte_order);

    header.snap_length =
        read_uint32(buffer, 16, header.byte_order);

    const auto link_info = read_uint32(buffer, 20, header.byte_order);
    header.link_type = link_info & 0xffffu;
    // Reject R and Reserved3. Ignore the FCS-length nibble unless P is set.
    if ((link_info & 0x0bff0000u) != 0) {
        status_ = ReadStatus::InvalidGlobalHeader;
        return;
    }
    if ((link_info & 0x04000000u) != 0) {
        header.fcs_length_bytes = static_cast<std::uint8_t>((link_info >> 28) * 2);
    }

    if (header.version_major != 2 ||
        header.version_minor != 4) {

        status_ = ReadStatus::UnsupportedVersion;
        return;
    }

    if (header.snap_length == 0) {
        status_ = ReadStatus::InvalidGlobalHeader;
        return;
    }

    if (header.link_type != 1) {
        status_ = ReadStatus::UnsupportedLinkType;
        return;
    }

    global_header_ = header;
    status_ = ReadStatus::Success;
}

PcapReadResult PcapReader::read_next() {
    if (status_ != ReadStatus::Success) {
        return {status_, std::nullopt};
    }

    std::array<std::uint8_t, PCAP_RECORD_HEADER_SIZE> buffer{};

    file_.read(
        reinterpret_cast<char*>(buffer.data()),
        static_cast<std::streamsize>(buffer.size())
    );

    const auto bytes_read = file_.gcount();

    if (file_.bad()) {
        status_ = ReadStatus::IoError;
        return {status_, std::nullopt};
    }

    if (bytes_read == 0 && file_.eof()) {
        status_ = ReadStatus::EndOfFile;
        return {status_, std::nullopt};
    }

    if (bytes_read !=
        static_cast<std::streamsize>(buffer.size())) {

        status_ = ReadStatus::InvalidRecordHeader;
        return {status_, std::nullopt};
    }

    const auto& global = *global_header_;

    PcapPacket packet{};

    packet.timestamp_seconds =
        read_uint32(buffer, 0, global.byte_order);

    packet.timestamp_fraction =
        read_uint32(buffer, 4, global.byte_order);

    packet.captured_length =
        read_uint32(buffer, 8, global.byte_order);

    packet.original_length =
        read_uint32(buffer, 12, global.byte_order);

    const std::uint32_t timestamp_limit =
        global.timestamp_precision ==
            TimestampPrecision::Microseconds
        ? 1000000u
        : 1000000000u;

    if (packet.timestamp_fraction >= timestamp_limit) {
        status_ = ReadStatus::InvalidTimestamp;
        return {status_, std::nullopt};
    }

    packet.fcs_length_bytes = global.fcs_length_bytes.value_or(0);
    if (packet.original_length < packet.fcs_length_bytes ||
        packet.captured_length > packet.original_length ||
        packet.captured_length > global.snap_length ||
        packet.captured_length > MAX_CAPTURE_SIZE) {

        status_ = ReadStatus::InvalidPacketLength;
        return {status_, std::nullopt};
    }

    packet.data.resize(packet.captured_length);

    if (packet.captured_length != 0) {
        file_.read(
            reinterpret_cast<char*>(packet.data.data()),
            static_cast<std::streamsize>(packet.data.size())
        );

        if (file_.bad()) {
            status_ = ReadStatus::IoError;
            return {status_, std::nullopt};
        }

        if (file_.gcount() !=
            static_cast<std::streamsize>(packet.data.size())) {

            status_ = ReadStatus::TruncatedPacket;
            return {status_, std::nullopt};
        }
    }

    return {
        ReadStatus::Success,
        std::move(packet)
    };
}

}