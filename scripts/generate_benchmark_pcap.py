import argparse
import struct
from pathlib import Path


ROOT = Path(__file__).resolve().parents[1]

SOURCE = ROOT / "samples" / "security_traffic.pcap"

GLOBAL_HEADER_SIZE = 24
RECORD_HEADER_SIZE = 16

MAX_PACKET_COUNT = 5_000_000

PCAP_FORMATS = {
    b"\xd4\xc3\xb2\xa1": ("<", 1_000_000),
    b"\xa1\xb2\xc3\xd4": (">", 1_000_000),
    b"\x4d\x3c\xb2\xa1": ("<", 1_000_000_000),
    b"\xa1\xb2\x3c\x4d": (">", 1_000_000_000),
}


def load_source(path):
    with path.open("rb") as file:
        header = file.read(GLOBAL_HEADER_SIZE)

        if len(header) != GLOBAL_HEADER_SIZE:
            raise ValueError("Incomplete global header")

        magic = header[:4]

        if magic not in PCAP_FORMATS:
            raise ValueError("Unsupported PCAP format")

        order, precision = PCAP_FORMATS[magic]

        major, minor, _, _, snap_length, link_type = (
            struct.unpack(f"{order}HHIIII", header[4:])
        )

        if (major, minor) != (2, 4):
            raise ValueError("Unsupported PCAP version")

        if link_type != 1:
            raise ValueError("Expected Ethernet capture")

        records = []

        previous_timestamp = None

        while True:
            record = file.read(RECORD_HEADER_SIZE)

            if not record:
                break

            if len(record) != RECORD_HEADER_SIZE:
                raise ValueError("Incomplete record header")

            seconds, fraction, captured, original = (
                struct.unpack(f"{order}IIII", record)
            )

            if fraction >= precision:
                raise ValueError("Invalid timestamp fraction")

            if (
                captured > original
                or captured > snap_length
                or captured > 16 * 1024 * 1024
            ):
                raise ValueError("Invalid packet length")

            data = file.read(captured)

            if len(data) != captured:
                raise ValueError("Incomplete packet data")

            timestamp = seconds * precision + fraction

            if (
                previous_timestamp is not None
                and timestamp < previous_timestamp
            ):
                raise ValueError("Unordered source timestamps")

            previous_timestamp = timestamp

            records.append(
                (timestamp, captured, original, data)
            )

    if not records:
        raise ValueError("Source capture is empty")

    return header, order, precision, records


def generate_capture(output, count):
    header, order, precision, records = (
        load_source(SOURCE)
    )

    first_timestamp = records[0][0]
    last_timestamp = records[-1][0]

    cycle_duration = (
        last_timestamp
        - first_timestamp
        + 20 * precision
    )

    final_cycle, final_index = divmod(
        count - 1,
        len(records),
    )

    final_timestamp = (
        records[final_index][0]
        + final_cycle * cycle_duration
    )

    if final_timestamp // precision > 0xFFFFFFFF:
        raise OverflowError("PCAP timestamp overflow")

    captured_bytes = 0
    original_bytes = 0

    output.parent.mkdir(
        parents=True,
        exist_ok=True,
    )

    with output.open("xb") as file:
        file.write(header)

        for index in range(count):
            cycle, record_index = divmod(
                index,
                len(records),
            )

            timestamp, captured, original, data = (
                records[record_index]
            )

            timestamp += cycle * cycle_duration

            seconds, fraction = divmod(
                timestamp,
                precision,
            )

            file.write(
                struct.pack(
                    f"{order}IIII",
                    seconds,
                    fraction,
                    captured,
                    original,
                )
            )

            file.write(data)

            captured_bytes += captured
            original_bytes += original

    print(f"Capture: {output}")
    print(f"Packets: {count:,}")
    print(f"Captured bytes: {captured_bytes:,}")
    print(f"Original bytes: {original_bytes:,}")
    print(f"File size: {output.stat().st_size:,} bytes")


def main():
    parser = argparse.ArgumentParser()

    parser.add_argument(
        "output",
        type=Path,
    )

    parser.add_argument(
        "--packets",
        type=int,
        default=1_000_000,
    )

    args = parser.parse_args()

    if not 1 <= args.packets <= MAX_PACKET_COUNT:
        parser.error(
            f"Packet count must be between "
            f"1 and {MAX_PACKET_COUNT}"
        )

    generate_capture(
        args.output,
        args.packets,
    )


if __name__ == "__main__":
    main()