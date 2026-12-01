import argparse
import hashlib
import struct
from pathlib import Path


ROOT = Path(__file__).resolve().parents[1]

CAPTURES = (
    ROOT / "samples" / "sample_traffic.pcap",
    ROOT / "samples" / "security_traffic.pcap",
)

GLOBAL_HEADER_SIZE = 24
RECORD_HEADER_SIZE = 16
ETHERNET_HEADER_SIZE = 14


def read_frames(path):
    with path.open("rb") as file:
        header = file.read(GLOBAL_HEADER_SIZE)

        if len(header) != GLOBAL_HEADER_SIZE:
            raise ValueError(f"Incomplete global header: {path}")

        magic = header[:4]

        byte_orders = {
            b"\xd4\xc3\xb2\xa1": "<",
            b"\xa1\xb2\xc3\xd4": ">",
            b"\x4d\x3c\xb2\xa1": "<",
            b"\xa1\xb2\x3c\x4d": ">",
        }

        if magic not in byte_orders:
            raise ValueError(f"Unsupported PCAP format: {path}")

        order = byte_orders[magic]

        major, minor, _, _, snap_length, link_type = (
            struct.unpack(f"{order}HHIIII", header[4:])
        )

        if (major, minor) != (2, 4):
            raise ValueError("Unsupported PCAP version")

        if link_type != 1:
            raise ValueError("Expected Ethernet without FCS metadata")

        while True:
            record = file.read(RECORD_HEADER_SIZE)

            if not record:
                break

            if len(record) != RECORD_HEADER_SIZE:
                raise ValueError("Incomplete record header")

            _, _, captured_length, original_length = (
                struct.unpack(f"{order}IIII", record)
            )

            if (
                captured_length > original_length
                or captured_length > snap_length
                or captured_length > 16 * 1024 * 1024
            ):
                raise ValueError("Invalid captured length")

            frame = file.read(captured_length)

            if len(frame) != captured_length:
                raise ValueError("Incomplete packet data")

            yield frame


def extract_seeds(frame):
    yield frame

    if len(frame) < ETHERNET_HEADER_SIZE:
        return

    ether_type = int.from_bytes(frame[12:14], "big")

    if ether_type != 0x0800:
        return

    ip_packet = frame[ETHERNET_HEADER_SIZE:]

    yield ip_packet

    if len(ip_packet) < 20:
        return

    version = ip_packet[0] >> 4
    header_length = (ip_packet[0] & 0x0F) * 4

    total_length = int.from_bytes(
        ip_packet[2:4],
        "big",
    )

    if version != 4:
        return

    if not 20 <= header_length <= 60:
        return

    if not header_length <= total_length <= len(ip_packet):
        return

    protocol = ip_packet[9]

    if protocol not in (1, 6, 17):
        return

    transport = ip_packet[header_length:total_length]

    if transport:
        yield transport


def save_seed(directory, data):
    digest = hashlib.sha256(data).hexdigest()

    path = directory / digest

    if path.exists():
        if path.read_bytes() != data:
            raise ValueError("Existing seed content mismatch")

        return False

    path.write_bytes(data)

    return True


def main():
    parser = argparse.ArgumentParser()

    parser.add_argument(
        "output",
        type=Path,
        help="Output corpus directory",
    )

    args = parser.parse_args()

    args.output.mkdir(parents=True, exist_ok=True)

    frames_read = 0
    candidates = 0
    created = 0
    duplicates = 0

    for capture in CAPTURES:
        for frame in read_frames(capture):
            frames_read += 1

            for seed in extract_seeds(frame):
                candidates += 1

                if save_seed(args.output, seed):
                    created += 1
                else:
                    duplicates += 1

    print(f"Frames read: {frames_read}")
    print(f"Candidate seeds: {candidates}")
    print(f"Created seeds: {created}")
    print(f"Duplicate seeds: {duplicates}")
    print(f"Corpus directory: {args.output}")


if __name__ == "__main__":
    main()