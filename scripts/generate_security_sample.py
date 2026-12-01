import struct
from pathlib import Path


ROOT = Path(__file__).resolve().parent.parent
OUTPUT = ROOT / "samples" / "security_traffic.pcap"

SOURCE_MAC = bytes.fromhex("022233445566")
DESTINATION_MAC = bytes.fromhex("02aabbccddee")

SOURCE_IP = bytes([192, 0, 2, 1])
DESTINATION_IP = bytes([192, 0, 2, 10])


def checksum(data):
    if len(data) % 2:
        data += b"\x00"

    total = sum(
        int.from_bytes(data[i:i + 2], "big")
        for i in range(0, len(data), 2)
    )

    while total >> 16:
        total = (total & 0xFFFF) + (total >> 16)

    return (~total) & 0xFFFF


def ethernet(payload):
    frame = (
        DESTINATION_MAC
        + SOURCE_MAC
        + struct.pack("!H", 0x0800)
        + payload
    )

    return frame.ljust(60, b"\x00")


def ipv4(payload, protocol):
    header = struct.pack(
        "!BBHHHBBH4s4s",
        0x45,
        0,
        20 + len(payload),
        0,
        0x4000,
        64,
        protocol,
        0,
        SOURCE_IP,
        DESTINATION_IP,
    )

    value = checksum(header)

    header = (
        header[:10]
        + struct.pack("!H", value)
        + header[12:]
    )

    return header + payload


def tcp_syn(destination_port, sequence):
    header = struct.pack(
        "!HHIIBBHHH",
        49152,
        destination_port,
        sequence,
        0,
        0x50,
        0x02,
        65535,
        0,
        0,
    )

    pseudo_header = (
        SOURCE_IP
        + DESTINATION_IP
        + struct.pack("!BBH", 0, 6, len(header))
    )

    value = checksum(pseudo_header + header)

    header = (
        header[:16]
        + struct.pack("!H", value)
        + header[18:]
    )

    return ethernet(ipv4(header, 6))


def icmp_echo(sequence):
    message = struct.pack(
        "!BBHHH",
        8,
        0,
        0,
        1,
        sequence,
    )

    value = checksum(message)

    message = (
        message[:2]
        + struct.pack("!H", value)
        + message[4:]
    )

    return ethernet(ipv4(message, 1))


def malformed_frame():
    frame = bytearray(tcp_syn(443, 0))

    frame[14] = 0x35

    return bytes(frame)


def write_record(file, frame, seconds, microseconds):
    file.write(
        struct.pack(
            "<IIII",
            seconds,
            microseconds,
            len(frame),
            len(frame),
        )
    )

    file.write(frame)


def main():
    OUTPUT.parent.mkdir(parents=True, exist_ok=True)

    with OUTPUT.open("wb") as file:
        file.write(
            struct.pack(
                "<IHHIIII",
                0xA1B2C3D4,
                2,
                4,
                0,
                0,
                65535,
                1,
            )
        )

        for i in range(20):
            write_record(
                file,
                tcp_syn(1000 + i, i),
                100,
                i * 1000,
            )

        for i in range(100):
            write_record(
                file,
                tcp_syn(443, i),
                120,
                i * 1000,
            )

        for i in range(100):
            write_record(
                file,
                icmp_echo(i),
                140,
                i * 1000,
            )

        for i in range(20):
            write_record(
                file,
                malformed_frame(),
                160,
                i * 1000,
            )

    print(f"Generated: {OUTPUT}")


if __name__ == "__main__":
    main()