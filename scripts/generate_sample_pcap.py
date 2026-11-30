import struct
from pathlib import Path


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


def ethernet(payload, ether_type=0x0800):
    destination = bytes.fromhex("AABBCCDDEEFF")
    source = bytes.fromhex("022233445566")

    return (
        destination
        + source
        + struct.pack("!H", ether_type)
        + payload
    )


def ipv4(payload, protocol, identification=1):
    source = bytes([192, 168, 1, 10])
    destination = bytes([192, 168, 1, 20])

    header = struct.pack(
        "!BBHHHBBH4s4s",
        0x45,
        0,
        20 + len(payload),
        identification,
        0x4000,
        64,
        protocol,
        0,
        source,
        destination,
    )

    header = (
        header[:10]
        + struct.pack("!H", checksum(header))
        + header[12:]
    )

    return header + payload


def tcp(flags, source_port=49152, destination_port=443):
    header = struct.pack(
        "!HHIIBBHHH",
        source_port,
        destination_port,
        1000,
        2000 if flags & 0x10 else 0,
        0x50,
        flags,
        65535,
        0,
        0,
    )

    pseudo_header = struct.pack(
        "!4s4sBBH",
        bytes([192, 168, 1, 10]),
        bytes([192, 168, 1, 20]),
        0,
        6,
        len(header),
    )

    tcp_checksum = checksum(pseudo_header + header)

    return (
        header[:16]
        + struct.pack("!H", tcp_checksum)
        + header[18:]
    )


def udp(source_port=49153, destination_port=53):
    payload = b"sample"

    return struct.pack(
        "!HHHH",
        source_port,
        destination_port,
        8 + len(payload),
        0,
    ) + payload


def icmp(message_type):
    payload = b"sample"

    message = struct.pack(
        "!BBHHH",
        message_type,
        0,
        0,
        1234,
        1,
    ) + payload

    return (
        message[:2]
        + struct.pack("!H", checksum(message))
        + message[4:]
    )


def arp():
    return struct.pack(
        "!HHBBH6s4s6s4s",
        1,
        0x0800,
        6,
        4,
        1,
        bytes.fromhex("022233445566"),
        bytes([192, 168, 1, 10]),
        bytes(6),
        bytes([192, 168, 1, 20]),
    )


def write_pcap(path, packets):
    with path.open("wb") as file:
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

        for index, (packet, original_length) in enumerate(packets):
            file.write(
                struct.pack(
                    "<IIII",
                    1700000000 + index,
                    0,
                    len(packet),
                    original_length,
                )
            )

            file.write(packet)


def main():
    frames = [
        ethernet(ipv4(tcp(0x02), 6, 1)),
        ethernet(ipv4(tcp(0x10), 6, 2)),
        ethernet(ipv4(udp(), 17, 3)),
        ethernet(ipv4(icmp(8), 1, 4)),
        ethernet(ipv4(icmp(0), 1, 5)),
        ethernet(arp(), 0x0806),
    ]

    frames = [
        frame.ljust(60, b"\x00")
        for frame in frames
    ]

    packets = [(frame, len(frame)) for frame in frames]
    packets.append((bytes(10), 60))

    output = (
        Path(__file__).resolve().parent.parent
        / "samples"
        / "sample_traffic.pcap"
    )

    output.parent.mkdir(parents=True, exist_ok=True)

    write_pcap(output, packets)

    print(f"Created: {output}")
    print(f"Packets: {len(packets)}")
    print(f"File size: {output.stat().st_size} bytes")


if __name__ == "__main__":
    main()