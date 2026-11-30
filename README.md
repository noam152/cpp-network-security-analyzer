# C++ Network Security Analyzer

A network traffic analysis and security monitoring tool built with modern C++.

## Project Goals

- Parse raw network packets.
- Analyze Ethernet, IPv4, TCP, UDP, and ICMP protocols.
- Read and analyze PCAP files.
- Detect suspicious network activity.
- Ensure safe binary parsing and memory management.

## Technologies

- C++20
- CMake
- Linux / WSL
- Git

## Build and Run

From the repository root on Linux or WSL, with a C++20 compiler, CMake 3.20+ and Python 3 for the integration tests:

```bash
cmake -S . -B build -DCMAKE_BUILD_TYPE=Debug
cmake --build build --parallel
ctest --test-dir build --output-on-failure
./build/network_analyzer samples/sample_traffic.pcap
```

## Project Status

The offline analyzer reads classic PCAP Ethernet captures in either byte order with microsecond or nanosecond timestamps. It handles declared FCS lengths, validates IPv4 header checksums, and decodes TCP, UDP and ICMPv4 headers. ICMP echo headers receive structural checks. Other ICMP types retain common-header observations.

PCAPNG, VLAN decoding, IPv6, fragment reassembly and transport checksum validation are outside the current scope. Security detection is planned.
