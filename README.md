# C++ Network Security Analyzer

![CI](https://github.com/noam152/cpp-network-security-analyzer/actions/workflows/ci.yml/badge.svg)

An offline network traffic analysis and security detection tool built with modern C++20, focusing on safe binary parsing, protocol analysis, bounded resource management, and concurrent packet processing.

## Features

- Classic PCAP file parsing with support for both byte orders and microsecond or nanosecond timestamps.
- Ethernet II, IPv4, TCP, UDP, and ICMPv4 header decoding.
- IPv4 header checksum validation.
- Capture truncation and FCS handling.
- Network traffic statistics and protocol distribution.
- Stateful security detection using sliding time windows.
- Sequential and optional parallel packet processing.
- Bounded task queues and ordered result retrieval.
- Automated testing, sanitizer verification, and fuzz testing.
- Reproducible performance benchmarks.

## Architecture

```text
PCAP File
    |
    v
PCAP Reader
    |
    v
Packet Processing
    |-- Sequential Parser
    |-- Parallel Parser
    |      |-- Blocking Queue
    |      |-- Thread Pool
    |      |-- Ordered Results
    |
    v
Parsed Packets
    |
    |-- Traffic Statistics
    |-- Security Detection
    |
    v
CLI Report
```

Parallel workers perform packet parsing independently. A single coordinating thread consumes results in capture order and updates traffic statistics and security detection state.

## Supported Protocols

| Protocol | Supported functionality |
|---|---|
| Ethernet II | Header and EtherType decoding |
| IPv4 | Header validation, checksum, addresses, and fragmentation identification |
| TCP | Header decoding, ports, sequence numbers, and flags |
| UDP | Header decoding, ports, and length validation |
| ICMPv4 | Common-header decoding and echo-header structural validation |
| PCAP | File headers, packet records, timestamps, truncation, and FCS metadata |

## Security Detection

The detection engine uses configurable thresholds and sliding time windows.

| Detection rule | Default threshold | Time window |
|---|---:|---:|
| TCP port scan | 20 unique destination ports | 10 seconds |
| TCP SYN flood | 100 initial SYN packets | 1 second |
| ICMP flood | 100 echo requests | 1 second |
| Malformed traffic | 20 malformed packets | 10 seconds |

Port scan detection tracks directed source-destination pairs. SYN and ICMP flood detection aggregate observations by destination address.

Alerts are generated when detection thresholds are reached. Repeated alerts are suppressed until the corresponding observation count falls below its threshold.

These rules provide heuristic indicators of suspicious traffic rather than definitive attack classification.

## Requirements

- Linux or WSL
- C++20-compatible compiler
- CMake 3.20 or later
- Python 3 for integration tests and benchmark utilities
- Clang with LibFuzzer support for optional coverage-guided fuzz testing

## Build

```bash
cmake -S . -B build -DCMAKE_BUILD_TYPE=Release
cmake --build build --parallel
```

## Usage

Analyze a sample capture:

```bash
./build/network_analyzer samples/sample_traffic.pcap
```

Analyze synthetic security traffic:

```bash
./build/network_analyzer samples/security_traffic.pcap
```

Enable parallel processing:

```bash
./build/network_analyzer --threads 4 samples/security_traffic.pcap
```

Configure parallel processing limits:

```bash
./build/network_analyzer \
    --threads 4 \
    --queue-capacity 32 \
    --max-in-flight 64 \
    samples/security_traffic.pcap
```

Display available options:

```bash
./build/network_analyzer --help
```

Display the application version:

```bash
./build/network_analyzer --version
```

Sequential processing is the default execution mode.

## Testing

Run the complete test suite:

```bash
ctest --test-dir build --output-on-failure
```

The project includes 21 CTest suites covering:

- Protocol parsing and malformed input handling.
- PCAP reading and capture metadata.
- Traffic statistics and security detection.
- CLI integration.
- Deterministic randomized and structured fuzz testing.
- Blocking queues, thread pools, and ordered results.
- Sequential and parallel processing equivalence.

## Continuous Integration

GitHub Actions automatically validates the project through five independent jobs:

| Configuration | Verification |
|---|---|
| GCC Debug | Build and complete test suite |
| GCC Release | Optimized build and complete test suite |
| ASan / UBSan | Memory safety and undefined behavior checks |
| ThreadSanitizer | Concurrency-related tests |
| LibFuzzer | Complete test suite and 100,000 fuzzing iterations |

The workflow runs on pushes to the main branch, pull requests targeting main, and manual execution.

## Performance

End-to-end benchmarks were performed using a synthetic capture containing one million packets.

| Processing mode | Median execution time | Packets per second |
|---|---:|---:|
| Sequential | 0.136 s | 7,362,157 |
| 2 workers | 1.238 s | 808,014 |
| 4 workers | 1.952 s | 512,341 |
| 8 workers | 6.533 s | 153,058 |

Results were recorded using the default queue configuration on a single WSL2 development machine.

Sequential processing outperformed parallel processing for the measured workload. Per-packet scheduling and synchronization overhead are potential contributors.

Parallel processing remains available as an optional mode. No performance improvement is claimed for the measured workload.

See [Performance Benchmarks](benchmarks/README.md) for methodology, reproduction instructions, complete results, and limitations.

## Project Structure

```text
.
|-- .github/workflows/  # Continuous integration
|-- benchmarks/         # Performance experiments and results
|-- include/            # Public C++ headers
|-- samples/            # Synthetic PCAP captures
|-- scripts/            # Capture and corpus generation utilities
|-- src/                # C++ implementation
|-- tests/              # Automated tests
|   `-- fuzz/           # Fuzz testing infrastructure
|-- CMakeLists.txt      # Build configuration
`-- README.md
```

## Scope and Limitations

- Offline analysis of classic PCAP Ethernet captures.
- No live network capture or active network scanning.
- PCAPNG, VLAN decoding, and IPv6 are not supported.
- IPv4 fragment reassembly is not implemented.
- Transport-layer checksum validation is not implemented.
- Non-echo ICMP observations are limited to common-header information.
- Security detection is threshold-based and may produce false positives or false negatives.
- Detector state and event limits may reduce detection coverage under resource pressure.
- Parallel processing limits bound packet counts rather than aggregate memory usage.
- Performance measurements are workload-specific and hardware-dependent.

## Project Purpose

This project explores network protocol parsing, defensive security analysis, modern C++ programming, concurrency, software testing, and performance engineering.

It is intended for educational and offline traffic analysis purposes, rather than as a production intrusion detection system.