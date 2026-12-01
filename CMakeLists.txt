cmake_minimum_required(VERSION 3.20)

project(NetworkSecurityAnalyzer
    VERSION 0.1.0
    LANGUAGES CXX
)

set(CMAKE_CXX_STANDARD 20)
set(CMAKE_CXX_STANDARD_REQUIRED ON)
set(CMAKE_CXX_EXTENSIONS OFF)

add_library(network_core STATIC
    src/detector.cpp
    src/ethernet.cpp
    src/ipv4.cpp
    src/tcp.cpp
    src/udp.cpp
    src/icmp.cpp
    src/packet.cpp
    src/pcap.cpp
    src/statistics.cpp
    src/security_report.cpp
)

target_include_directories(network_core PUBLIC include)

target_compile_options(network_core PRIVATE
    -Wall
    -Wextra
    -Wpedantic
)

add_executable(network_analyzer
    src/main.cpp
)

target_link_libraries(network_analyzer PRIVATE network_core)

enable_testing()

add_executable(ethernet_tests
    tests/ethernet_test.cpp
)

target_link_libraries(ethernet_tests PRIVATE network_core)

add_test(NAME EthernetTests COMMAND ethernet_tests)

add_executable(ipv4_tests
    tests/ipv4_test.cpp
)

target_link_libraries(ipv4_tests PRIVATE network_core)

add_test(NAME IPv4Tests COMMAND ipv4_tests)

add_executable(tcp_tests
    tests/tcp_test.cpp
)

target_link_libraries(tcp_tests PRIVATE network_core)

add_test(NAME TCPTests COMMAND tcp_tests)

add_executable(udp_tests
    tests/udp_test.cpp
)

target_link_libraries(udp_tests PRIVATE network_core)

add_test(NAME UDPTests COMMAND udp_tests)

add_executable(icmp_tests
    tests/icmp_test.cpp
)

target_link_libraries(icmp_tests PRIVATE network_core)

add_test(NAME ICMPTests COMMAND icmp_tests)

add_executable(packet_tests
    tests/packet_test.cpp
)

target_link_libraries(packet_tests PRIVATE network_core)

add_test(NAME PacketTests COMMAND packet_tests)

add_executable(pcap_tests
    tests/pcap_test.cpp
)

target_link_libraries(pcap_tests PRIVATE network_core)

add_test(NAME PCAPTests COMMAND pcap_tests)

add_executable(statistics_tests
    tests/statistics_test.cpp
)

target_link_libraries(statistics_tests PRIVATE network_core)

add_test(NAME StatisticsTests COMMAND statistics_tests)

find_package(Python3 REQUIRED COMPONENTS Interpreter)
add_test(NAME CLIIntegrationTests
    COMMAND "${Python3_EXECUTABLE}" "${CMAKE_CURRENT_SOURCE_DIR}/tests/cli_test.py"
            "$<TARGET_FILE:network_analyzer>" "${PROJECT_VERSION}"
)

add_executable(security_foundation_tests
    tests/security_foundation_test.cpp
)

target_link_libraries(
    security_foundation_tests
    PRIVATE network_core
)

add_test(
    NAME SecurityFoundationTests
    COMMAND security_foundation_tests
)

add_executable(detector_tests tests/detector_test.cpp)
target_link_libraries(detector_tests PRIVATE network_core)
add_test(NAME DetectorTests COMMAND detector_tests)
