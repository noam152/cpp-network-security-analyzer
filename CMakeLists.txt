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

add_executable(
    parser_fuzz_tests
    tests/fuzz/parser_fuzz_test.cpp
)

target_link_libraries(
    parser_fuzz_tests
    PRIVATE network_core
)

add_test(
    NAME ParserFuzzTests
    COMMAND parser_fuzz_tests
)

set_tests_properties(
    ParserFuzzTests
    PROPERTIES TIMEOUT 120
)

add_executable(
    structured_fuzz_tests
    tests/fuzz/structured_fuzz_test.cpp
)

target_link_libraries(
    structured_fuzz_tests
    PRIVATE network_core
)

add_test(
    NAME StructuredFuzzTests
    COMMAND structured_fuzz_tests
        "${CMAKE_CURRENT_SOURCE_DIR}/samples/sample_traffic.pcap"
        "${CMAKE_CURRENT_SOURCE_DIR}/samples/security_traffic.pcap"
)

set_tests_properties(
    StructuredFuzzTests
    PROPERTIES TIMEOUT 120
)

add_executable(
    pcap_fuzz_tests
    tests/fuzz/pcap_fuzz_test.cpp
)

target_link_libraries(
    pcap_fuzz_tests
    PRIVATE network_core
)

add_test(
    NAME PCAPFuzzTests
    COMMAND pcap_fuzz_tests
        "${CMAKE_CURRENT_SOURCE_DIR}/samples/sample_traffic.pcap"
)

set_tests_properties(
    PCAPFuzzTests
    PROPERTIES TIMEOUT 120
)

add_executable(
    protocol_fuzz_tests
    tests/fuzz/protocol_fuzz_test.cpp
)

target_link_libraries(
    protocol_fuzz_tests
    PRIVATE network_core
)

add_test(
    NAME ProtocolFuzzTests
    COMMAND protocol_fuzz_tests
)

set_tests_properties(
    ProtocolFuzzTests
    PROPERTIES TIMEOUT 120
)

add_executable(
    detector_stress_tests
    tests/fuzz/detector_stress_test.cpp
)

target_link_libraries(
    detector_stress_tests
    PRIVATE network_core
)

add_test(
    NAME DetectorStressTests
    COMMAND detector_stress_tests
        "${CMAKE_CURRENT_SOURCE_DIR}/samples/security_traffic.pcap"
)

set_tests_properties(
    DetectorStressTests
    PROPERTIES TIMEOUT 120
)

option(
    ENABLE_LIBFUZZER
    "Build coverage-guided fuzzing targets"
    OFF
)

if(ENABLE_LIBFUZZER)

    if(NOT CMAKE_CXX_COMPILER_ID STREQUAL "Clang")
        message(FATAL_ERROR
            "LibFuzzer requires the Clang compiler"
        )
    endif()

    target_compile_options(
        network_core PRIVATE
        -fsanitize=fuzzer-no-link,address,undefined
        -fno-omit-frame-pointer
        -fno-sanitize-recover=all
    )

    target_link_options(
        network_core INTERFACE
        -fsanitize=fuzzer-no-link,address,undefined
    )

    add_executable(
        packet_fuzzer
        tests/fuzz/packet_fuzzer.cpp
    )

    target_link_libraries(
        packet_fuzzer PRIVATE network_core
    )

    target_compile_options(
        packet_fuzzer PRIVATE
        -fsanitize=fuzzer-no-link,address,undefined
        -fno-omit-frame-pointer
        -fno-sanitize-recover=all
    )

    target_link_options(
        packet_fuzzer PRIVATE
        -fsanitize=fuzzer,address,undefined
    )

endif()

set(THREADS_PREFER_PTHREAD_FLAG TRUE)

find_package(Threads REQUIRED)

target_sources(
    network_core
    PRIVATE
        src/parallel_processor.cpp
)

target_link_libraries(
    network_core
    PUBLIC
        Threads::Threads
)

add_executable(
    blocking_queue_tests
    tests/blocking_queue_test.cpp
)

target_link_libraries(
    blocking_queue_tests
    PRIVATE network_core
)

add_test(
    NAME BlockingQueueTests
    COMMAND blocking_queue_tests
)

set_tests_properties(
    BlockingQueueTests
    PROPERTIES TIMEOUT 60
)

add_executable(
    thread_pool_tests
    tests/thread_pool_test.cpp
)

target_link_libraries(
    thread_pool_tests
    PRIVATE network_core
)

add_test(
    NAME ThreadPoolTests
    COMMAND thread_pool_tests
)

set_tests_properties(
    ThreadPoolTests
    PROPERTIES TIMEOUT 60
)

add_executable(
    ordered_results_tests
    tests/ordered_results_test.cpp
)

target_link_libraries(
    ordered_results_tests
    PRIVATE network_core
)

add_test(
    NAME OrderedResultsTests
    COMMAND ordered_results_tests
)

set_tests_properties(
    OrderedResultsTests
    PROPERTIES TIMEOUT 60
)

add_executable(
    parallel_processor_tests
    tests/parallel_processor_test.cpp
)

target_link_libraries(
    parallel_processor_tests
    PRIVATE network_core
)

add_test(
    NAME ParallelProcessorTests
    COMMAND parallel_processor_tests
        "${CMAKE_CURRENT_SOURCE_DIR}/samples/sample_traffic.pcap"
        "${CMAKE_CURRENT_SOURCE_DIR}/samples/security_traffic.pcap"
)

set_tests_properties(
    ParallelProcessorTests
    PROPERTIES TIMEOUT 120
)

add_test(
    NAME ParallelCLIIntegrationTests
    COMMAND
        "${Python3_EXECUTABLE}"
        "${CMAKE_CURRENT_SOURCE_DIR}/tests/parallel_cli_test.py"
        "$<TARGET_FILE:network_analyzer>"
        "${CMAKE_CURRENT_SOURCE_DIR}/samples/sample_traffic.pcap"
        "${CMAKE_CURRENT_SOURCE_DIR}/samples/security_traffic.pcap"
)

set_tests_properties(
    ParallelCLIIntegrationTests
    PROPERTIES TIMEOUT 120
)