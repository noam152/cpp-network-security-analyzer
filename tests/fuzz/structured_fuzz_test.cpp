#include "random_input.hpp"

#include "capture/pcap.hpp"
#include "network/packet.hpp"

#include <cstddef>
#include <cstdint>
#include <exception>
#include <iostream>
#include <stdexcept>
#include <variant>
#include <vector>

namespace {

constexpr std::uint64_t SEED = 0x5EC05678ULL;
constexpr std::size_t MUTATIONS_PER_PACKET = 200;

struct PacketSeed {
    std::vector<std::uint8_t> data;
    std::uint32_t original_length;
};

void require(bool condition, const char* message) {
    if (!condition) {
        throw std::runtime_error(message);
    }
}

std::vector<PacketSeed> load_seeds(
    const char* filename,
    std::uint64_t& invocations
) {
    capture::PcapReader reader(filename);

    require(
        reader.status() == capture::ReadStatus::Success,
        "Cannot open seed capture"
    );

    std::vector<PacketSeed> seeds;

    while (true) {
        const auto result = reader.read_next();

        if (result.status ==
            capture::ReadStatus::EndOfFile) {
            break;
        }

        require(
            result.status == capture::ReadStatus::Success,
            "Cannot read seed packet"
        );

        require(
            result.packet.has_value(),
            "Missing seed packet"
        );

        const auto& packet = *result.packet;
        const auto frame = packet.frame_data();

        const auto parsed = network::parse_packet(
            frame,
            packet.original_frame_length()
        );
        ++invocations;

        if (!parsed.is_valid()) {
            continue;
        }

        seeds.push_back(PacketSeed{
            std::vector<std::uint8_t>(
                frame.begin(),
                frame.end()
            ),
            packet.original_frame_length()
        });
    }

    require(!seeds.empty(), "No valid seed packets");

    return seeds;
}

void validate_result(
    const network::ParsedPacket& parsed
) {
    require(
        parsed.is_valid() ==
            (parsed.status() ==
                network::ParseStatus::Success),
        "Inconsistent parse status"
    );

    if (!parsed.is_valid()) {
        return;
    }

    require(
        parsed.ethernet.has_value(),
        "Missing Ethernet header"
    );

    require(
        parsed.ipv4.has_value(),
        "Missing IPv4 header"
    );

    require(
        !std::holds_alternative<std::monostate>(
            parsed.transport
        ),
        "Missing transport header"
    );
}

void validate_input(
    const std::vector<std::uint8_t>& data,
    std::uint32_t original_length,
    std::uint64_t& invocations
) {
    const auto parsed = network::parse_packet(
        data,
        original_length
    );

    ++invocations;

    validate_result(parsed);
}

void test_original_seeds(
    const std::vector<PacketSeed>& seeds,
    std::uint64_t& invocations
) {
    for (const auto& seed : seeds) {
        const auto parsed = network::parse_packet(
            seed.data,
            seed.original_length
        );

        ++invocations;

        validate_result(parsed);

        require(
            parsed.is_valid(),
            "Original seed was rejected"
        );
    }
}

void test_single_bit_mutations(
    const std::vector<PacketSeed>& seeds,
    std::uint64_t& invocations
) {
    for (const auto& seed : seeds) {
        auto data = seed.data;

        for (std::size_t index = 0;
             index < data.size();
             ++index) {

            for (unsigned int bit = 0;
                 bit < 8;
                 ++bit) {

                const auto mask =
                    static_cast<std::uint8_t>(
                        1U << bit
                    );

                data[index] ^= mask;

                validate_input(
                    data,
                    seed.original_length,
                    invocations
                );

                data[index] ^= mask;
            }
        }
    }
}

void test_random_mutations(
    const std::vector<PacketSeed>& seeds,
    std::uint64_t& invocations
) {
    fuzz::RandomInput random(SEED);

    for (const auto& seed : seeds) {
        for (std::size_t iteration = 0;
             iteration < MUTATIONS_PER_PACKET;
             ++iteration) {

            auto data = seed.data;

            random.mutate(
                data,
                random.random_size(1, 8)
            );

            validate_input(
                data,
                seed.original_length,
                invocations
            );
        }
    }
}

void test_all_truncations(
    const std::vector<PacketSeed>& seeds,
    std::uint64_t& invocations
) {
    for (const auto& seed : seeds) {
        auto data = seed.data;

        while (!data.empty()) {
            data.pop_back();

            validate_input(
                data,
                seed.original_length,
                invocations
            );

            validate_input(
                data,
                static_cast<std::uint32_t>(
                    data.size()
                ),
                invocations
            );
        }
    }
}

void test_random_suffixes(
    const std::vector<PacketSeed>& seeds,
    std::uint64_t& invocations
) {
    fuzz::RandomInput random(SEED + 1);

    for (const auto& seed : seeds) {
        for (std::size_t iteration = 0;
             iteration < 50;
             ++iteration) {

            auto data = seed.data;

            const auto suffix =
                random.buffer(1, 64);

            data.insert(
                data.end(),
                suffix.begin(),
                suffix.end()
            );

            validate_input(
                data,
                static_cast<std::uint32_t>(
                    data.size()
                ),
                invocations
            );
        }
    }
}

}

int main(int argc, char* argv[]) {
    if (argc < 2) {
        std::cerr
            << "Usage: structured_fuzz_tests "
            << "<capture.pcap> [capture.pcap ...]\n";

        return 1;
    }

    try {
        std::vector<PacketSeed> seeds;
        std::uint64_t invocations = 0;

        for (int i = 1; i < argc; ++i) {
            const auto loaded = load_seeds(argv[i], invocations);

            seeds.insert(
                seeds.end(),
                loaded.begin(),
                loaded.end()
            );
        }

        test_original_seeds(seeds, invocations);
        test_single_bit_mutations(seeds, invocations);
        test_random_mutations(seeds, invocations);
        test_all_truncations(seeds, invocations);
        test_random_suffixes(seeds, invocations);

        std::cout
            << "Structured fuzz tests passed.\n"
            << "Seed packets: "
            << seeds.size() << '\n'
            << "Parse invocations: "
            << invocations << '\n';

        return 0;

    } catch (const std::exception& error) {
        std::cerr
            << "Structured fuzz test failed: "
            << error.what() << '\n';

        return 1;
    }
}
