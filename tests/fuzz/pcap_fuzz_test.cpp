#include "random_input.hpp"

#include "capture/pcap.hpp"
#include "network/packet.hpp"

#include <cstddef>
#include <cstdint>
#include <cstdlib>
#include <exception>
#include <filesystem>
#include <fstream>
#include <iostream>
#include <iterator>
#include <stdexcept>
#include <vector>

namespace {

constexpr std::uint64_t SEED = 0x5EC09ABCULL;

constexpr std::size_t RANDOM_ITERATIONS = 500;
constexpr std::size_t MUTATION_ITERATIONS = 500;
constexpr std::size_t MAX_RANDOM_FILE_SIZE = 4096;

class TemporaryDirectory {
public:
    TemporaryDirectory() {
        auto pattern = (
            std::filesystem::temp_directory_path()
            / "network-pcap-fuzz-XXXXXX"
        ).string();

        const auto* result = ::mkdtemp(pattern.data());

        if (!result) {
            throw std::runtime_error(
                "Cannot create temporary directory"
            );
        }

        path_ = result;
    }

    ~TemporaryDirectory() {
        std::error_code error;

        std::filesystem::remove_all(path_, error);
    }

    TemporaryDirectory(
        const TemporaryDirectory&
    ) = delete;

    TemporaryDirectory& operator=(
        const TemporaryDirectory&
    ) = delete;

    [[nodiscard]] const std::filesystem::path&
    path() const noexcept {
        return path_;
    }

private:
    std::filesystem::path path_;
};

struct FuzzStatistics {
    std::uint64_t files_tested = 0;
    std::uint64_t records_read = 0;
    std::uint64_t rejected_files = 0;
    std::uint64_t completed_files = 0;
};

void require(bool condition, const char* message) {
    if (!condition) {
        throw std::runtime_error(message);
    }
}

std::vector<std::uint8_t> read_file(
    const std::filesystem::path& path
) {
    std::ifstream input(path, std::ios::binary);

    require(
        input.is_open(),
        "Cannot open seed file"
    );

    return std::vector<std::uint8_t>(
        std::istreambuf_iterator<char>(input),
        std::istreambuf_iterator<char>()
    );
}

void write_file(
    const std::filesystem::path& path,
    const std::vector<std::uint8_t>& data
) {
    std::ofstream output(
        path,
        std::ios::binary | std::ios::trunc
    );

    require(
        output.is_open(),
        "Cannot create fuzz file"
    );

    if (!data.empty()) {
        output.write(
            reinterpret_cast<const char*>(
                data.data()
            ),
            static_cast<std::streamsize>(
                data.size()
            )
        );
    }

    output.close();

    require(
        output.good(),
        "Cannot write fuzz file"
    );
}

void exercise_reader(
    const std::filesystem::path& path,
    const std::vector<std::uint8_t>& data,
    FuzzStatistics& statistics
) {
    write_file(path, data);

    ++statistics.files_tested;

    const auto filename = path.string();

    capture::PcapReader reader(filename.c_str());

    if (reader.status() !=
        capture::ReadStatus::Success) {

        ++statistics.rejected_files;

        return;
    }

    require(
        reader.global_header().has_value(),
        "Successful reader without global header"
    );

    const std::size_t max_records =
        data.size() / 16 + 1;

    for (std::size_t i = 0; i < max_records; ++i) {
        const auto result = reader.read_next();

        if (result.status ==
            capture::ReadStatus::EndOfFile) {

            ++statistics.completed_files;

            return;
        }

        if (result.status !=
            capture::ReadStatus::Success) {

            ++statistics.rejected_files;

            return;
        }

        require(
            result.packet.has_value(),
            "Successful record without packet"
        );

        const auto& packet = *result.packet;

        require(
            packet.data.size() ==
                packet.captured_length,
            "Captured length mismatch"
        );

        require(
            packet.captured_length <=
                packet.original_length,
            "Captured length exceeds original length"
        );

        const auto frame = packet.frame_data();

        require(
            frame.size() <= packet.data.size(),
            "Frame exceeds captured data"
        );

        require(
            frame.size() <=
                packet.original_frame_length(),
            "Frame exceeds original frame length"
        );

        const auto parsed = network::parse_packet(
            frame,
            packet.original_frame_length()
        );

        require(
            parsed.is_valid() ==
                (parsed.status() ==
                    network::ParseStatus::Success),
            "Inconsistent packet parse result"
        );

        ++statistics.records_read;
    }

    throw std::runtime_error(
        "Reader exceeded maximum possible record count"
    );
}

void test_random_files(
    const std::filesystem::path& path,
    FuzzStatistics& statistics
) {
    fuzz::RandomInput random(SEED);

    for (std::size_t i = 0;
         i < RANDOM_ITERATIONS;
         ++i) {

        const auto data = random.buffer(
            0,
            MAX_RANDOM_FILE_SIZE
        );

        exercise_reader(
            path,
            data,
            statistics
        );
    }
}

void test_mutated_files(
    const std::filesystem::path& path,
    const std::vector<std::uint8_t>& seed,
    FuzzStatistics& statistics
) {
    fuzz::RandomInput random(SEED + 1);

    for (std::size_t i = 0;
         i < MUTATION_ITERATIONS;
         ++i) {

        auto data = seed;

        random.mutate(
            data,
            random.random_size(1, 16)
        );

        exercise_reader(
            path,
            data,
            statistics
        );
    }
}

void test_file_truncations(
    const std::filesystem::path& path,
    const std::vector<std::uint8_t>& seed,
    FuzzStatistics& statistics
) {
    auto data = seed;

    while (!data.empty()) {
        data.pop_back();

        exercise_reader(
            path,
            data,
            statistics
        );
    }
}

void test_global_header_mutations(
    const std::filesystem::path& path,
    const std::vector<std::uint8_t>& seed,
    FuzzStatistics& statistics
) {
    require(
        seed.size() >= 24,
        "Seed lacks a complete global header"
    );

    auto data = seed;

    for (std::size_t index = 0;
         index < 24;
         ++index) {

        for (unsigned int bit = 0;
             bit < 8;
             ++bit) {

            const auto mask =
                static_cast<std::uint8_t>(
                    1U << bit
                );

            data[index] ^= mask;

            exercise_reader(
                path,
                data,
                statistics
            );

            data[index] ^= mask;
        }
    }
}

}

int main(int argc, char* argv[]) {
    if (argc != 2) {
        std::cerr
            << "Usage: pcap_fuzz_tests "
            << "<capture.pcap>\n";

        return 1;
    }

    try {
        TemporaryDirectory directory;

        const auto path =
            directory.path() / "input.pcap";

        const auto seed = read_file(argv[1]);

        require(
            seed.size() >= 24,
            "Invalid seed file"
        );

        FuzzStatistics statistics;

        exercise_reader(path, seed, statistics);

        require(
            statistics.completed_files == 1,
            "Original seed file did not complete"
        );

        test_random_files(path, statistics);
        test_mutated_files(path, seed, statistics);
        test_file_truncations(path, seed, statistics);

        test_global_header_mutations(
            path,
            seed,
            statistics
        );

        require(
            statistics.files_tested ==
                statistics.completed_files +
                statistics.rejected_files,
            "Inconsistent file statistics"
        );

        std::cout
            << "PCAP fuzz tests passed.\n"
            << "Files tested: "
            << statistics.files_tested << '\n'
            << "Records read: "
            << statistics.records_read << '\n'
            << "Rejected files: "
            << statistics.rejected_files << '\n'
            << "Completed files: "
            << statistics.completed_files << '\n';

        return 0;

    } catch (const std::exception& error) {
        std::cerr
            << "PCAP fuzz test failed: "
            << error.what() << '\n';

        return 1;
    }
}