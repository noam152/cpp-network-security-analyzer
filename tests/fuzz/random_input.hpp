#pragma once

#include <cstddef>
#include <cstdint>
#include <random>
#include <stdexcept>
#include <vector>

namespace fuzz {

class RandomInput {
public:
    explicit RandomInput(std::uint64_t seed)
        : engine_(seed) {
    }

    [[nodiscard]] std::size_t random_size(
        std::size_t minimum,
        std::size_t maximum
    ) {
        if (minimum > maximum) {
            throw std::invalid_argument(
                "Invalid size range"
            );
        }

        std::uniform_int_distribution<std::size_t>
            distribution(minimum, maximum);

        return distribution(engine_);
    }

    [[nodiscard]] std::uint8_t random_byte() {
        return static_cast<std::uint8_t>(
            random_size(0, 255)
        );
    }

    [[nodiscard]] std::vector<std::uint8_t> bytes(
        std::size_t size
    ) {
        std::vector<std::uint8_t> result(size);

        for (auto& byte : result) {
            byte = random_byte();
        }

        return result;
    }

    [[nodiscard]] std::vector<std::uint8_t> buffer(
        std::size_t minimum,
        std::size_t maximum
    ) {
        return bytes(
            random_size(minimum, maximum)
        );
    }

    void mutate(
        std::vector<std::uint8_t>& data,
        std::size_t mutations
    ) {
        if (data.empty()) {
            return;
        }

        for (std::size_t i = 0; i < mutations; ++i) {
            const auto index =
                random_size(0, data.size() - 1);

            const auto bit =
                random_size(0, 7);

            data[index] ^= static_cast<std::uint8_t>(
                1U << bit
            );
        }
    }

private:
    std::mt19937_64 engine_;
};

}