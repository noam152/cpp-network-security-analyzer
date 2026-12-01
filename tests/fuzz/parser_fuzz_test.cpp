#include "random_input.hpp"

#include "network/packet.hpp"

#include <cstddef>
#include <cstdint>
#include <exception>
#include <iostream>
#include <limits>
#include <span>
#include <stdexcept>
#include <variant>
#include <vector>

namespace {

constexpr std::uint64_t SEED = 0x5EC01234ULL;

constexpr std::size_t RANDOM_ITERATIONS = 50'000;
constexpr std::size_t METADATA_ITERATIONS = 25'000;
constexpr std::size_t MAX_INPUT_SIZE = 1'518;

class ParserTestContext {
public:
    [[nodiscard]] network::ParsedPacket parse(
        std::span<const std::uint8_t> data
    ) {
        ++invocations_;

        return network::parse_packet(data);
    }

    [[nodiscard]] network::ParsedPacket parse(
        std::span<const std::uint8_t> data,
        std::uint32_t original_length
    ) {
        ++invocations_;

        return network::parse_packet(
            data,
            original_length
        );
    }

    [[nodiscard]] std::uint64_t invocations()
        const noexcept {
        return invocations_;
    }

private:
    std::uint64_t invocations_ = 0;
};

void require(bool condition, const char* message) {
    if (!condition) {
        throw std::runtime_error(message);
    }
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
        "Successful parse without Ethernet header"
    );

    require(
        parsed.ipv4.has_value(),
        "Successful parse without IPv4 header"
    );

    require(
        !std::holds_alternative<std::monostate>(
            parsed.transport
        ),
        "Successful parse without transport header"
    );

    switch (parsed.ipv4->protocol) {
        case 1:
            require(
                std::holds_alternative<network::ICMPHeader>(
                    parsed.transport
                ),
                "IPv4 protocol does not match ICMP header"
            );
            break;

        case 6:
            require(
                std::holds_alternative<network::TCPHeader>(
                    parsed.transport
                ),
                "IPv4 protocol does not match TCP header"
            );
            break;

        case 17:
            require(
                std::holds_alternative<network::UDPHeader>(
                    parsed.transport
                ),
                "IPv4 protocol does not match UDP header"
            );
            break;

        default:
            throw std::runtime_error(
                "Unsupported protocol marked successful"
            );
    }
}

void test_empty_input(ParserTestContext& context) {
    const std::vector<std::uint8_t> data;

    const auto parsed = context.parse(data);

    validate_result(parsed);

    require(
        !parsed.is_valid(),
        "Empty packet was accepted"
    );
}

void test_all_short_lengths(
    ParserTestContext& context
) {
    fuzz::RandomInput random(SEED);

    for (std::size_t length = 0;
         length <= 128;
         ++length) {

        for (std::size_t i = 0; i < 100; ++i) {
            const auto data = random.bytes(length);

            validate_result(context.parse(data));
        }
    }
}

void test_random_packets(
    ParserTestContext& context
) {
    fuzz::RandomInput random(SEED + 1);

    for (std::size_t i = 0;
         i < RANDOM_ITERATIONS;
         ++i) {

        const auto data = random.buffer(
            0,
            MAX_INPUT_SIZE
        );

        validate_result(context.parse(data));
    }
}

void test_capture_metadata(
    ParserTestContext& context
) {
    fuzz::RandomInput random(SEED + 2);

    for (std::size_t i = 0;
         i < METADATA_ITERATIONS;
         ++i) {

        const auto data = random.buffer(
            0,
            MAX_INPUT_SIZE
        );

        const auto original_length =
            random.random_size(
                data.size(),
                data.size() + 2'048
            );

        validate_result(
            context.parse(
                data,
                static_cast<std::uint32_t>(
                    original_length
                )
            )
        );
    }
}

void test_inconsistent_metadata(
    ParserTestContext& context
) {
    fuzz::RandomInput random(SEED + 3);

    for (std::size_t i = 0; i < 5'000; ++i) {
        const auto data =
            random.buffer(1, MAX_INPUT_SIZE);

        const auto original_length =
            random.random_size(
                0,
                data.size() - 1
            );

        const auto parsed = context.parse(
            data,
            static_cast<std::uint32_t>(
                original_length
            )
        );

        validate_result(parsed);

        require(
            !parsed.is_valid(),
            "Inconsistent capture metadata accepted"
        );
    }
}

void test_extreme_original_length(
    ParserTestContext& context
) {
    fuzz::RandomInput random(SEED + 4);

    for (std::size_t i = 0; i < 1'000; ++i) {
        const auto data =
            random.buffer(0, MAX_INPUT_SIZE);

        validate_result(
            context.parse(
                data,
                std::numeric_limits<
                    std::uint32_t
                >::max()
            )
        );
    }
}

void test_parser_determinism(
    ParserTestContext& context
) {
    fuzz::RandomInput random(SEED + 5);

    for (std::size_t i = 0; i < 5'000; ++i) {
        const auto data =
            random.buffer(0, MAX_INPUT_SIZE);

        const auto first = context.parse(data);
        const auto second = context.parse(data);

        validate_result(first);
        validate_result(second);

        require(
            first.status() == second.status(),
            "Non-deterministic parse status"
        );

        require(
            first.is_valid() == second.is_valid(),
            "Non-deterministic parse validity"
        );

        require(
            first.transport.index() ==
                second.transport.index(),
            "Non-deterministic transport type"
        );
    }
}

}

int main() {
    try {
        ParserTestContext context;

        test_empty_input(context);
        test_all_short_lengths(context);
        test_random_packets(context);
        test_capture_metadata(context);
        test_inconsistent_metadata(context);
        test_extreme_original_length(context);
        test_parser_determinism(context);

        std::cout
            << "Parser fuzz tests passed.\n"
            << "Parse invocations: "
            << context.invocations() << '\n';

        return 0;

    } catch (const std::exception& error) {
        std::cerr
            << "Parser fuzz test failed: "
            << error.what() << '\n';

        return 1;
    }
}