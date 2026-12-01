#pragma once

#include "concurrency/ordered_results.hpp"
#include "concurrency/packet_task.hpp"
#include "concurrency/thread_pool.hpp"

#include <cstddef>
#include <optional>

namespace concurrency {

struct ParallelConfig {
    std::size_t worker_count = 4;
    std::size_t queue_capacity = 32;
    std::size_t max_in_flight = 64;
};

class ParallelProcessor {
public:
    explicit ParallelProcessor(
        ParallelConfig config = {}
    );

    ParallelProcessor(
        const ParallelProcessor&
    ) = delete;

    ParallelProcessor& operator=(
        const ParallelProcessor&
    ) = delete;

    ParallelProcessor(
        ParallelProcessor&&
    ) = delete;

    ParallelProcessor& operator=(
        ParallelProcessor&&
    ) = delete;

    void submit(capture::PcapPacket packet);

    [[nodiscard]] std::optional<PacketResult> take_next();

    void close();

    [[nodiscard]] bool can_submit() const noexcept;

    [[nodiscard]] bool empty() const noexcept;

    [[nodiscard]] bool is_closed() const noexcept;

    [[nodiscard]] std::size_t pending_count()
        const noexcept;

    [[nodiscard]] const ParallelConfig& config()
        const noexcept;

private:
    static ParallelConfig validate_config(
        ParallelConfig config
    );

    const ParallelConfig config_;

    OrderedResults results_;

    ThreadPool pool_;

    bool closed_ = false;
    bool failed_ = false;
};

}