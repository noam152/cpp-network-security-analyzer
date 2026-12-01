#include "concurrency/parallel_processor.hpp"

#include <limits>
#include <stdexcept>
#include <utility>

namespace concurrency {

ParallelConfig ParallelProcessor::validate_config(
    ParallelConfig config
) {
    if (config.worker_count == 0) {
        throw std::invalid_argument(
            "Worker count must be positive"
        );
    }

    if (config.queue_capacity == 0) {
        throw std::invalid_argument(
            "Queue capacity must be positive"
        );
    }

    if (config.max_in_flight == 0) {
        throw std::invalid_argument(
            "Maximum in-flight packets must be positive"
        );
    }

    return config;
}

ParallelProcessor::ParallelProcessor(
    ParallelConfig config
)
    : config_(validate_config(config)),
      results_(config_.max_in_flight),
      pool_(
          config_.worker_count,
          config_.queue_capacity
      ) {}

void ParallelProcessor::submit(
    capture::PcapPacket packet
) {
    if (closed_ || failed_) {
        throw std::logic_error(
            "Parallel processor is unavailable"
        );
    }

    if (results_.full()) {
        throw std::logic_error(
            "Maximum in-flight packet count reached"
        );
    }

    const auto sequence = results_.next_sequence();

    if (sequence ==
        std::numeric_limits<SequenceNumber>::max()) {

        throw std::overflow_error(
            "Packet sequence exhausted"
        );
    }

    try {
        PacketTask task{
            sequence,
            std::move(packet)
        };

        auto future = pool_.submit(
            [task = std::move(task)]() mutable {
                return parse_task(std::move(task));
            }
        );

        results_.push(
            sequence,
            std::move(future)
        );

    } catch (...) {
        failed_ = true;

        close();

        throw;
    }
}

std::optional<PacketResult>
ParallelProcessor::take_next() {
    if (failed_) {
        throw std::logic_error(
            "Parallel processor has failed"
        );
    }

    try {
        return results_.pop();

    } catch (...) {
        failed_ = true;

        close();

        throw;
    }
}

void ParallelProcessor::close() {
    pool_.close();

    closed_ = true;
}

bool ParallelProcessor::can_submit()
    const noexcept {

    return !closed_ &&
           !failed_ &&
           !results_.full();
}

bool ParallelProcessor::empty()
    const noexcept {

    return results_.empty();
}

bool ParallelProcessor::is_closed()
    const noexcept {

    return closed_;
}

std::size_t ParallelProcessor::pending_count()
    const noexcept {

    return results_.size();
}

const ParallelConfig& ParallelProcessor::config()
    const noexcept {

    return config_;
}

}