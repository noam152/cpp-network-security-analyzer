import argparse
import csv
import hashlib
import os
import platform
import re
import statistics
import subprocess
import time
from pathlib import Path


DEFAULT_THREADS = (1, 2, 4, 8)

MEBIBYTE = 1024 * 1024


def run_analyzer(
    executable,
    capture,
    threads,
    queue_capacity,
    max_in_flight,
):
    command = [
        str(executable),
        "--threads",
        str(threads),
        "--queue-capacity",
        str(queue_capacity),
        "--max-in-flight",
        str(max_in_flight),
        str(capture),
    ]

    start = time.perf_counter()

    result = subprocess.run(
        command,
        capture_output=True,
        timeout=180,
        check=False,
    )

    elapsed = time.perf_counter() - start

    if result.returncode != 0:
        raise RuntimeError(
            result.stderr.decode(
                errors="replace"
            )
        )

    if elapsed <= 0:
        raise RuntimeError(
            "Invalid execution time"
        )

    return elapsed, result.stdout, result.stderr


def extract_metric(output, name):
    pattern = (
        rb"^\s*"
        + re.escape(name.encode())
        + rb":\s+(\d+)\s*$"
    )

    matches = re.findall(
        pattern,
        output,
        re.MULTILINE,
    )

    if len(matches) != 1:
        raise ValueError(
            f"Expected exactly one metric: {name}"
        )

    return int(matches[0])


def output_digest(stdout, stderr):
    digest = hashlib.sha256()

    digest.update(
        len(stdout).to_bytes(8, "big")
    )

    digest.update(stdout)
    digest.update(stderr)

    return digest.hexdigest()


def write_csv(path, rows):
    if not rows:
        raise ValueError("No benchmark results")

    with path.open(
        "w",
        newline="",
        encoding="utf-8",
    ) as file:
        writer = csv.DictWriter(
            file,
            fieldnames=list(rows[0]),
        )

        writer.writeheader()
        writer.writerows(rows)


def benchmark(args):
    executable = args.executable.resolve()
    capture = args.capture.resolve()

    if not executable.is_file():
        raise FileNotFoundError(executable)

    if not capture.is_file():
        raise FileNotFoundError(capture)

    args.output.mkdir(
        parents=True,
        exist_ok=True,
    )

    threads = tuple(args.threads)

    samples = {
        count: []
        for count in threads
    }

    raw_results = []

    print("Network Security Analyzer Benchmark")
    print("=" * 35)
    print(f"Platform: {platform.platform()}")
    print(f"Logical CPUs: {os.cpu_count()}")

    if hasattr(os, "sched_getaffinity"):
        print(
            "Available CPUs: "
            f"{len(os.sched_getaffinity(0))}"
        )

    print(f"Executable: {executable}")
    print(f"Capture: {capture}")
    print(f"Capture size: {capture.stat().st_size:,}")
    print(f"Thread configurations: {threads}")
    print(f"Repetitions: {args.repetitions}")
    print(f"Queue capacity: {args.queue_capacity}")
    print(f"Max in-flight: {args.max_in_flight}")

    print("\nEstablishing sequential baseline...")

    _, stdout, stderr = run_analyzer(
        executable,
        capture,
        1,
        args.queue_capacity,
        args.max_in_flight,
    )

    baseline_digest = output_digest(
        stdout,
        stderr,
    )

    packet_count = extract_metric(
        stdout,
        "Total packets",
    )

    captured_bytes = extract_metric(
        stdout,
        "Captured bytes",
    )

    if packet_count == 0:
        raise ValueError("Empty benchmark capture")

    print(f"Packets: {packet_count:,}")
    print(f"Captured bytes: {captured_bytes:,}")
    print(f"Baseline SHA-256: {baseline_digest}")

    print("\nWarm-up runs:")

    for count in threads:
        elapsed, stdout, stderr = run_analyzer(
            executable,
            capture,
            count,
            args.queue_capacity,
            args.max_in_flight,
        )

        if output_digest(stdout, stderr) != baseline_digest:
            raise RuntimeError(
                f"Output mismatch with {count} threads"
            )

        print(
            f"  Threads={count}: "
            f"{elapsed:.6f} seconds"
        )

    print("\nMeasured runs:")

    for repetition in range(args.repetitions):
        offset = repetition % len(threads)

        order = (
            threads[offset:]
            + threads[:offset]
        )

        for count in order:
            elapsed, stdout, stderr = run_analyzer(
                executable,
                capture,
                count,
                args.queue_capacity,
                args.max_in_flight,
            )

            digest = output_digest(
                stdout,
                stderr,
            )

            if digest != baseline_digest:
                raise RuntimeError(
                    f"Output mismatch with {count} threads"
                )

            samples[count].append(elapsed)

            raw_results.append({
                "threads": count,
                "repetition": repetition + 1,
                "seconds": round(elapsed, 9),
                "packets": packet_count,
                "packets_per_second": round(
                    packet_count / elapsed,
                    2,
                ),
                "captured_mib_per_second": round(
                    captured_bytes / MEBIBYTE / elapsed,
                    4,
                ),
                "output_sha256": digest,
            })

            print(
                f"  Run={repetition + 1} "
                f"Threads={count} "
                f"Time={elapsed:.6f}s "
                f"Packets/s={packet_count / elapsed:,.0f}"
            )

    baseline_median = statistics.median(
        samples[1]
    )

    summary = []

    print("\nBenchmark summary")
    print("-" * 78)

    print(
        f"{'Threads':>8}"
        f"{'Median(s)':>13}"
        f"{'Packets/s':>16}"
        f"{'MiB/s':>12}"
        f"{'Speedup':>12}"
        f"{'Eff.(%)':>12}"
    )

    for count in threads:
        values = samples[count]

        median = statistics.median(values)

        mean = statistics.mean(values)

        deviation = statistics.pstdev(values)

        throughput = packet_count / median

        data_throughput = (
            captured_bytes / MEBIBYTE / median
        )

        speedup = baseline_median / median

        efficiency = speedup / count * 100

        summary.append({
            "threads": count,
            "repetitions": len(values),
            "packets": packet_count,
            "minimum_seconds": round(min(values), 9),
            "maximum_seconds": round(max(values), 9),
            "mean_seconds": round(mean, 9),
            "median_seconds": round(median, 9),
            "stddev_seconds": round(deviation, 9),
            "packets_per_second": round(throughput, 2),
            "captured_mib_per_second": round(
                data_throughput,
                4,
            ),
            "speedup": round(speedup, 6),
            "parallel_efficiency_percent": round(
                efficiency,
                4,
            ),
        })

        print(
            f"{count:>8}"
            f"{median:>13.6f}"
            f"{throughput:>16,.0f}"
            f"{data_throughput:>12.2f}"
            f"{speedup:>12.3f}"
            f"{efficiency:>12.2f}"
        )

    write_csv(
        args.output / "raw_results.csv",
        raw_results,
    )

    write_csv(
        args.output / "summary.csv",
        summary,
    )

    best = min(
        summary,
        key=lambda row: row["median_seconds"],
    )

    print("-" * 78)
    print(f"Fastest configuration: {best['threads']}")
    print(f"Best speedup: {best['speedup']:.3f}x")
    print("All analyzer outputs matched.")
    print(f"Results directory: {args.output}")


def main():
    parser = argparse.ArgumentParser()

    parser.add_argument(
        "executable",
        type=Path,
    )

    parser.add_argument(
        "capture",
        type=Path,
    )

    parser.add_argument(
        "--output",
        type=Path,
        required=True,
    )

    parser.add_argument(
        "--threads",
        type=int,
        nargs="+",
        default=list(DEFAULT_THREADS),
    )

    parser.add_argument(
        "--repetitions",
        type=int,
        default=5,
    )

    parser.add_argument(
        "--queue-capacity",
        type=int,
        default=32,
    )

    parser.add_argument(
        "--max-in-flight",
        type=int,
        default=64,
    )

    args = parser.parse_args()

    if 1 not in args.threads:
        parser.error(
            "Thread configurations must include 1"
        )

    if len(set(args.threads)) != len(args.threads):
        parser.error(
            "Duplicate thread configurations"
        )

    if any(
        count < 1 or count > 64
        for count in args.threads
    ):
        parser.error(
            "Thread count must be between 1 and 64"
        )

    if not 1 <= args.repetitions <= 30:
        parser.error(
            "Repetitions must be between 1 and 30"
        )

    if not 1 <= args.queue_capacity <= 1024:
        parser.error(
            "Invalid queue capacity"
        )

    if not 1 <= args.max_in_flight <= 1024:
        parser.error(
            "Invalid in-flight limit"
        )

    benchmark(args)


if __name__ == "__main__":
    main()