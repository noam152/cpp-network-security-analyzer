import itertools
import struct
import subprocess
import sys
import tempfile
import unittest

from pathlib import Path


EXECUTABLE = Path(sys.argv[1]).resolve()
SAMPLE = Path(sys.argv[2]).resolve()
SECURITY_SAMPLE = Path(sys.argv[3]).resolve()

sys.argv = [sys.argv[0]]

CONFIGURATIONS = (
    (2, 1, 1),
    (2, 1, 2),
    (4, 2, 8),
    (4, 32, 64),
    (8, 4, 16),
)


def run_analyzer(*arguments):
    return subprocess.run(
        [str(EXECUTABLE), *map(str, arguments)],
        capture_output=True,
        text=True,
        timeout=30,
        check=False,
    )


def run_parallel(path, configuration):
    threads, queue_capacity, max_in_flight = (
        configuration
    )

    return run_analyzer(
        "--threads",
        threads,
        "--queue-capacity",
        queue_capacity,
        "--max-in-flight",
        max_in_flight,
        path,
    )


class ParallelCLITests(unittest.TestCase):

    def assert_same_result(self, expected, actual):
        self.assertEqual(
            expected.returncode,
            actual.returncode,
        )

        self.assertEqual(
            expected.stdout,
            actual.stdout,
        )

        self.assertEqual(
            expected.stderr,
            actual.stderr,
        )

    def assert_equivalent(self, path, expected_code):
        sequential = run_analyzer(path)

        self.assertEqual(
            sequential.returncode,
            expected_code,
            sequential.stderr,
        )

        for configuration in CONFIGURATIONS:
            with self.subTest(
                configuration=configuration
            ):
                parallel = run_parallel(
                    path,
                    configuration,
                )

                self.assert_same_result(
                    sequential,
                    parallel,
                )

    def test_sample_equivalence(self):
        self.assert_equivalent(SAMPLE, 0)

    def test_security_sample_equivalence(self):
        self.assert_equivalent(SECURITY_SAMPLE, 0)

    def test_explicit_single_thread(self):
        baseline = run_analyzer(SAMPLE)

        explicit = run_analyzer(
            "--threads",
            "1",
            SAMPLE,
        )

        self.assertEqual(baseline.returncode, 0)

        self.assert_same_result(
            baseline,
            explicit,
        )

    def test_options_after_filename(self):
        baseline = run_analyzer(SAMPLE)

        parallel = run_analyzer(
            SAMPLE,
            "--threads",
            "4",
            "--queue-capacity",
            "2",
            "--max-in-flight",
            "8",
        )

        self.assertEqual(baseline.returncode, 0)

        self.assert_same_result(
            baseline,
            parallel,
        )

    def test_empty_capture(self):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "empty.pcap"

            path.write_bytes(
                SAMPLE.read_bytes()[:24]
            )

            self.assert_equivalent(path, 0)

    def test_truncated_packet_data(self):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "truncated.pcap"

            path.write_bytes(
                SECURITY_SAMPLE.read_bytes()[:-1]
            )

            sequential = run_analyzer(path)

            self.assertNotEqual(
                sequential.returncode,
                0,
            )

            self.assertIn(
                "Partial analysis results:",
                sequential.stdout,
            )

            self.assertIn(
                "Capture read error after 239 packets:",
                sequential.stderr,
            )

            for configuration in CONFIGURATIONS:
                with self.subTest(
                    configuration=configuration
                ):
                    self.assert_same_result(
                        sequential,
                        run_parallel(
                            path,
                            configuration,
                        ),
                    )

    def test_truncated_record_header(self):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "record.pcap"

            path.write_bytes(
                SAMPLE.read_bytes() + b"\x00" * 8
            )

            self.assert_equivalent(path, 1)

    def test_invalid_global_header(self):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "invalid.pcap"

            path.write_bytes(b"\x00" * 24)

            self.assert_equivalent(path, 1)

    def test_missing_capture(self):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "missing.pcap"

            self.assert_equivalent(path, 1)

    def test_out_of_order_timestamp(self):
        data = bytearray(SECURITY_SAMPLE.read_bytes())

        magic = bytes(data[:4])

        orders = {
            b"\xd4\xc3\xb2\xa1": "<",
            b"\xa1\xb2\xc3\xd4": ">",
            b"\x4d\x3c\xb2\xa1": "<",
            b"\xa1\xb2\x3c\x4d": ">",
        }

        order = orders[magic]

        first_record = 24

        first_timestamp = struct.unpack_from(
            f"{order}I",
            data,
            first_record,
        )[0]

        captured_length = struct.unpack_from(
            f"{order}I",
            data,
            first_record + 8,
        )[0]

        second_record = (
            first_record + 16 + captured_length
        )

        self.assertGreater(first_timestamp, 0)

        struct.pack_into(
            f"{order}I",
            data,
            second_record,
            first_timestamp - 1,
        )

        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "unordered.pcap"

            path.write_bytes(data)

            self.assert_equivalent(path, 0)

    def test_invalid_numeric_options(self):
        options = (
            "--threads",
            "--queue-capacity",
            "--max-in-flight",
        )

        values = (
            "0",
            "-1",
            "abc",
            "1.5",
            "+2",
            "",
            "2x",
            "999999999999999999999999",
        )

        for option, value in itertools.product(
            options,
            values,
        ):
            with self.subTest(
                option=option,
                value=value,
            ):
                result = run_analyzer(
                    option,
                    value,
                    SAMPLE,
                )

                self.assertNotEqual(
                    result.returncode,
                    0,
                )

                self.assertIn(
                    "Invalid value for",
                    result.stderr,
                )

    def test_numeric_upper_limits(self):
        cases = (
            ("--threads", "65"),
            ("--queue-capacity", "1025"),
            ("--max-in-flight", "1025"),
        )

        for option, value in cases:
            with self.subTest(option=option):
                result = run_analyzer(
                    option,
                    value,
                    SAMPLE,
                )

                self.assertNotEqual(
                    result.returncode,
                    0,
                )

    def test_duplicate_options(self):
        options = (
            "--threads",
            "--queue-capacity",
            "--max-in-flight",
        )

        for option in options:
            with self.subTest(option=option):
                result = run_analyzer(
                    option,
                    "2",
                    option,
                    "4",
                    SAMPLE,
                )

                self.assertNotEqual(
                    result.returncode,
                    0,
                )

                self.assertIn(
                    "Duplicate",
                    result.stderr,
                )

    def test_missing_option_values(self):
        options = (
            "--threads",
            "--queue-capacity",
            "--max-in-flight",
        )

        for option in options:
            with self.subTest(option=option):
                result = run_analyzer(option)

                self.assertNotEqual(
                    result.returncode,
                    0,
                )

                self.assertIn(
                    "Missing value",
                    result.stderr,
                )

    def test_multiple_capture_files(self):
        result = run_analyzer(
            SAMPLE,
            SECURITY_SAMPLE,
        )

        self.assertNotEqual(result.returncode, 0)

        self.assertIn(
            "Multiple capture files",
            result.stderr,
        )

    def test_repeated_parallel_output(self):
        baseline = run_analyzer(SECURITY_SAMPLE)

        self.assertEqual(baseline.returncode, 0)

        for iteration in range(10):
            with self.subTest(iteration=iteration):
                result = run_parallel(
                    SECURITY_SAMPLE,
                    (4, 2, 8),
                )

                self.assert_same_result(
                    baseline,
                    result,
                )


if __name__ == "__main__":
    unittest.main(verbosity=2)