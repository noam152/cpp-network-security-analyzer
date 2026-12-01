import re
import shutil
import struct
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path


ROOT = Path(__file__).resolve().parents[1]

SAMPLE = ROOT / "samples" / "sample_traffic.pcap"
SECURITY_SAMPLE = ROOT / "samples" / "security_traffic.pcap"

SAMPLE_METRICS = {
    "Total packets": 7,
    "Captured bytes": 370,
    "Original bytes": 420,
    "Truncated captures": 1,
    "Parsed packets": 5,
    "Unparsed packets": 2,
    "Success rate (%)": 71.43,
    "Average captured size (B)": 52.86,
    "Ethernet": 6,
    "IPv4": 5,
    "TCP": 2,
    "UDP": 1,
    "ICMP": 2,
    "Insufficient capture": 1,
    "Unsupported EtherType": 1,
    "ICMP common header only": 0,
    "Invalid parse result": 0,
    "Invalid Ethernet": 0,
    "Invalid IPv4": 0,
    "Fragmented IPv4": 0,
    "Unsupported IP protocol": 0,
    "Invalid TCP": 0,
    "Invalid UDP": 0,
    "Invalid ICMP": 0,
}

SECURITY_SAMPLE_METRICS = {
    **dict.fromkeys(SAMPLE_METRICS, 0),
    "Total packets": 240,
    "Captured bytes": 14400,
    "Original bytes": 14400,
    "Parsed packets": 220,
    "Unparsed packets": 20,
    "Success rate (%)": 91.67,
    "Average captured size (B)": 60,
    "Ethernet": 240,
    "IPv4": 220,
    "TCP": 120,
    "ICMP": 100,
    "Invalid IPv4": 20,
}

SECURITY_METRICS = {
    "Processed packets": 0,
    "Invalid timestamps": 0,
    "Out-of-order packets": 0,
    "Generated alerts": 0,
    "State limit drops": 0,
    "Event limit drops": 0,
    "Tracked states": 0,
    "Tracked events": 0,
}

NORMAL_SECURITY_METRICS = {
    **SECURITY_METRICS,
    "Processed packets": 7,
    "Tracked states": 3,
    "Tracked events": 3,
}

EXPECTED_SECURITY_METRICS = {
    **SECURITY_METRICS,
    "Processed packets": 240,
    "Generated alerts": 4,
    "Tracked states": 3,
    "Tracked events": 320,
}

EXPECTED_ALERTS = [
    (
        "MEDIUM",
        "Potential port scan",
        "100019000000",
        "192.0.2.1",
        "192.0.2.10",
        "20",
        "20",
    ),
    (
        "HIGH",
        "Potential SYN flood",
        "120099000000",
        "N/A",
        "192.0.2.10",
        "100",
        "100",
    ),
    (
        "HIGH",
        "Potential ICMP flood",
        "140099000000",
        "N/A",
        "192.0.2.10",
        "100",
        "100",
    ),
    (
        "MEDIUM",
        "Malformed traffic",
        "160019000000",
        "N/A",
        "N/A",
        "20",
        "20",
    ),
]


class CLIIntegrationTests(unittest.TestCase):
    def setUp(self):
        self.maxDiff = None

        directory = tempfile.TemporaryDirectory()

        self.addCleanup(directory.cleanup)

        self.directory = Path(directory.name)

    def invoke(self, *args, code=0, stderr=""):
        result = subprocess.run(
            [executable, *args],
            cwd=self.directory,
            text=True,
            capture_output=True,
            timeout=30,
        )

        self.assertEqual(
            result.returncode,
            code,
            result.stderr,
        )

        self.assertEqual(
            result.stderr.strip(),
            stderr,
        )

        return result.stdout

    def parse_metrics(self, section):
        values = re.findall(
            r"^  ([^:\n]+):[ \t]+(\d+(?:\.\d+)?)$",
            section,
            re.MULTILINE,
        )

        metrics = {}

        for label, value in values:
            self.assertNotIn(label, metrics)

            metrics[label] = (
                float(value)
                if "." in value
                else int(value)
            )

        return metrics

    def check_metrics(self, output, expected):
        self.assertEqual(
            output.count("Capture statistics:"),
            1,
        )

        self.assertEqual(
            output.count("Security Analysis\n"),
            1,
        )

        statistics = output.split(
            "Capture statistics:",
            1,
        )[1].split(
            "Security Analysis\n",
            1,
        )[0]

        self.assertEqual(
            self.parse_metrics(statistics),
            expected,
        )

    def check_security_metrics(self, output, expected):
        self.assertEqual(
            output.count("Security Analysis\n"),
            1,
        )

        statistics = output.split(
            "Security Analysis\n",
            1,
        )[1]

        self.assertEqual(
            self.parse_metrics(statistics),
            expected,
        )

    def check_alerts(self, output, expected):
        pattern = (
            r"^\[SECURITY\]\[([A-Z]+)\] ([^\n]+)\n"
            r"  Timestamp \(ns\): (\d+)\n"
            r"  Source: ([^\n]+)\n"
            r"  Destination: ([^\n]+)\n"
            r"  Observed count: (\d+)\n"
            r"  Threshold: (\d+)\n"
        )

        alerts = re.findall(
            pattern,
            output,
            re.MULTILINE,
        )

        self.assertEqual(alerts, expected)

        self.assertEqual(
            output.count("[SECURITY]"),
            len(expected),
        )

    def test_help(self):
        for option in ("--help", "-h"):
            output = self.invoke(option)

            self.assertIn("Usage:", output)
            self.assertIn("<capture.pcap>", output)

    def test_version(self):
        self.assertEqual(
            self.invoke("--version"),
            f"Network Security Analyzer v{version}\n",
        )

    def test_arguments(self):
        self.assertIn(
            "Usage:",
            self.invoke(code=1),
        )

        self.assertIn(
            "Usage:",
            self.invoke(
                "first",
                "second",
                code=1,
                stderr="Multiple capture files specified",
            ),
        )

        self.assertIn(
            "Usage:",
            self.invoke(
                "--unknown",
                code=1,
                stderr="Unknown option: --unknown",
            ),
        )

    def test_missing_file(self):
        self.assertEqual(
            self.invoke(
                "missing.pcap",
                code=1,
                stderr="Error: Cannot open capture file",
            ),
            "",
        )

    def test_empty_capture(self):
        capture = self.directory / "empty.pcap"

        capture.write_bytes(
            struct.pack(
                "<IHHIIII",
                0xA1B2C3D4,
                2,
                4,
                0,
                0,
                65535,
                1,
            )
        )

        output = self.invoke(capture)

        self.check_metrics(
            output,
            dict.fromkeys(SAMPLE_METRICS, 0),
        )

        self.check_security_metrics(
            output,
            SECURITY_METRICS,
        )

        self.check_alerts(output, [])

        self.assertIn(
            "Analysis completed successfully.",
            output,
        )

    def test_malformed_capture(self):
        capture = self.directory / "invalid.pcap"

        for contents in (b"", bytes(24)):
            capture.write_bytes(contents)

            self.assertEqual(
                self.invoke(
                    capture,
                    code=1,
                    stderr="Error: Invalid PCAP global header",
                ),
                "",
            )

    def test_partial_analysis(self):
        capture = self.directory / "partial.pcap"

        cases = [
            (
                b"\x01",
                "Invalid packet record header",
            ),
            (
                struct.pack("<IIII", 0, 0, 4, 4) + b"x",
                "Truncated packet data",
            ),
        ]

        for suffix, reason in cases:
            capture.write_bytes(
                SAMPLE.read_bytes() + suffix
            )

            output = self.invoke(
                capture,
                code=1,
                stderr=(
                    "Capture read error after "
                    f"7 packets: {reason}"
                ),
            )

            self.assertIn(
                "Partial analysis results:",
                output,
            )

            self.assertNotIn(
                "Analysis completed successfully.",
                output,
            )

            self.check_metrics(
                output,
                SAMPLE_METRICS,
            )

            self.check_security_metrics(
                output,
                NORMAL_SECURITY_METRICS,
            )

            self.check_alerts(output, [])

    def test_sample(self):
        output = self.invoke(SAMPLE)

        self.check_metrics(
            output,
            SAMPLE_METRICS,
        )

        self.check_security_metrics(
            output,
            NORMAL_SECURITY_METRICS,
        )

        self.check_alerts(output, [])

        self.assertIn(
            "Analysis completed successfully.",
            output,
        )

        self.assertNotIn("Warning:", output)

    def test_sample_generator(self):
        scripts = self.directory / "scripts"

        scripts.mkdir()

        generator = shutil.copy(
            ROOT / "scripts" / "generate_sample_pcap.py",
            scripts,
        )

        subprocess.run(
            [sys.executable, generator],
            cwd=self.directory,
            check=True,
            timeout=30,
        )

        generated = (
            self.directory / "samples" / SAMPLE.name
        )

        self.assertEqual(
            generated.read_bytes(),
            SAMPLE.read_bytes(),
        )

    def test_security_sample(self):
        output = self.invoke(SECURITY_SAMPLE)

        self.check_metrics(
            output,
            SECURITY_SAMPLE_METRICS,
        )

        self.check_security_metrics(
            output,
            EXPECTED_SECURITY_METRICS,
        )

        self.check_alerts(
            output,
            EXPECTED_ALERTS,
        )

        self.assertIn(
            "Analysis completed successfully.",
            output,
        )

        self.assertNotIn("Warning:", output)

    def test_security_sample_generator(self):
        scripts = self.directory / "scripts"

        scripts.mkdir()

        generator = shutil.copy(
            ROOT / "scripts" / "generate_security_sample.py",
            scripts,
        )

        subprocess.run(
            [sys.executable, generator],
            cwd=self.directory,
            check=True,
            timeout=30,
        )

        generated = (
            self.directory
            / "samples"
            / SECURITY_SAMPLE.name
        )

        self.assertEqual(
            generated.read_bytes(),
            SECURITY_SAMPLE.read_bytes(),
        )

    def test_security_partial_analysis(self):
        capture = self.directory / "partial_security.pcap"

        capture.write_bytes(
            SECURITY_SAMPLE.read_bytes() + b"\x01"
        )

        output = self.invoke(
            capture,
            code=1,
            stderr=(
                "Capture read error after 240 packets: "
                "Invalid packet record header"
            ),
        )

        self.check_metrics(
            output,
            SECURITY_SAMPLE_METRICS,
        )

        self.check_security_metrics(
            output,
            EXPECTED_SECURITY_METRICS,
        )

        self.check_alerts(
            output,
            EXPECTED_ALERTS,
        )

        self.assertIn(
            "Partial analysis results:",
            output,
        )

        self.assertNotIn(
            "Analysis completed successfully.",
            output,
        )

    def test_out_of_order_timestamp(self):
        capture = self.directory / "out_of_order.pcap"

        contents = bytearray(
            SECURITY_SAMPLE.read_bytes()
        )

        first_record_offset = 24

        captured_length = struct.unpack_from(
            "<I",
            contents,
            first_record_offset + 8,
        )[0]

        second_record_offset = (
            first_record_offset
            + 16
            + captured_length
        )

        struct.pack_into(
            "<I",
            contents,
            second_record_offset,
            99,
        )

        capture.write_bytes(contents)

        output = self.invoke(capture)

        self.check_metrics(
            output,
            SECURITY_SAMPLE_METRICS,
        )

        expected_metrics = {
            **EXPECTED_SECURITY_METRICS,
            "Out-of-order packets": 1,
            "Generated alerts": 3,
        }

        self.check_security_metrics(
            output,
            expected_metrics,
        )

        self.check_alerts(
            output,
            EXPECTED_ALERTS[1:],
        )

        self.assertIn(
            "Warning: Some packets were excluded",
            output,
        )

        self.assertIn(
            "Analysis completed successfully.",
            output,
        )


if __name__ == "__main__":
    executable, version = sys.argv[1:]

    unittest.main(argv=[sys.argv[0]])