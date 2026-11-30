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
SAMPLE_METRICS = {
    "Total packets": 7, "Captured bytes": 370, "Original bytes": 420,
    "Truncated captures": 1, "Parsed packets": 5, "Unparsed packets": 2,
    "Success rate (%)": 71.43, "Average captured size (B)": 52.86,
    "Ethernet": 6, "IPv4": 5, "TCP": 2, "UDP": 1, "ICMP": 2,
    "Insufficient capture": 1, "Unsupported EtherType": 1,
    "ICMP common header only": 0, "Invalid parse result": 0,
    "Invalid Ethernet": 0, "Invalid IPv4": 0, "Fragmented IPv4": 0,
    "Unsupported IP protocol": 0, "Invalid TCP": 0, "Invalid UDP": 0,
    "Invalid ICMP": 0,
}


class CLIIntegrationTests(unittest.TestCase):
    def setUp(self):
        directory = tempfile.TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        self.directory = Path(directory.name)

    def invoke(self, *args, code=0, stderr=""):
        result = subprocess.run([executable, *args], cwd=self.directory,
                                text=True, capture_output=True, timeout=30)
        self.assertEqual(result.returncode, code, result.stderr)
        self.assertEqual(result.stderr.strip(), stderr)
        return result.stdout

    def check_metrics(self, output, expected):
        self.assertIn("Capture statistics:", output)
        statistics = output.split("Capture statistics:", 1)[1]
        values = re.findall(r"^  ([^:\n]+):[ \t]+([\d.]+)$", statistics, re.MULTILINE)
        self.assertEqual({label: float(value) for label, value in values}, expected)

    def test_help(self):
        for option in ("--help", "-h"):
            output = self.invoke(option)
            self.assertIn("Usage:", output)
            self.assertIn("<capture.pcap>", output)

    def test_version(self):
        self.assertEqual(self.invoke("--version"), f"Network Security Analyzer v{version}\n")

    def test_arguments(self):
        for args in ([], ["first", "second"]):
            self.assertIn("Usage:", self.invoke(*args, code=1))
        self.assertIn("Usage:", self.invoke("--unknown", code=1, stderr="Unknown option: --unknown"))

    def test_missing_file(self):
        self.assertEqual(self.invoke("missing.pcap", code=1, stderr="Error: Cannot open capture file"), "")

    def test_empty_capture(self):
        capture = self.directory / "empty.pcap"
        capture.write_bytes(struct.pack("<IHHIIII", 0xA1B2C3D4, 2, 4, 0, 0, 65535, 1))
        output = self.invoke(capture)
        self.check_metrics(output, dict.fromkeys(SAMPLE_METRICS, 0))
        self.assertIn("Analysis completed successfully.", output)

    def test_malformed_capture(self):
        capture = self.directory / "invalid.pcap"
        for contents in (b"", bytes(24)):
            capture.write_bytes(contents)
            self.assertEqual(self.invoke(capture, code=1, stderr="Error: Invalid PCAP global header"), "")

    def test_partial_analysis(self):
        capture = self.directory / "partial.pcap"
        for suffix, reason in [(b"\x01", "Invalid packet record header"),
                               (struct.pack("<IIII", 0, 0, 4, 4) + b"x", "Truncated packet data")]:
            capture.write_bytes(SAMPLE.read_bytes() + suffix)
            output = self.invoke(capture, code=1, stderr=f"Capture read error after 7 packets: {reason}")
            self.assertIn("Partial analysis results:", output)
            self.assertNotIn("Analysis completed successfully.", output)
            self.check_metrics(output, SAMPLE_METRICS)

    def test_sample(self):
        output = self.invoke(SAMPLE)
        self.check_metrics(output, SAMPLE_METRICS)
        self.assertIn("Analysis completed successfully.", output)

    def test_sample_generator(self):
        scripts = self.directory / "scripts"
        scripts.mkdir()
        generator = shutil.copy(ROOT / "scripts" / "generate_sample_pcap.py", scripts)
        subprocess.run([sys.executable, generator], cwd=self.directory, check=True, timeout=30)
        self.assertEqual((self.directory / "samples" / SAMPLE.name).read_bytes(), SAMPLE.read_bytes())


if __name__ == "__main__":
    executable, version = sys.argv[1:]
    unittest.main(argv=[sys.argv[0]])
