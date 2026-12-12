"""Positive and negative controls for the observation comparator."""

from copy import deepcopy
import json
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest

REPLAY = Path(__file__).resolve().parents[1] / "replay.py"


class ReplayTest(unittest.TestCase):
    def setUp(self):
        directory = tempfile.TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        self.expected = Path(directory.name) / "expected.jsonl"
        self.actual = Path(directory.name) / "actual.jsonl"
        self.capture = {
            "case": "synthetic-control",
            "side": "java",
            "input": {"target": "/x?a=1&a=2"},
            "generation": {"config": 1},
            "trace": {"ranked": ["first", "second"]},
            "wire": {"status": 302, "headers": [["Example", "x"], ["Example", "y"]]},
            "observed": {"id": "first"},
        }
        self.write_capture(self.expected, self.capture)

    @staticmethod
    def write_capture(path, capture):
        path.write_text(json.dumps(capture) + "\n", encoding="utf-8")

    def compare(self):
        return subprocess.run(
            [sys.executable, str(REPLAY), "compare", str(self.expected), str(self.actual)],
            text=True,
            capture_output=True,
            check=False,
        )

    def test_equal_observations_match_across_provenance(self):
        capture = deepcopy(self.capture)
        capture["side"] = "rust"
        self.write_capture(self.actual, capture)
        result = self.compare()
        self.assertEqual(result.returncode, 0)
        self.assertIn("Matched 1 recorded case(s)", result.stdout)

    def test_mutated_id_returns_mismatch_with_the_field(self):
        capture = deepcopy(self.capture)
        capture["observed"]["id"] = "second"
        self.write_capture(self.actual, capture)
        result = self.compare()
        self.assertEqual(result.returncode, 1)
        self.assertIn('observed["id"]', result.stderr)

    def test_repeated_headers_preserve_order(self):
        capture = deepcopy(self.capture)
        capture["wire"]["headers"].reverse()
        self.write_capture(self.actual, capture)
        result = self.compare()
        self.assertEqual(result.returncode, 1)
        self.assertIn('wire["headers"][0][1]', result.stderr)

    def test_missing_file_is_an_input_error(self):
        result = self.compare()
        self.assertEqual(result.returncode, 2)
        self.assertIn("Invalid comparison input", result.stderr)

    def test_missing_trace_is_an_input_error(self):
        capture = deepcopy(self.capture)
        del capture["trace"]
        self.write_capture(self.actual, capture)
        result = self.compare()
        self.assertEqual(result.returncode, 2)
        self.assertIn("expected a nonempty object for trace", result.stderr)


if __name__ == "__main__":
    unittest.main()
