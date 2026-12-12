"""S1 setup failures must stay distinct from mismatching captures."""

from pathlib import Path
import subprocess
import sys
import tempfile
import unittest

REPLAY = Path(__file__).resolve().parents[1] / "replay.py"


class VerifySetupTest(unittest.TestCase):
    def test_missing_checkout_exits_as_setup_error(self):
        with tempfile.TemporaryDirectory() as directory:
            missing = Path(directory) / "missing"
            args = [sys.executable, str(REPLAY), "verify", "--step", "S1"]
            for option in ("reference", "out", "jdk", "native", "m2"):
                args.extend((f"--{option}", str(missing)))
            result = subprocess.run(args, text=True, capture_output=True, check=False)
        self.assertEqual(result.returncode, 2)
        self.assertIn("Invalid verification input", result.stderr)
