"""Check the inputs to the Lean ISA replay without requiring Lean in the Ziren workspace."""
import hashlib
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest

HERE = Path(__file__).resolve().parent
# Reviewed outputs in ProjectZKM/ziren-formal at 088cc2f7, ZkmCoreMachine/Isa/check.py.
# Coordinate intentional vector or generator changes with the downstream Lean replay.
OUTPUTS = {
    "gen_lean.py": (770, "9acb90f5d623dbc638d2112f790e924061744cc909aa92c9b07a303fb90f4069"),
    "gen_decode.py": (2275, "ca4bc4891b577fe95c440f3228d7bd25e5d4ce6b3274320c16cbf73a9e4cb085"),
}


class LeanGenerators(unittest.TestCase):
    def test_full_replay_inputs(self):
        with tempfile.TemporaryDirectory() as tmp:
            for script, (count, digest) in OUTPUTS.items():
                with self.subTest(script=script):
                    output = Path(tmp) / f"{script}.lean"
                    subprocess.run([sys.executable, "-I", HERE / script, output], cwd=tmp,
                                   env=dict(os.environ, SPEC_LEAN_PER_INSTRUCTION="10"), check=True)
                    data = output.read_bytes()
                    self.assertEqual(data.count(b"\nexample : "), count)
                    self.assertEqual(hashlib.sha256(data).hexdigest(), digest)

    def test_output_path_is_required(self):
        for script in OUTPUTS:
            with self.subTest(script=script):
                result = subprocess.run([sys.executable, "-I", HERE / script],
                                        capture_output=True, text=True)
                self.assertNotEqual(result.returncode, 0)
                self.assertIn(f"usage: {script} OUT", result.stderr)


if __name__ == "__main__":
    unittest.main()
