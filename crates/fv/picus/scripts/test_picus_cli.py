"""Exercise the release binary and the real snippets from the pinned ziren-formal checkout."""
import os
from pathlib import Path
import subprocess
import tempfile
import unittest

ROOT = Path(__file__).resolve().parents[4]
BINARY = Path(os.environ.get("CARGO_TARGET_DIR", ROOT / "target")).resolve() / "release/zkm-picus"
SNIPPETS = (ROOT / ".fv/formal/Projects/Ziren/ZkmCoreMachine/ZirenDet/lean4/snippets")
CHIPS = Path("lean_out/ZirenDet/Chips")


class PicusCli(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name)

    def extract(self, work, *args, snippets=None, status=0):
        env = {k: v for k, v in os.environ.items()
               if not k.startswith("PICUS_") and k != "LEAN_OUT_DIR"}
        if snippets is not None:
            env["PICUS_SNIPPET_DIR"] = str(snippets)
        work.mkdir(exist_ok=True)
        result = subprocess.run([BINARY, *args], cwd=work, env=env, capture_output=True, text=True)
        self.assertEqual(result.returncode, status, result.stdout + result.stderr)
        return result.stderr

    def test_defaults_and_optional_snippets(self):
        empty = self.root / "empty"
        empty.mkdir()
        outputs = []
        for name, directory in [("unset", None), ("blank", ""), ("absent", empty)]:
            work = self.root / name
            log = self.extract(work, "--chip", "CloClz", snippets=directory)
            if not directory:
                self.assertIn("Lean snippets: none", log)
            self.assertEqual({p.name for p in work.iterdir()}, {"picus_out", "lean_out"})
            self.assertTrue((work / "picus_out/CloClz.picus").is_file())
            self.assertTrue((work / "lean_out/ZirenDet/Basic.lean").is_file())
            outputs.append((work / CHIPS / "CloClz.lean").read_bytes())
        self.assertEqual(len(set(outputs)), 1)
        self.assertNotIn(b"theorem gadget_det", outputs[0])

    def test_invalid_directory_only_matters_for_lean_output(self):
        path = self.root / "file"
        path.touch()
        work = self.root / "output"
        log = self.extract(work, "--chip", "Lt", "--format", "lean", snippets=path, status=2)
        self.assertIn(str(path), log)
        self.assertFalse(list(work.iterdir()))
        self.extract(work, "--chip", "Lt", "--format", "picus", snippets=path)
        self.assertTrue((work / "picus_out/Lt.picus").is_file())

    def test_analyze_writes_nothing(self):
        work = self.root / "analysis"
        self.extract(work, "--chip", "Lt", "--analyze")
        self.assertFalse(list(work.iterdir()))

    def test_broken_snippet_preserves_existing_chip(self):
        for chip, filename in [("CloClz", "CloClz_is_clz.lean"),
                               ("ShaCompress", "top_postconditions.lean")]:
            for kind in ("invalid_utf8", "directory"):
                with self.subTest(chip=chip, kind=kind):
                    work = self.root / f"{chip}-{kind}"
                    out = work / CHIPS / f"{chip}.lean"
                    out.parent.mkdir(parents=True)
                    out.write_bytes(b"previous extraction")
                    bad = work / filename
                    if kind == "directory":
                        bad.mkdir()
                    else:
                        bad.write_bytes(b"\xff")
                    log = self.extract(work, "--chip", chip, "--format", "lean",
                                       snippets=work, status=1)
                    self.assertIn(f"cannot read snippet {bad}", log)
                    self.assertEqual(out.read_bytes(), b"previous extraction")

    def test_default_mode_preserves_both_outputs_on_snippet_error(self):
        for chip, filename in [("CloClz", "CloClz_is_clz.lean"),
                               ("ShaCompress", "top_postconditions.lean")]:
            with self.subTest(chip=chip):
                work = self.root / chip
                work.mkdir()
                (work / filename).write_bytes(b"\xff")
                lean = work / CHIPS / f"{chip}.lean"
                picus = work / "picus_out" / f"{chip}.picus"
                self.extract(work, "--chip", chip, snippets=work, status=1)
                self.assertFalse(lean.exists())
                self.assertFalse(picus.exists())

                for path in (lean, picus):
                    path.parent.mkdir(parents=True, exist_ok=True)
                    path.write_bytes(b"previous extraction")
                self.extract(work, "--chip", chip, snippets=work, status=1)
                self.assertEqual(lean.read_bytes(), b"previous extraction")
                self.assertEqual(picus.read_bytes(), b"previous extraction")

    def test_picus_write_error_preserves_existing_lean(self):
        lean = self.root / CHIPS / "Lt.lean"
        lean.parent.mkdir(parents=True)
        lean.write_bytes(b"previous extraction")
        (self.root / "picus_out").touch()
        log = self.extract(self.root, "--chip", "Lt", status=1)
        self.assertIn("Lt.picus", log)
        self.assertEqual(lean.read_bytes(), b"previous extraction")

    def test_pinned_gadget_and_selector_proofs(self):
        snippets = Path(os.environ.get("PICUS_SNIPPET_DIR", SNIPPETS)).resolve()
        args = ("--chip", "CloClz", "--shrcarry-summary", "precise",
                "--chip", "ShaCompress", "--format", "lean")
        plain, derived = self.root / "plain", self.root / "with-snippets"
        self.extract(plain, *args)
        self.extract(derived, *args, snippets=snippets)
        gadget = (derived / CHIPS / "CloClz.lean").read_text()
        self.assertIn("theorem gadget_det", gadget)
        self.assertIn("ZirenDet.LeadingOne.zero_spec", gadget)
        self.assertNotIn("%OPEN_", gadget)
        self.assertNotIn("theorem gadget_det", (plain / CHIPS / "CloClz.lean").read_text())

        # Check the actual selector proof for the matching statement, including its body.
        selector = (derived / CHIPS / "ShaCompress.lean").read_text()
        statement = selector.split("theorem postconditions ", 1)[1].split(" := by\n", 1)[0]
        header = f"theorem postconditions {statement} := by\n"
        source = (snippets / "top_postconditions.lean").read_text()
        body = source.split(header, 1)[1].split("\n/-", 1)[0].strip("\n")
        self.assertTrue(body)
        self.assertIn(header + body, selector)
        fallback = (plain / CHIPS / "ShaCompress.lean").read_text()
        self.assertIn(header, fallback)
        self.assertNotIn(body, fallback)


if __name__ == "__main__":
    unittest.main()
