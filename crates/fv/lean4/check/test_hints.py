#!/usr/bin/env python3
"""Tests of check.py's tactic-hint rewrite."""
import os
import sys
import tempfile
import unittest

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import check  # noqa: E402

NESTED = ('  (try dsimp only [cj1] at *); first | picus_cap 10 (first | grind | omega) | '
          'picus_cap 20 picus_local | first | rfl | ring')


class HintTest(unittest.TestCase):
    def test_nested_first_stays_in_its_alternative(self):
        alts = check.split_first(NESTED[NESTED.index("first | ") + len("first | "):])
        self.assertEqual(alts, ["picus_cap 10 (first | grind | omega)", "picus_cap 20 picus_local",
                                "first | rfl | ring"])

    def test_rewrite_keeps_every_alternative_and_chain_parses_back(self):
        src = "namespace N\ntheorem st1 : True := by\n" + NESTED + "\nend N\n"
        with tempfile.TemporaryDirectory() as d:
            path = os.path.join(d, "C000.lean")
            open(path, "w").write(src)
            check.apply_hints(path, {})
            line = open(path).read().split("\n")[2]
            self.assertNotIn("(first;", line)
            self.assertIn('(picus_cap 10 (first | grind | omega); trace "PICUS_HINT N.st1:', line)
            key = line.split('PICUS_HINT ')[1].split(' ')[0]
            open(path, "w").write(src)
            check.apply_hints(path, {key: 1})
            line = open(path).read().split("\n")[2]
            self.assertTrue(line.endswith("first | picus_cap 20 picus_local | " + NESTED.split("first | ", 1)[1]))


if __name__ == "__main__":
    unittest.main()
