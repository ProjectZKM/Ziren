#!/usr/bin/env python3
"""controls.py: show that the determinism statements of a chip say something.

    controls.py CHIP.lean OUT.lean [--module NAME] [--limit N] [--need N]

A determinism theorem would also hold if no row satisfied the constraints, or if the statement
missed the values that matter.  For every module of a generated chip file this program searches for

- an honest row: one that satisfies all constraints, so the theorem is not vacuous;
- for each constraint, a pair of rows that satisfies all the others, has equal inputs and equal
  assumed values, and has different outputs: without that constraint the chip is not deterministic.

What it finds goes to OUT.lean as theorems that restate the constraints without the dropped one and
are proved by evaluation in Lean's kernel, so the search itself is not trusted.  A constraint for
which it finds no pair is listed as open: it may be redundant for determinism, or the search may
have missed the pair.  `--limit` caps the pairs per module, and `--need` makes the program exit 1
when a module has fewer.  Modules that call helper relations are skipped, since those are opaque,
and so are modules whose statement assumes a relation proved outside the AIR (`KeccakSponge`).
"""
import argparse
import random
import re
import sys
from pathlib import Path

P = 2130706433
NAMESPACE = re.compile(r"^namespace (\w+)$")
CONJUNCTS = re.compile(r"^def constraints_\d+ \(w : W\) : Prop :=$")
PORTS = re.compile(r"^def (inputs|outputs|assumed) \(_?w : W\) : List F :=")
COLUMN = re.compile(r"w\.v(\d+)")


class Conjunct:
    """One constraint: its Lean text, the columns it reads and a Python form of it."""

    def __init__(self, text):
        self.text = text
        self.columns = sorted({int(c) for c in COLUMN.findall(text)})
        python = re.sub(r"\((\d+) : F\)", r"\1", text)
        python = re.sub(r"\((\d+)⁻¹\)", lambda m: str(pow(int(m[1]), -1, P)), python)
        python = COLUMN.sub(r"w[\1]", python)
        equation = re.fullmatch(r"(.+) = 0", python)
        fact = re.fullmatch(r"\((.+)\)\.val (≤|<) (\d+)", python)
        if equation:
            self.bound, body = None, equation[1]
        elif fact:
            self.bound, body = int(fact[3]) + (fact[2] == "≤"), fact[1]
        else:
            raise ValueError(f"unknown constraint form: {text[:80]}")
        if not re.fullmatch(r"[-+*() \dw\[\]]+", body):
            raise ValueError(f"unknown constraint form: {text[:80]}")
        self.value = eval(f"lambda w: ({body}) % {P}")

    def holds(self, row):
        value = self.value(row)
        return value == 0 if self.bound is None else value < self.bound


class Module:
    def __init__(self, name):
        self.name, self.conjuncts, self.columns = name, [], []
        self.ports = {"inputs": [], "outputs": [], "assumed": []}
        self.skip = None


def read(path):
    """The modules of a generated chip file."""
    lines, modules, i = Path(path).read_text().split("\n"), [], 0
    module = None
    while i < len(lines):
        line = lines[i]
        if m := NAMESPACE.match(line):
            module = Module(m[1])
            modules.append(module)
        elif module and (m := re.match(r"^  v(\d+) : F$", line)):
            module.columns.append(int(m[1]))
        elif module and line.startswith("/-- Assumed on both rows"):
            module.skip = "assumes a relation proved outside the AIR"
        elif module and CONJUNCTS.match(line):
            i += 1
            while lines[i].startswith("  "):
                text = lines[i].strip().removesuffix(" ∧")
                if ".rel [" in text:
                    module.skip = "calls a helper relation"
                elif text != "True":
                    try:
                        module.conjuncts.append(Conjunct(text))
                    except ValueError as err:
                        module.skip = str(err)
                i += 1
            continue
        elif module and (m := PORTS.match(line)):
            text = line.split(":=", 1)[1].strip() or lines[i + 1].strip()
            module.ports[m[1]] = [int(c) for c in COLUMN.findall(text)]
            if text != "[" + ", ".join(f"w.v{c}" for c in module.ports[m[1]]) + "]":
                module.skip = f"{m[1]} are not plain columns"
        i += 1
    return [m for m in modules if m.conjuncts]


def square_root(a):
    """A square root of `a` modulo P (Tonelli and Shanks; 3 generates the group), or None."""
    if a == 0:
        return 0
    if pow(a, (P - 1) // 2, P) != 1:
        return None
    odd, twos = (P - 1) >> 24, 24
    c, t, r = pow(3, odd, P), pow(a, odd, P), pow(a, (odd + 1) // 2, P)
    while t != 1:
        i, probe = 0, t
        while probe != 1:
            probe, i = probe * probe % P, i + 1
        b = pow(c, 1 << (twos - i - 1), P)
        twos, c = i, b * b % P
        t, r = t * c % P, r * b % P
    return r


def roots(conjunct, row, x, target):
    """The values of column `x` that give the conjunct the value `target`, up to degree two."""
    old, at = row[x], []
    for v in range(4):
        row[x] = v
        at.append((conjunct.value(row) - target) % P)
    row[x] = old
    a = (at[2] - 2 * at[1] + at[0]) * pow(2, -1, P) % P
    b = (at[1] - at[0] - a) % P
    if (9 * a + 3 * b + at[0] - at[3]) % P:
        return []
    if a == 0:
        return [-at[0] * pow(b, -1, P) % P] if b else []
    root = square_root((b * b - 4 * a * at[0]) % P)
    half = pow(2 * a, -1, P)
    return [] if root is None else [(root - b) * half % P, (-root - b) * half % P]


def repair(row, conjuncts, fixed, rng, rounds=60):
    """Changes columns outside `fixed` until every conjunct holds; None if that fails."""
    row = list(row)
    for _ in range(rounds):
        broken = [c for c in conjuncts if not c.holds(row)]
        if not broken:
            return row
        moved = False
        for c in broken:
            if c.holds(row):
                continue
            free = [x for x in c.columns if x not in fixed]
            rng.shuffle(free)
            for x in free:
                old = row[x]
                targets = [0] if c.bound is None else [0, 1, rng.randrange(c.bound)]
                guesses = [g for t in targets for g in roots(c, row, x, t)] or [0, 1]
                rng.shuffle(guesses)
                for guess in guesses:
                    row[x] = guess
                    if guess != old and c.holds(row):
                        moved = True
                        break
                else:
                    row[x] = old
                    continue
                break
        if not moved:
            return None
    return None


def honest_rows(module, rng, tries=300, want=24):
    """Rows that satisfy every constraint."""
    size, rows = max(module.columns) + 1, []
    for n in range(tries):
        row = [0] * size
        if n:
            for c in rng.sample(module.columns, rng.randrange(1, len(module.columns) + 1)):
                row[c] = rng.choice([0, 1, 1, rng.randrange(256), rng.randrange(256)])
        row = repair(row, module.conjuncts, frozenset(), rng)
        if row and row not in rows:
            rows.append(row)
            if len(rows) == want:
                break
    return rows


STEPS = [1, -1, 256, -256, 65536, -65536, 2, 255]


def split_row(module, dropped, rows, rng, tries=12):
    """A row and a second one with its inputs and other outputs, without the dropped conjunct."""
    fixed = frozenset(module.ports["inputs"] + module.ports["assumed"])
    others = [c for c in module.conjuncts if c is not dropped]
    outputs = module.ports["outputs"]
    near = [x for x in dropped.columns if x not in fixed]
    for row in rows:
        for x in near:
            for n in range(tries):
                second = list(row)
                second[x] = (row[x] + STEPS[n]) % P if n < len(STEPS) else rng.randrange(P)
                if second[x] == row[x]:
                    continue
                if n >= len(STEPS) and dropped.holds(second):
                    continue
                second = repair(second, others, fixed | {x}, rng, 20)
                if second and any(second[o] != row[o] for o in outputs):
                    return row, second
    return None


def lean_row(module, row):
    return "⟨" + ", ".join(str(row[c]) for c in module.columns) + "⟩"


def emit(module, rows, pairs):
    """The Lean text for one module."""
    fields = "\n".join(f"  v{c} : F" for c in module.columns)
    ports = "\n".join(
        f"def {name} ({'w' if cols else '_w'} : W) : List F := [{', '.join(f'w.v{c}' for c in cols)}]"
        for name, cols in module.ports.items())
    out = [f"namespace {module.name}", "", "structure W where", fields, "", ports, "",
           "/-- The constraints of the module, in the order of the generated file. -/",
           "def constraints (w : W) : List Bool := [",
           ",\n".join(f"  decide ({c.text})" for c in module.conjuncts) + "]", "",
           "/-- Every constraint but number `k`. -/",
           "def without (k : Nat) (w : W) : Bool := ((constraints w).eraseIdx k).all id", "",
           "/-- Some row satisfies all constraints. -/",
           f"theorem satisfiable : ∃ w, (constraints w).all id = true :=\n"
           f"  ⟨{lean_row(module, rows[0])}, by decide +kernel⟩", ""]
    for k, (first, second) in pairs:
        out += [f"/-- Without `{module.conjuncts[k].text}`. -/",
                f"theorem not_deterministic_without_{k} : ∃ w w', without {k} w = true ∧ "
                f"without {k} w' = true ∧\n    inputs w = inputs w' ∧ assumed w = assumed w' ∧ "
                "outputs w ≠ outputs w' :=",
                f"  ⟨{lean_row(module, first)},\n   {lean_row(module, second)}, by decide +kernel⟩",
                ""]
    names = ["satisfiable"] + [f"not_deterministic_without_{k}" for k, _ in pairs]
    out += [f"#print axioms {name}" for name in names] + ["", f"end {module.name}", ""]
    return "\n".join(out)


def main(argv):
    ap = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    ap.add_argument("chip")
    ap.add_argument("out")
    ap.add_argument("--module")
    ap.add_argument("--limit", type=int, default=0)
    ap.add_argument("--need", type=int, default=1)
    args = ap.parse_args(argv)
    chip, text, failed = Path(args.chip).stem, [], False
    for module in read(args.chip):
        if args.module and module.name != args.module:
            continue
        if module.skip or not module.ports["outputs"]:
            print(f"{module.name}: skipped, {module.skip or 'no outputs'}")
            continue
        rng = random.Random(1)
        rows = honest_rows(module, rng)
        if not rows:
            print(f"{module.name}: NO HONEST ROW FOUND")
            failed = True
            continue
        pairs, unexplained = [], []
        for k, conjunct in enumerate(module.conjuncts):
            if args.limit and len(pairs) == args.limit:
                break
            pair = split_row(module, conjunct, rows, rng)
            if pair:
                pairs.append((k, pair))
            else:
                unexplained.append(k)
        failed |= len(pairs) < args.need
        print(f"{module.name}: {len(module.conjuncts)} constraints, {len(pairs)} each needed, "
              f"open {unexplained}")
        text.append(emit(module, rows, pairs))
    Path(args.out).write_text(
        f"import ZirenDet.Basic\n\n/-! Generated by `check/controls.py` from `{chip}.lean`. -/\n\n"
        f"set_option maxRecDepth 100000\nset_option maxHeartbeats 0\nset_option linter.all false\n\nnamespace ZirenDet.Controls.{chip}\n\nopen ZirenDet\n\n"
        + "\n".join(text) + f"\nend ZirenDet.Controls.{chip}\n")
    return 1 if failed else 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
