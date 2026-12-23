#!/usr/bin/env python3
"""check.py [--no-build] CHIPFILE OUTROOT PREFIX: check one generated chip file in parallel modules.

`split.py` cuts the file into a prelude and dependency-ordered chunk modules; the passes of
`PASSES` then rewrite the modules they match, in order; `make` builds every module with
`run_mod.sh`, one lean process per module, ending with `Check`, which prints the axioms of each
`deterministic`.  A pass only restates or regroups a proof, and Lean re-checks every module, so a
wrong rewrite is an error, never a gap.  See README.md."""
import glob
import hashlib
import json
import os
import re
import shutil
import subprocess
import sys
from pathlib import Path

ALLOWED_AXIOMS = {"propext", "Classical.choice", "Quot.sound"}
AXIOMS = re.compile(r"'([^']+)'\s+depends on axioms:\s*\[([^\]]*)\]", re.S)
NO_AXIOMS = re.compile(r"'([^']+)'\s+does not depend on any axioms")


def validate(text, expected=None):
    if re.search(r"declaration uses ['‘`]sorry|sorryAx|PICUS_OPEN|goal admitted|: error", text):
        raise ValueError("Lean output contains an admitted obligation or an error")
    if expected is None:
        return
    found = {}
    for name, axioms in AXIOMS.findall(text):
        if name in found:
            raise ValueError(f"duplicate axiom report: {name}")
        found[name] = {a.strip() for a in axioms.split(",") if a.strip()}
    for name in NO_AXIOMS.findall(text):
        if name in found:
            raise ValueError(f"duplicate axiom report: {name}")
        found[name] = set()
    if set(found) != set(expected) or len(expected) != len(set(expected)):
        raise ValueError("axiom reports do not match the extracted theorem list")
    for name, axioms in found.items():
        if axioms - ALLOWED_AXIOMS:
            raise ValueError(f"{name}: unexpected axioms {sorted(axioms - ALLOWED_AXIOMS)}")
    if not re.search(r'^"?PICUS_FILE_DONE"?$', text, re.M):
        raise ValueError("missing completed axiom-check marker")


HERE = os.path.dirname(os.path.abspath(__file__))

# A pass rewrites every chunk module `C*.lean` that holds a theorem matching `theorem` (and, if
# given, a line matching `guard`; with `alone`, no other theorem).  `args` is filled per module
# with {root} {prefix} {mod} {thm} {file}; with `backup` the module is first copied to
# `{file}.preflat`; a pass that fails leaves the module as generated.
PASSES = [
    dict(script="lift_steps.py", theorem=r"^theorem ([A-Za-z0-9_]*_int|op_identity)$", alone=True,
         args="{root} {prefix} {mod} {thm} 4"),
    dict(script="flat_gadget.py", theorem=r"^theorem (gadget_det)", guard=r"^  have c[0-9]*g := And\.",
         backup=True, args="{file}.preflat {file}"),
    dict(script="flat_gadget.py", theorem=r"^theorem (row_spec)", guard=r"^  obtain ⟨c0g, ",
         backup=True, args="{file}.preflat {file} row_spec"),
    dict(script="flat_det.py", theorem=r"^theorem (deterministic)", args="{root} {prefix} {mod}"),
]


HINT = re.compile(r"PICUS_HINT (\S+) (\d+)")


def split_first(chain):
    """The top-level alternatives of `first | a | b | ...`; an unbracketed inner `first` takes
    the rest of the chain into its alternative, as Lean parses it."""
    alts, depth, quote, cur = [], 0, False, ""
    i = 0
    while i < len(chain):
        ch = chain[i]
        if ch == '"' and (i == 0 or chain[i - 1] != "\\"):
            quote = not quote
        elif not quote and ch in "([{⟨":
            depth += 1
        elif not quote and ch in ")]}⟩":
            depth -= 1
        if not quote and depth == 0 and chain.startswith("first | ", i):
            alts.append(cur + chain[i:])
            return alts
        if not quote and depth == 0 and chain.startswith(" | ", i):
            alts.append(cur)
            cur = ""
            i += 3
            continue
        cur += ch
        i += 1
    alts.append(cur)
    return alts


def outer_first(line):
    """Index of the first `first | ` outside every bracket and string, or None."""
    depth, quote, at = 0, False, None
    for i, ch in enumerate(line):
        if ch == '"' and (i == 0 or line[i - 1] != "\\"):
            quote = not quote
        elif not quote and ch in "([{⟨":
            depth += 1
        elif not quote and ch in ")]}⟩":
            depth -= 1
        elif not quote and depth == 0 and line.startswith("first | ", i):
            return i
    return at


def apply_hints(path, hints):
    """Rewrite every one-line `first | ...` proof of the module: with a hint for the theorem's
    statement, try the recorded alternative first and keep the whole chain behind it; without
    one, make each alternative report its index when it closes the goal.  Lean checks every
    proof either way, so a hint only orders the search."""
    lines = open(path, encoding="utf-8").read().split("\n")
    ns, start, out = [], None, []
    for i, line in enumerate(lines):
        if line.startswith("namespace "):
            ns.append(line.split()[1])
        elif line.startswith("end ") and ns and line.split()[1] == ns[-1]:
            ns.pop()
        if line.startswith("theorem "):
            start = i
        if (start is not None and i > 0 and lines[i - 1].endswith(":= by")
                and "first | " in line and line.startswith("  ")):
            stmt = "\n".join(lines[start:i])
            name = ".".join(ns + [stmt.split()[1]])
            key = f"{name}:{hashlib.sha256(stmt.encode()).hexdigest()[:16]}"
            at = outer_first(line)
            if at is None:
                out.append(line)
                continue
            prefix, alts = line[:at], split_first(line[at + len("first | "):])
            k = hints.get(key)
            if k is not None and k < len(alts) - 1:
                line = f"{prefix}first | {alts[k]} | {' | '.join(alts)}"
            else:
                tagged = [f'({a}; trace "PICUS_HINT {key} {j}")' for j, a in enumerate(alts[:-1])]
                line = f"{prefix}first | {' | '.join(tagged + alts[-1:])}"
            start = None
        out.append(line)
    text = "\n".join(out)
    if open(path, encoding="utf-8").read() != text:
        open(path, "w", encoding="utf-8").write(text)


def record_hints(root, hints):
    for log in Path(root, "logs").glob("*.out"):
        for key, k in HINT.findall(log.read_text(errors="replace")):
            hints[key] = int(k)
    Path(root, "hints.json").write_text(json.dumps(hints, indent=1, sort_keys=True) + "\n")


def run(script, args):
    return subprocess.run([sys.executable, os.path.join(HERE, script)] + args).returncode


# Generated files a checkout may hold; the library does not import them.
GENERATED = ("Chips.lean", "IsaVectors.lean", "IsaDecode.lean")


def lean_project_inputs():
    reference = Path(HERE).parent
    paths = [p for p in reference.glob("ZirenDet/**/*.lean")
             if "Chips" not in p.parts and p.name not in GENERATED]
    return paths + [reference / name for name in
                    ("ZirenDet.lean", "lean-toolchain", "lake-manifest.json", "lakefile.toml")]


def lean_library_digest():
    h = hashlib.sha256()
    for path in sorted(lean_project_inputs()):
        for data in (path.relative_to(Path(HERE).parent).as_posix().encode(), path.read_bytes()):
            h.update(len(data).to_bytes(8, "little"))
            h.update(data)
    return h.hexdigest()


def verify_lean_project(project):
    for path in lean_project_inputs():
        actual = Path(project) / path.relative_to(Path(HERE).parent)
        if not actual.exists() or actual.read_bytes() != path.read_bytes():
            raise ValueError(f"Lean project differs from the repository library: {actual}")


def prepare_proof_cache(root, prefix, identity):
    """Discard compiled modules unless their library/compiler identity is recorded and current."""
    root = Path(root)
    root.mkdir(parents=True, exist_ok=True)
    stamp = root / ".lean-cache.json"
    expected = {"schema": 1, "prefix": prefix, "inputs": identity}
    try:
        previous = json.loads(stamp.read_text())
    except (OSError, ValueError):
        previous = None
    if identity is None or previous != expected:
        for module in (root / prefix).glob("*.olean*"):
            module.unlink()
        for module in (root / prefix).glob("*.ilean"):
            module.unlink()
    if identity is None:
        stamp.unlink(missing_ok=True)
    else:
        stamp.write_text(json.dumps(expected, sort_keys=True) + "\n")


def main(argv):
    build = "--no-build" not in argv
    file, root, prefix = [a for a in argv if a != "--no-build"]
    receipt = Path(root, "closure.json")
    receipt.unlink(missing_ok=True)
    cache_identity = None
    try:
        if build:
            project = os.environ["LEAN_PROJECT"]
            verify_lean_project(project)
            if subprocess.run(["lake", "build", "ZirenDet"], cwd=project).returncode:
                return 1
            compiler = subprocess.run(["lake", "env", "lean", "--version"], cwd=project,
                                      check=True, capture_output=True, text=True).stdout.strip()
            cache_identity = {"library_sha256": lean_library_digest(), "compiler": compiler,
                              "project": str(Path(project).resolve())}
    except (ValueError, KeyError, OSError, subprocess.CalledProcessError) as exc:
        print(f"proof closure failed: {exc}", file=sys.stderr)
        return 1
    if build:
        prepare_proof_cache(root, prefix, cache_identity)
    before = {p: (Path(p).read_bytes(), os.stat(p)) for p in glob.glob(os.path.join(root, prefix, "C*.lean"))}
    if run("split.py", [file, root, prefix]):
        return 3
    for script in ("run_mod.sh", "check.py"):
        src = Path(HERE, script)
        dest = Path(root, script)
        if not dest.exists() or dest.read_bytes() != src.read_bytes():
            shutil.copy(src, dest)
    for p in PASSES:
        for path in sorted(glob.glob(os.path.join(root, prefix, "C*.lean"))):
            text = open(path, encoding="utf-8").read()
            names = re.findall(p["theorem"], text, re.M)
            if not names or ("guard" in p and not re.search(p["guard"], text, re.M)):
                continue
            if p.get("alone") and len(re.findall(r"^theorem", text, re.M)) != 1:
                continue
            if p.get("backup"):
                shutil.copy(path, path + ".preflat")
            mod = os.path.basename(path)[:-5]
            if run(p["script"], p["args"].format(root=root, prefix=prefix, mod=mod, thm=names[0], file=path).split()):
                print(f"{p['script']}: {mod} kept as generated")
    hints_file = Path(root, "hints.json")
    hints = json.loads(hints_file.read_text()) if hints_file.exists() else {}
    if os.environ.get("PICUS_HINTS", "1") != "0":
        for path in sorted(glob.glob(os.path.join(root, prefix, "C*.lean"))):
            apply_hints(path, hints)
    for path, (data, st) in before.items():
        if os.path.exists(path) and Path(path).read_bytes() == data:
            os.utime(path, ns=(st.st_atime_ns, st.st_mtime_ns))
    if build:
        rc = subprocess.run(["make", "-C", root, "-k", f"-j{os.environ.get('JOBS', '12')}", "all"]).returncode
        record_hints(root, hints)
        if rc:
            return rc
        inventory = json.loads(Path(root, "inventory.json").read_text())
        try:
            for module in Path(root, prefix).glob("*.lean"):
                validate(Path(root, "logs", module.stem + ".out").read_text(),
                         inventory["theorems"] if module.stem == "Check" else None)
            validate(Path(root, "logs", "Check.out").read_text(), inventory["theorems"])
            if hashlib.sha256(Path(file).read_bytes()).hexdigest() != inventory["source_sha256"]:
                raise ValueError("source changed during checking")
            verify_lean_project(os.environ["LEAN_PROJECT"])
            if cache_identity["library_sha256"] != lean_library_digest():
                raise ValueError("Lean library changed during checking")
            inventory["lean_inputs"] = cache_identity
        except (ValueError, OSError) as exc:
            print(f"proof closure failed: {exc}", file=sys.stderr)
            return 1
        receipt.write_text(json.dumps(inventory, indent=2) + "\n")
        return 0
    return 0


if __name__ == "__main__":
    if len(sys.argv) > 1 and sys.argv[1] == "--validate-log":
        try:
            expected = json.loads(Path(sys.argv[3]).read_text())["theorems"] if len(sys.argv) > 3 else None
            validate(Path(sys.argv[2]).read_text(), expected)
        except (ValueError, OSError) as exc:
            sys.exit(f"proof closure failed: {exc}")
    else:
        sys.exit(main(sys.argv[1:]))
