#!/usr/bin/env python3
"""fv_manifest.py: fingerprint what `zkm-picus` extracts from every chip, and pin it.

    fv_manifest.py --check [--against BASE_MANIFEST]    compare this checkout with the manifest
    fv_manifest.py --update --reason TEXT [--formal-ref URL]
                                                        rewrite the manifest after a chip change
    fv_manifest.py --rebaseline --ziren REV --ziren-formal REV
                                                        ziren-formal replayed its proofs at REV
    fv_manifest.py --verify-baseline --repo PIN_CHECKOUT [--formal-sources sources.json]
                                                        do the proofs' fingerprints match the pin?

The determinism proofs of the chips live in ProjectZKM/ziren-formal, which pins one Ziren commit
and proves the statements `zkm-picus` generates there.  A proof says nothing about a chip whose
constraints, ports or statement have changed since.  The manifest (`../fv-manifest.json`) records
a fingerprint of each chip module at this commit, so a change cannot go unnoticed:

  constraints  the witness structure, every `constraints*` definition, `rel`, helper relations
  ports        the port origins and the `in_*`, `out_*`, `inputs`, `outputs`, `assumed` definitions
  statements   every theorem up to its `:=` (the proof is not part of the claim), and any axiom

and, per chip, the SHA-256 of its `.picus` program.  The text is hashed as generated: a renumbered
variable changes the fingerprint, because the proofs name the variables.  Nothing in the output
depends on the checkout path, and every map is written sorted.

`stale` lists the chips whose fingerprint differs from the one ziren-formal proved, each with the
proved fingerprint and the stated reason of every change.  A chip that is not listed has, at this
commit, the fingerprint it had at `baseline.ziren`; `--verify-baseline` checks that claim against
a checkout of that commit.

The script needs `zkm-picus` and Python 3.9; it reads nothing under `crates/fv/lean4`.
Exit status: 0 unchanged, 1 a fingerprint or the policy differs, 2 bad usage or unreadable input.
"""
import argparse
import hashlib
import json
import os
import re
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path

FORMAT = "ziren-fv-manifest/1"
HERE = Path(__file__).resolve().parent
REPO = HERE.parents[3]
MANIFEST = HERE.parent / "fv-manifest.json"
FORMAL = "https://github.com/ProjectZKM/ziren-formal"

# One run for every chip, then the chips whose proofs are written against other options.
RUNS = (
    ("--all",),
    ("--chip", "CloClz", "--shrcarry-summary", "precise"),
)
GROUPS = ("constraints", "ports", "statements")
PORT_DEFS = {"input_origins", "output_origins", "inputs", "outputs", "assumed"}

TITLE = re.compile(r"^/-! ### Module `([^`]*)` -/$")
DECL = re.compile(
    r"^(?:(?:private|protected|noncomputable|@\[[^\]]*\])\s+)*"
    r"(def|theorem|lemma|abbrev|opaque|axiom|structure|instance|inductive|class)\s+([^\s(:{\[]+)")
OUTSIDE = re.compile(r"^(import |set_option |open |namespace ZirenDet\.Chips\.|end ZirenDet\.Chips\."
                     r"|#print \"PICUS_FILE_DONE\"$)")


class Unreadable(Exception):
    """Bad usage, or an input this script cannot read (exit 2)."""


def sha(text):
    data = text if isinstance(text, bytes) else text.encode()
    return hashlib.sha256(data).hexdigest()


def canonical(value):
    return json.dumps(value, sort_keys=True, ensure_ascii=False, separators=(",", ":"))


def blocks(lines):
    """Split a module body into its top-level declarations, without their doc comments."""
    out, cur, in_doc = [], None, False
    for line in lines:
        if in_doc:
            in_doc = "-/" not in line
            continue
        if line.startswith("/--"):
            in_doc = "-/" not in line
            continue
        if DECL.match(line):
            cur = [line]
            out.append(cur)
        elif cur is not None:
            cur.append(line)
        elif line.strip():
            # Text before the first declaration: keep it, so nothing generated goes unhashed.
            out.append([line])
    return [[l.rstrip() for l in b] for b in out]


def scan_module(chip, title, body):
    if not body or not body[0].startswith("namespace "):
        raise Unreadable(f"{chip}: module `{title}` does not open a namespace")
    name = body[0].split()[1]
    if f"end {name}" not in body:
        raise Unreadable(f"{chip}: module `{title}` is not closed by `end {name}`")
    body = body[1:body.index(f"end {name}")]
    groups = {g: [] for g in GROUPS}
    theorems = []
    for block in blocks(body):
        text = "\n".join(block).rstrip()
        m = DECL.match(block[0])
        kind, ident = (m.group(1), m.group(2)) if m else ("", "")
        if kind in ("theorem", "lemma"):
            if ":=" not in text:
                raise Unreadable(f"{chip}: `{title}.{ident}` has no `:=`")
            groups["statements"].append(text.split(":=", 1)[0].rstrip())
            theorems.append(ident)
        elif kind == "axiom":
            groups["statements"].append(text)
            theorems.append(f"axiom {ident}")
        elif kind == "def" and (ident in PORT_DEFS or ident.startswith(("in_", "out_"))):
            groups["ports"].append(text)
        else:
            groups["constraints"].append(text)
    entry = {g: sha("\n\n".join(groups[g])) for g in GROUPS}
    entry["theorems"] = theorems
    return entry


def scan_chip(path):
    """The modules of one generated chip file: {title: {constraints, ports, statements, theorems}}."""
    chip = path.stem
    lines = path.read_text().split("\n")
    modules, title, body, in_comment = {}, None, [], False

    def close():
        if title is not None:
            if title in modules:
                raise Unreadable(f"{chip}: module `{title}` appears twice")
            modules[title] = scan_module(chip, title, body)

    for n, line in enumerate(lines, 1):
        m = TITLE.match(line)
        if m:
            close()
            title, body = m.group(1), []
        elif title is not None and line.startswith("end ZirenDet.Chips."):
            close()
            title = None
        elif title is not None:
            if line.strip():
                body.append(line)
        elif in_comment:
            in_comment = "-/" not in line
        elif line.startswith("/-"):
            in_comment = "-/" not in line
        elif line.strip() and not OUTSIDE.match(line):
            raise Unreadable(f"{path.name}:{n}: text outside every module: {line[:60]!r}")
    if title is not None:
        raise Unreadable(f"{chip}: file ends inside module `{title}`")
    if not modules:
        raise Unreadable(f"{chip}: no module found")
    return modules


def chip_fingerprint(entry):
    return sha(canonical({"modules": entry["modules"], "picus": entry["picus"]}))


def scan(root):
    """Fingerprints of an extraction: ROOT/lean/ZirenDet/Chips/*.lean and ROOT/picus/*.picus."""
    root = Path(root)
    lean, picus = root / "lean/ZirenDet/Chips", root / "picus"
    prelude = root / "lean/ZirenDet/Basic.lean"
    files = sorted(lean.glob("*.lean")) if lean.is_dir() else []
    if not files or not prelude.is_file():
        raise Unreadable(f"no extraction under {root}")
    chips = {}
    for path in files:
        program = picus / f"{path.stem}.picus"
        if not program.is_file():
            raise Unreadable(f"{program} is missing")
        entry = {"modules": scan_chip(path), "picus": sha(program.read_bytes())}
        chips[path.stem] = {"fingerprint": chip_fingerprint(entry), **entry}
    extra = sorted({p.stem for p in picus.glob("*.picus")} - set(chips))
    if extra:
        raise Unreadable(f"Picus programs without a Lean file: {', '.join(extra)}")
    return {"prelude": sha(prelude.read_bytes()), "chips": chips}


def build(repo):
    """Build `zkm-picus` in REPO and return the binary."""
    subprocess.run(["cargo", "build", "--locked", "--release", "-p", "zkm-picus"], cwd=repo,
                   check=True)
    target = Path(os.environ.get("CARGO_TARGET_DIR") or repo / "target")
    return (repo / target / "release/zkm-picus").resolve()


def extract(binary, out):
    """Run the extractor into OUT.  No snippet, no proof derivation: only what the AIR says."""
    out = Path(out).resolve()
    (out / "empty").mkdir(parents=True)
    env = {k: v for k, v in os.environ.items()
           if not k.startswith("PICUS_") and k not in ("LEAN_OUT_DIR",)}
    env["PICUS_SNIPPET_DIR"] = str(out / "empty")
    with open(out / "extract.log", "w") as log:
        for run in RUNS:
            cmd = [str(binary), *run, "--format", "both", "--picus-out-dir", str(out / "picus"),
                   "--lean-out-dir", str(out / "lean")]
            done = subprocess.run(cmd, cwd=out, env=env, stdout=log, stderr=subprocess.STDOUT)
            if done.returncode:
                raise Unreadable(f"`zkm-picus {' '.join(run)}` failed; see {out / 'extract.log'}")
    return out


def current(args):
    """The fingerprints of the tree the arguments name."""
    if args.from_dir:
        return scan(args.from_dir)
    binary = Path(args.picus).resolve() if args.picus else build(Path(args.repo).resolve())
    if not binary.is_file():
        raise Unreadable(f"{binary} not found")
    if args.work:
        shutil.rmtree(args.work, ignore_errors=True)
        return scan(extract(binary, args.work))
    with tempfile.TemporaryDirectory(prefix="fv-manifest-") as tmp:
        return scan(extract(binary, Path(tmp) / "out"))


def load(path):
    try:
        manifest = json.loads(Path(path).read_text())
    except (OSError, ValueError) as e:
        raise Unreadable(f"cannot read manifest {path}: {e}")
    if manifest.get("format") != FORMAT:
        raise Unreadable(f"{path}: format is {manifest.get('format')!r}, expected {FORMAT!r}")
    return manifest


def dump(manifest, path):
    Path(path).write_text(json.dumps(manifest, indent=1, sort_keys=True, ensure_ascii=False) + "\n")


def well_formed(manifest):
    """Problems of the manifest alone: a hand edit that left it inconsistent."""
    problems = []
    for key in ("ziren", "ziren_formal"):
        if not re.fullmatch(r"[0-9a-f]{40}", str(manifest.get("baseline", {}).get(key))):
            problems.append(f"baseline.{key} is not a full commit id")
    for chip, entry in manifest["chips"].items():
        if entry["fingerprint"] != chip_fingerprint(entry):
            problems.append(f"{chip}: `fingerprint` is not the hash of its modules")
    for chip, entry in manifest["stale"].items():
        now = manifest["chips"].get(chip, {}).get("fingerprint")
        if now == entry.get("proved_fingerprint"):
            problems.append(f"{chip}: listed as stale with the proved fingerprint")
        changes = entry.get("changes") or []
        if not changes or not all(str(c.get("reason") or "").strip() for c in changes):
            problems.append(f"{chip}: a stale chip needs a stated reason for every change")
    return problems


def differences(old, new):
    """{chip: what changed} between the `chips` of two manifests."""
    out = {}
    for chip in sorted(set(old) | set(new)):
        a, b = old.get(chip), new.get(chip)
        if a is None:
            out[chip] = ["new chip"]
        elif b is None:
            out[chip] = ["chip removed"]
        elif a["fingerprint"] != b["fingerprint"]:
            what = []
            for mod in sorted(set(a["modules"]) | set(b["modules"])):
                x, y = a["modules"].get(mod), b["modules"].get(mod)
                if x is None or y is None:
                    what.append(f"{mod}: module {'added' if x is None else 'removed'}")
                    continue
                parts = [g for g in GROUPS if x[g] != y[g]]
                if x["theorems"] != y["theorems"]:
                    parts.append("theorem list")
                if parts:
                    what.append(f"{mod}: {', '.join(parts)}")
            if a["picus"] != b["picus"]:
                what.append("Picus program")
            out[chip] = what
    return out


def proved(manifest):
    """{chip: the fingerprint ziren-formal's proofs were checked against, or None}."""
    out = {chip: entry["fingerprint"] for chip, entry in manifest["chips"].items()}
    for chip, entry in manifest["stale"].items():
        out[chip] = entry.get("proved_fingerprint")
    return {chip: fp for chip, fp in out.items() if fp is not None}


def say(text, level=None):
    """Print; as a workflow annotation too when GitHub Actions is listening."""
    print(text, flush=True)
    if level and os.environ.get("GITHUB_ACTIONS") == "true":
        print(f"::{level} title=Formal-verification manifest::" + text.replace("\n", "%0A"),
              flush=True)


INSTRUCTIONS = """\
The determinism proofs in ziren-formal are checked against the fingerprints in
{manifest}. They do NOT cover the chips above until they are replayed.
If the change is intended:
  1. cargo build --release -p zkm-picus
     python3 crates/fv/picus/scripts/fv_manifest.py --update \\
         --reason "<why the constraints changed>" [--formal-ref <issue or PR in ziren-formal>]
     and commit the manifest in this pull request. The chips are then listed under `stale`.
  2. Open or link the matching update in {formal}: the proofs of these chips
     have to be replayed at the new Ziren commit, and its pin moved.
If the change is not intended, the edit altered a chip's constraints: undo it."""


def check(args):
    manifest = load(args.manifest)
    now = current(args)
    status = 0
    problems = well_formed(manifest)
    if manifest.get("prelude") != now["prelude"]:
        problems.append("the generated prelude ZirenDet/Basic.lean changed (every chip imports it)")
    diff = differences(manifest["chips"], now["chips"])
    if args.report:
        Path(args.report).write_text(json.dumps({"changed": diff, "problems": problems},
                                                indent=1, sort_keys=True) + "\n")
    if diff or problems:
        status = 1
        lines = [f"{len(diff)} chip(s) no longer match the formal-verification manifest:"]
        lines += [f"  {chip}: {'; '.join(what) or 'fingerprint'}" for chip, what in diff.items()]
        lines += [f"  manifest: {p}" for p in problems]
        lines += ["", INSTRUCTIONS.format(manifest=rel(args.manifest), formal=FORMAL)]
        say("\n".join(lines), "error")
    if args.against:
        errors, notes = policy(load(args.against), manifest)
        for note in notes:
            say(note, "warning")
        if errors:
            status = 1
            say("\n".join(["The manifest changed against the rules:"] +
                          [f"  {e}" for e in errors]), "error")
    stale = sorted(manifest["stale"])
    if status == 0:
        say(f"{len(now['chips'])} chips match the manifest "
            f"(baseline Ziren {manifest['baseline']['ziren'][:12]}, "
            f"ziren-formal {manifest['baseline']['ziren_formal'][:12]}); {len(stale)} stale")
    if stale:
        say(f"Not covered by the proofs in ziren-formal until replayed: {', '.join(stale)}",
            "warning")
    return status


def policy(base, head):
    """What a pull request may do to the manifest: BASE is the target branch's, HEAD its own.

    A fingerprint may change only if the chip ends up listed as stale with a reason, or back at
    its proved fingerprint.  Moving the baseline is the one way to clear the list; it is reported,
    and `--verify-baseline` (nightly) checks it against the pinned commit."""
    errors, notes = [], []
    if base["baseline"] != head["baseline"]:
        notes.append(
            f"The baseline moves from Ziren {base['baseline']['ziren'][:12]} / ziren-formal "
            f"{base['baseline']['ziren_formal'][:12]} to {head['baseline']['ziren'][:12]} / "
            f"{head['baseline']['ziren_formal'][:12]}: check that ziren-formal pins that Ziren "
            "commit and replayed its proofs there.")
        return errors, notes
    for chip in differences(base["chips"], head["chips"]):
        entry = head["stale"].get(chip)
        now = head["chips"].get(chip, {}).get("fingerprint")
        if entry is None:
            if chip in base["stale"] and now == base["stale"][chip].get("proved_fingerprint"):
                continue        # back at the proved fingerprint
            errors.append(f"{chip}: fingerprint changed but the chip is not listed under `stale`")
        elif len(entry["changes"]) <= len(base["stale"].get(chip, {}).get("changes", [])):
            errors.append(f"{chip}: fingerprint changed without a new entry in `stale.changes`")
    for chip, entry in base["stale"].items():
        if chip not in head["stale"] and \
                head["chips"].get(chip, {}).get("fingerprint") != entry.get("proved_fingerprint"):
            errors.append(f"{chip}: removed from `stale` although its fingerprint is not the "
                          "proved one")
        elif chip in head["stale"] and \
                head["stale"][chip].get("proved_fingerprint") != entry.get("proved_fingerprint"):
            errors.append(f"{chip}: `proved_fingerprint` changed without a new baseline")
    return errors, notes


def git_head(repo):
    done = subprocess.run(["git", "rev-parse", "HEAD"], cwd=repo, capture_output=True, text=True)
    return done.stdout.strip() if done.returncode == 0 else None


def update(args):
    manifest = load(args.manifest)
    now = current(args)
    diff = differences(manifest["chips"], now["chips"])
    if not diff and manifest.get("prelude") == now["prelude"]:
        say("the manifest is up to date")
        return 0
    if not (args.reason or "").strip():
        raise Unreadable("--update changes " + (", ".join(diff) or "the prelude") +
                         ": state why with --reason")
    change = {"reason": args.reason.strip(), "ziren_formal": args.formal_ref,
              "ziren_parent": git_head(args.repo)}
    stale = manifest["stale"]
    for chip in diff:
        old = manifest["chips"].get(chip, {}).get("fingerprint")
        new = now["chips"].get(chip, {}).get("fingerprint")
        entry = stale.setdefault(chip, {"proved_fingerprint": old, "changes": []})
        if new is not None and new == entry["proved_fingerprint"]:
            del stale[chip]
        else:
            entry["changes"].append(change)
    manifest["chips"], manifest["prelude"] = now["chips"], now["prelude"]
    dump(manifest, args.manifest)
    say(f"updated {rel(args.manifest)}: {', '.join(diff) or 'prelude'}")
    if stale:
        say(f"stale until ziren-formal replays them: {', '.join(sorted(stale))}")
    return 0


def rebaseline(args):
    """Declare that ziren-formal, at --ziren-formal, proved the chips as extracted at --ziren."""
    for name in ("ziren", "ziren_formal"):
        if not re.fullmatch(r"[0-9a-f]{40}", getattr(args, name) or ""):
            raise Unreadable("--rebaseline needs --ziren and --ziren-formal, full commit ids")
    now = current(args)
    manifest = {"format": FORMAT,
                "baseline": {"ziren": args.ziren, "ziren_formal": args.ziren_formal},
                "extractor": [" ".join(run) for run in RUNS],
                "prelude": now["prelude"], "chips": now["chips"], "stale": {}}
    dump(manifest, args.manifest)
    say(f"wrote {rel(args.manifest)}: {len(now['chips'])} chips, baseline Ziren {args.ziren[:12]}, "
        f"ziren-formal {args.ziren_formal[:12]}. Run --verify-baseline on a checkout of "
        f"{args.ziren[:12]} before committing.")
    return 0


def verify_baseline(args):
    """Extract a checkout of `baseline.ziren` and compare with what the manifest says was proved."""
    manifest = load(args.manifest)
    problems = well_formed(manifest)
    head = git_head(args.repo)
    pin = manifest["baseline"]["ziren"]
    if not args.from_dir and head != pin:
        problems.append(f"--repo is at {head}, the baseline is {pin}")
    if args.formal_sources:
        try:
            pinned = json.loads(Path(args.formal_sources).read_text())["ProjectZKM/Ziren"]["rev"]
        except (OSError, ValueError, KeyError) as e:
            raise Unreadable(f"cannot read the Ziren pin from {args.formal_sources}: {e!r}")
        if pinned != pin:
            problems.append(
                f"ziren-formal now pins Ziren {pinned}; replay finished there means: "
                f"`--rebaseline --ziren {pinned} --ziren-formal <its commit>` here")
    then = {chip: entry["fingerprint"] for chip, entry in current(args)["chips"].items()}
    claimed = proved(manifest)
    wrong = sorted(c for c in set(then) | set(claimed) if then.get(c) != claimed.get(c))
    stale = sorted(manifest["stale"])
    if args.report:
        Path(args.report).write_text(json.dumps(
            {"baseline": manifest["baseline"], "stale": stale, "mismatch": wrong,
             "problems": problems}, indent=1, sort_keys=True) + "\n")
    if wrong or problems:
        lines = [f"The manifest does not describe Ziren {pin[:12]}:"]
        lines += [f"  {chip}: " + ("not extracted at the baseline" if chip not in then else
                                   "no proved fingerprint recorded" if chip not in claimed else
                                   "extracted fingerprint differs from the recorded one")
                  for chip in wrong]
        lines += [f"  {p}" for p in problems]
        say("\n".join(lines), "error")
        return 1
    say(f"{len(then)} chips at Ziren {pin[:12]} have the fingerprints the manifest records as "
        f"proved; {len(then) - len([c for c in stale if c in then])} of them are unchanged at "
        f"this commit, {len(stale)} stale" + (f": {', '.join(stale)}" if stale else ""))
    return 0


def rel(path):
    try:
        return str(Path(path).resolve().relative_to(REPO))
    except ValueError:
        return str(path)


def main(argv):
    ap = argparse.ArgumentParser(description=__doc__.split("\n\n")[0],
                                 formatter_class=argparse.RawDescriptionHelpFormatter)
    mode = ap.add_mutually_exclusive_group(required=True)
    mode.add_argument("--check", action="store_true")
    mode.add_argument("--update", action="store_true")
    mode.add_argument("--rebaseline", action="store_true")
    mode.add_argument("--verify-baseline", action="store_true")
    ap.add_argument("--manifest", default=str(MANIFEST))
    ap.add_argument("--repo", default=str(REPO), help="checkout to build `zkm-picus` in")
    ap.add_argument("--picus", help="an already built `zkm-picus` (skips the build)")
    ap.add_argument("--from-dir", help="an existing extraction (DIR/lean, DIR/picus); no build")
    ap.add_argument("--work", help="keep the extraction in this directory (it is emptied first)")
    ap.add_argument("--against", help="--check: the target branch's manifest, for the change rules")
    ap.add_argument("--report", help="--check, --verify-baseline: write the result as JSON")
    ap.add_argument("--reason", help="--update: why the constraints changed")
    ap.add_argument("--formal-ref", help="--update: the issue or pull request in ziren-formal")
    ap.add_argument("--formal-sources",
                    help="--verify-baseline: ziren-formal's sources.json, whose Ziren pin must "
                         "be the baseline")
    ap.add_argument("--ziren", help="--rebaseline: the Ziren commit ziren-formal pins")
    ap.add_argument("--ziren-formal", help="--rebaseline: the ziren-formal commit")
    args = ap.parse_args(argv)
    try:
        if args.check:
            return check(args)
        if args.update:
            return update(args)
        if args.rebaseline:
            return rebaseline(args)
        return verify_baseline(args)
    except Unreadable as e:
        print(f"fv_manifest: {e}", file=sys.stderr)
        return 2


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
