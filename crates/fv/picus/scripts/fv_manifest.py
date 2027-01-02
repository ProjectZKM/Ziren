#!/usr/bin/env python3
"""fv_manifest.py: fingerprint what `zkm-picus` extracts from every chip, and pin it.

    fv_manifest.py --check [--against BASE_MANIFEST] [--baseline-repo PIN --formal-repo FORMAL]
                                                        compare this checkout with the manifest
    fv_manifest.py --update --reason TEXT --formal-ref REF
                                                        rewrite the manifest after a chip change
    fv_manifest.py --rebaseline --ziren REV --zkm-formal REV
                                                        zkm-formal replayed its proofs at REV
    fv_manifest.py --verify-baseline --repo PIN_CHECKOUT --formal-repo FORMAL_CHECKOUT
                                                        do the proofs' fingerprints match the pin?

The determinism proofs of the chips live in ProjectZKM/zkm-formal, which pins one Ziren commit
and proves the statements `zkm-picus` generates there.  A proof says nothing about a chip whose
constraints, ports or statement have changed since.  The manifest (`../fv-manifest.json`) records
a fingerprint of each chip module at this commit, so a change cannot go unnoticed:

  constraints  the witness structure, every `constraints*` definition, `rel`, helper relations
  ports        the port origins and the `in_*`, `out_*`, `inputs`, `outputs`, `assumed` definitions
  statements   every theorem up to its `:=` (the proof is not part of the claim), and any axiom

and, per chip, the SHA-256 of its `.picus` program.  The text is hashed as generated: a renumbered
variable changes the fingerprint, because the proofs name the variables.  Nothing in the output
depends on the checkout path, and every map is written sorted.

A chip in `stale` differs from its baseline fingerprint. A change to the shared prelude makes
every chip stale until the prelude is restored or the proofs are replayed. The two histories
are independent. CI checks both against the pinned extraction and the recorded Lean audits.

The script needs `zkm-picus` and Python 3.9; it reads nothing under `crates/fv/lean4`.
Exit status: 0 unchanged, 1 a fingerprint or the policy differs, 2 bad usage or unreadable input.
"""
import argparse
import copy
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
FORMAL = "https://github.com/ProjectZKM/zkm-formal"

# The repository was named ziren-formal before. Recorded changes keep their references.
FORMAL_REF = re.compile(
    r"(?:https://github\.com/ProjectZKM/(?:zkm|ziren)-formal/(?:issues|pull)/|"
    r"(?:ProjectZKM/)?(?:zkm|ziren)-formal#)[1-9][0-9]*")
BATCH = "Projects/Ziren/ZkmCoreMachine/Legacy/Batch"
ALLOWED_AXIOMS = {"propext", "Quot.sound", "Classical.choice"}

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


def lean_ident(title):
    """Match lean_ident in src/lean.rs and check against the actual generated namespace."""
    name = re.sub(r"[^a-zA-Z0-9]+", "_", title).strip("_")
    return "M_" + name if not name or name[0].isdigit() else name


def scan_module(chip, title, body):
    if not body or not body[0].startswith("namespace "):
        raise Unreadable(f"{chip}: module `{title}` does not open a namespace")
    name = body[0].split()[1]
    if name != lean_ident(title):
        raise Unreadable(f"{chip}: unexpected namespace {name} for module {title}")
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
    if set(manifest["baseline"]) != {"ziren", "ziren_formal"}:
        problems.append("expected only the two baseline commits")
    for key in ("ziren", "ziren_formal"):
        rev = manifest["baseline"].get(key)
        if not isinstance(rev, str) or not re.fullmatch(r"[0-9a-f]{40}", rev):
            problems.append(f"baseline.{key} is not a full commit id")
    for chip, entry in manifest["chips"].items():
        if entry["fingerprint"] != chip_fingerprint(entry):
            problems.append(f"{chip}: `fingerprint` is not the hash of its modules")
    if manifest.get("extractor") != [" ".join(run) for run in RUNS]:
        problems.append("extractor options differ from the manifest")
    entries = [(chip, manifest["chips"].get(chip, {}).get("fingerprint"), entry)
               for chip, entry in manifest["stale"].items()]
    if "stale_prelude" in manifest:
        entries.append(("prelude", manifest["prelude"], manifest["stale_prelude"]))
    for label, now, entry in entries:
        original = entry["proved_fingerprint"]
        if original == now or (original is None and label == "prelude"):
            problems.append(f"{label}: invalid stale fingerprint")
        elif original is not None and not re.fullmatch(r"[0-9a-f]{64}", original):
            problems.append(f"{label}: invalid proved fingerprint")
        changes = entry.get("changes")
        if not isinstance(changes, list) or not changes:
            problems.append(f"{label}: missing change history")
            continue
        for change in changes:
            reason, ref = change.get("reason"), change.get("ziren_formal")
            if not isinstance(reason, str) or not reason.strip():
                problems.append(f"{label}: a stale chip needs a stated reason for every change")
            if not isinstance(ref, str) or not FORMAL_REF.fullmatch(ref):
                problems.append(f"{label}: every change needs a valid zkm-formal issue or PR")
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
    """{chip: the fingerprint zkm-formal's proofs were checked against, or None}."""
    out = {chip: entry["fingerprint"] for chip, entry in manifest["chips"].items()}
    for chip, entry in manifest["stale"].items():
        out[chip] = entry.get("proved_fingerprint")
    return {chip: fp for chip, fp in out.items() if fp is not None}


def formal_refs(manifest):
    entries = [*manifest["stale"].values(), manifest.get("stale_prelude", {})]
    return {change["ziren_formal"] for entry in entries for change in entry.get("changes", [])}


def stale_chips(manifest):
    stale = set(manifest["stale"])
    if "stale_prelude" in manifest:
        stale.update(manifest["chips"])
    return sorted(stale)


def say(text, level=None):
    """Print; as a workflow annotation too when GitHub Actions is listening."""
    print(text, flush=True)
    if level and os.environ.get("GITHUB_ACTIONS") == "true":
        print(f"::{level} title=Formal-verification manifest::" + text.replace("\n", "%0A"),
              flush=True)


INSTRUCTIONS = """\
The determinism proofs in zkm-formal are checked against the fingerprints in
{manifest}. They do NOT cover the chips above until they are replayed.
If the change is intended:
  1. cargo build --release -p zkm-picus
     python3 crates/fv/picus/scripts/fv_manifest.py --update \\
         --reason "<why the constraints changed>" --formal-ref "zkm-formal#<number>"
     and commit the manifest in this pull request. A changed prelude affects every chip.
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
    stale = stale_chips(manifest)
    base = load(args.against) if args.against else None
    verified = False
    if args.baseline_repo and not problems:
        # Never reuse a PR binary or --from-dir as evidence for the pinned commit.
        pin = copy.copy(args)
        pin.repo, pin.picus, pin.work, pin.from_dir = args.baseline_repo, None, None, None
        pin.report = None
        verified = verify_baseline(pin) == 0
        if not verified:
            problems.append("baseline verification failed")
    if base is not None:
        problems.extend(policy(base, manifest, verified))
    if args.report:
        refs = formal_refs(manifest) if not problems else set()
        report = {"changed": diff, "problems": problems, "stale": stale,
                  "new_formal_refs": sorted(refs - (formal_refs(base) if base else set()))}
        Path(args.report).write_text(json.dumps(report, indent=1, sort_keys=True) + "\n")
    if diff or problems:
        status = 1
        lines = ["Formal-verification manifest check failed."]
        lines += [f"  {chip}: {'; '.join(what) or 'fingerprint'}" for chip, what in diff.items()]
        lines += [f"  manifest: {p}" for p in problems]
        if diff or manifest["prelude"] != now["prelude"]:
            lines += ["", INSTRUCTIONS.format(manifest=rel(args.manifest), formal=FORMAL)]
        say("\n".join(lines), "error")
    if "stale_prelude" in manifest:
        say("The generated Basic.lean differs from the baseline. Every chip needs replay.",
            "warning")
    if status == 0:
        say(f"{len(now['chips'])} chips match the manifest "
            f"(baseline Ziren {manifest['baseline']['ziren'][:12]}, "
            f"zkm-formal {manifest['baseline']['ziren_formal'][:12]}); {len(stale)} stale")
    if stale:
        say(f"Not covered by the proofs in zkm-formal until replayed: {', '.join(stale)}",
            "warning")
    return status


def policy(base, head, verified=False):
    """Preserve the baseline and append-only histories, except on a verified baseline move."""
    if base["baseline"] != head["baseline"]:
        return [] if verified else ["a baseline change requires --baseline-repo and --formal-repo"]

    errors = []

    def transition(label, before, after, old, new):
        original = old["proved_fingerprint"] if old else before
        if new is None:
            if after != original:
                errors.append(f"{label}: removed from `stale` before restoration" if old else
                              f"{label}: fingerprint changed without a stale entry")
            return
        if new["proved_fingerprint"] != original:
            errors.append(f"{label}: changed proved fingerprint without a new baseline")
        history = old["changes"] if old else []
        changes = new["changes"]
        if changes[:len(history)] != history:
            errors.append(f"{label}: changed the existing history")
        if before != after and len(changes) <= len(history):
            errors.append(f"{label}: fingerprint changed without a new history entry")

    transition("prelude", base["prelude"], head["prelude"],
               base.get("stale_prelude"), head.get("stale_prelude"))
    for chip in sorted(set(base["chips"]) | set(head["chips"]) |
                       set(base["stale"]) | set(head["stale"])):
        transition(chip, base["chips"].get(chip, {}).get("fingerprint"),
                   head["chips"].get(chip, {}).get("fingerprint"),
                   base["stale"].get(chip), head["stale"].get(chip))
    return errors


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
    if not FORMAL_REF.fullmatch(args.formal_ref or ""):
        raise Unreadable("--update needs --formal-ref with a zkm-formal issue or PR "
                         "(e.g. zkm-formal#123)")
    change = {"reason": args.reason.strip(), "ziren_formal": args.formal_ref,
              "ziren_parent": git_head(args.repo)}

    def record(entries, key, old, new):
        entry = entries.setdefault(key, {"proved_fingerprint": old, "changes": []})
        if new == entry["proved_fingerprint"]:
            del entries[key]
        else:
            entry["changes"].append(change)

    if manifest["prelude"] != now["prelude"]:
        record(manifest, "stale_prelude", manifest["prelude"], now["prelude"])
    for chip in diff:
        record(manifest["stale"], chip, manifest["chips"].get(chip, {}).get("fingerprint"),
               now["chips"].get(chip, {}).get("fingerprint"))
    manifest["chips"], manifest["prelude"] = now["chips"], now["prelude"]
    dump(manifest, args.manifest)
    say(f"updated {rel(args.manifest)}: {', '.join(diff) or 'prelude'}")
    stale = stale_chips(manifest)
    if stale:
        say(f"stale until zkm-formal replays them: {', '.join(sorted(stale))}")
    return 0


def rebaseline(args):
    """Declare that zkm-formal, at --zkm-formal, proved the chips as extracted at --ziren."""
    for name in ("ziren", "ziren_formal"):
        if not re.fullmatch(r"[0-9a-f]{40}", getattr(args, name) or ""):
            raise Unreadable("--rebaseline needs --ziren and --zkm-formal, full commit ids")
    now = current(args)
    manifest = {"format": FORMAT,
                "baseline": {"ziren": args.ziren, "ziren_formal": args.ziren_formal},
                "extractor": [" ".join(run) for run in RUNS],
                "prelude": now["prelude"], "chips": now["chips"], "stale": {}}
    dump(manifest, args.manifest)
    say(f"wrote {rel(args.manifest)}: {len(now['chips'])} chips, baseline Ziren {args.ziren[:12]}, "
        f"zkm-formal {args.ziren_formal[:12]}. Run --verify-baseline on a checkout of "
        f"{args.ziren[:12]} with --formal-repo at {args.ziren_formal[:12]} before committing.")
    return 0


def formal_json(repo, rev, path):
    """Read the committed blob, independent of working-tree changes."""
    done = subprocess.run(["git", "show", f"{rev}:{path}"], cwd=repo, capture_output=True)
    if done.returncode:
        raise Unreadable(f"missing {path} at zkm-formal {rev}")
    return json.loads(done.stdout)


def audit_receipts(repo, baseline, chips):
    """Match every extracted declaration to one successful audit in the pinned repository."""
    rev, pin = baseline["ziren_formal"], baseline["ziren"]
    if git_head(repo) != rev:
        return [f"--formal-repo must be checked out at {rev}"]
    sources = formal_json(repo, rev, "sources.json")
    if sources["ProjectZKM/Ziren"]["rev"] != pin:
        return [f"zkm-formal {rev} does not pin Ziren {pin}"]
    first, second, transfer = [formal_json(repo, rev, f"{BATCH}/{name}.json")
                               for name in ("current", "second", "transfer")]
    if (transfer["current_rev"] != pin or first["generated"] != second["generated"]
            or not re.fullmatch("[0-9a-f]{64}", first["generated"])):
        return ["the replay receipts disagree on the input revision or generated files"]

    expected = {f"ZirenDet.Chips.{chip}.{lean_ident(title)}.{thm}"
                for chip, entry in chips.items() for title, mod in entry["modules"].items()
                for thm in mod["theorems"]}
    problems, seen = [], set()

    def record(name, result, passed):
        if name in seen:
            problems.append(f"duplicate replay receipt for {name}")
        seen.add(name)
        axioms = result.get("axioms")
        if not passed or not isinstance(axioms, list) or not set(axioms) <= ALLOWED_AXIOMS:
            problems.append(f"failed proof or axiom audit for {name}")

    for batch in (first, second):
        for name, result in batch["results"].items():
            record(name, result, result["status"] == "pass")
    for chip, entry in transfer["selectors"].items():
        # Some historical scripts are negative controls. Only the selected proof counts.
        method = entry["accepted"] if entry["accepted"] is not None else "regenerated"
        result = entry[method]
        record(entry["name"], result, entry["name"] == f"ZirenDet.Chips.{chip}.top.postconditions"
               and result["status"] == "accepted" and result["exit_code"] == 0
               and result["statement_matches"] is True)
    problems.extend(f"missing replay receipt for {name}" for name in sorted(expected - seen))
    problems.extend(f"unexpected replay receipt for {name}" for name in sorted(seen - expected))
    if not problems:
        say(f"{len(seen)} declarations match audited receipts at zkm-formal {rev[:12]}")
    return problems


def verify_baseline(args):
    """Check both commits. Offline --from-dir compares fingerprints only."""
    manifest = load(args.manifest)
    problems = well_formed(manifest)
    baseline = manifest["baseline"]
    pin = baseline["ziren"]
    if not args.from_dir:
        head = git_head(args.repo)
        if head != pin:
            problems.append(f"--repo is at {head}, the baseline is {pin}")
        if not args.formal_repo:
            problems.append("baseline verification requires --formal-repo")
    if problems:
        say("\n".join(problems), "error")
        return 1

    extracted = current(args)
    if args.formal_repo:
        problems.extend(audit_receipts(args.formal_repo, baseline, extracted["chips"]))
    else:
        say("Offline fingerprint comparison only. No proof receipts checked.", "warning")
    prelude = manifest.get("stale_prelude", {}).get("proved_fingerprint", manifest["prelude"])
    if extracted["prelude"] != prelude:
        problems.append("the recorded prelude differs from Basic.lean at the baseline")
    then = {chip: entry["fingerprint"] for chip, entry in extracted["chips"].items()}
    claimed = proved(manifest)
    wrong = sorted(c for c in set(then) | set(claimed) if then.get(c) != claimed.get(c))
    stale = stale_chips(manifest)
    if args.report:
        Path(args.report).write_text(json.dumps(
            {"baseline": baseline, "stale": stale, "mismatch": wrong,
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
    say(f"Basic.lean and {len(then)} chip fingerprints match Ziren {pin[:12]}. "
        f"{len(stale)} stale at this commit.")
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
    ap.add_argument("--formal-ref", help="--update: the issue or pull request in zkm-formal")
    ap.add_argument("--baseline-repo", help="--check: rebuild and verify the pinned Ziren checkout")
    ap.add_argument("--formal-repo", help="zkm-formal checkout at baseline.ziren_formal")
    ap.add_argument("--ziren", help="--rebaseline: the Ziren commit zkm-formal pins")
    ap.add_argument("--zkm-formal", "--ziren-formal", dest="ziren_formal",
                    help="--rebaseline: the zkm-formal commit")
    args = ap.parse_args(argv)
    try:
        if args.check:
            return check(args)
        if args.update:
            return update(args)
        if args.rebaseline:
            return rebaseline(args)
        return verify_baseline(args)
    except (Unreadable, KeyError, ValueError, TypeError, OSError, subprocess.CalledProcessError) as e:
        print(f"fv_manifest: {e}", file=sys.stderr)
        return 2


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
