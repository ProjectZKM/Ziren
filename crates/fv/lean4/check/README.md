# Checking the chip determinism theorems

A generated chip file is up to tens of megabytes of one theorem, and Lean elaborates a declaration
on one thread with a local context every tactic pays for. These scripts check such a file as many
small modules built in parallel, without changing what is proved: every rewrite only restates or
regroups a proof, and Lean re-checks every module, so a wrong rewrite is an error, never a gap.

```bash
cargo build -r -p zkm-picus
SNIPPET_TOOLS=/path/to/snippets/tools crates/fv/lean4/check/regen_all.sh /scratch/regen
export LEAN_PROJECT=/path/to/lake/project   # its `lake env` provides Mathlib and ZirenDet
crates/fv/lean4/check/check.py /scratch/regen/ZirenDet/Chips/MiscInstrs.lean /scratch/misc SpMisc
```

| File | Role |
|---|---|
| `regen_all.sh OUT` | Regenerates every chip file: base files, the gadget snippets generated from them by the recipes in `$SNIPPET_TOOLS/recipes.tsv`, then the chip files with those snippets. Identical checkout and snippet inputs give byte-identical output. |
| `check.py FILE ROOT PREFIX` | Splits the file (`split.py`), applies each pass of its `PASSES` table to the modules it matches, and runs `make`. `--no-build` stops before `make`. `--validate-log LOG [INVENTORY]` checks a module's diagnostics and, when supplied, its theorem axiom reports. |
| `split.py` | Prelude module for definitions no theorem depends on; theorems in chunk modules by dependency level, packed to about 40 KB, each importing exactly the chunks it uses; a `Makefile` and `Check.lean`, which prints `#print axioms` for every `deterministic`. |
| `lift_steps.py` | Moves the top-level `have` steps of one theorem into lemmas in their own modules. |
| `flat_gadget.py` | Rewrites a snippet's `gadget_det` or `row_spec` so its constraint conjuncts are projected where used instead of opened as hypotheses. |
| `flat_det.py` | Rewrites a generated `deterministic` so neither witness is split into its fields: each step lemma gets an adapter that restates it over projections of the whole witnesses. |
| `leanmod.py` | Shared helpers: reading and writing modules, locating a theorem, adding modules to the `Makefile`. |
| `run_mod.sh` | Elaborates one module under a memory gate (`MIN_FREE` GB) and a time cap (`MOD_TIMEOUT`, 1800 s), logging `START`/`END` with `rc`, `sorry`, open-step and error counts to `progress.log`. |
| `pin_statements.py snapshot DIR`, `compare OLD NEW` | Records the determinism statements of every generated module and classifies the differences of a regeneration as WEAKENING (exit 1) or INFO; see `../README.md`, "Pinning the statements". `test_pin_statements.py` is its self-test. |
| `controls.py CHIP OUT` | Writes, for each module of a chip file, an honest row and, per constraint, a pair of rows that shows the chip is not deterministic without it (`../CLAIMS.md`). Check OUT with `lake env lean OUT`. |

A chip is closed when `Check` prints only `propext`, `Classical.choice` and `Quot.sound` for every
`deterministic`, and every `END` line in `progress.log` shows `rc=0 sorry=0`.

Tactic hints.  Each step lemma ends in a one-line `first | a | b | …` chain.  `check.py` tags
every alternative with `trace "PICUS_HINT <key> <i>"`, where the key is the theorem's
namespaced name and a hash of its statement, and after `make` stores the index of the
alternative that closed each goal in `OUTROOT/hints.json`.  On the next run a goal whose key is
in that file gets `first | <recorded alternative> | a | b | …`: the recorded tactic is tried
first and the full chain stays behind it.  A changed statement changes the key, and a recorded
tactic that no longer closes falls through to the chain, so a hint only orders the search;
Lean checks every proof as before.  `PICUS_HINTS=0` turns the rewrite off.  The rewrite marks
every module changed, so `make` re-elaborates all of them on each run.

These conditions are enforced: admitted obligations, missing theorem reports, and additional
axioms fail the command. A successful `check.py` writes `OUTROOT/closure.json`, containing the
SHA-256 of the original generated source and the complete list of determinism theorems. An old
receipt is removed before each check; a failed elaboration or closure check produces no receipt.
The checker requires `LEAN_PROJECT` to match the repository's Lean library and dependency pins,
builds that library, and records its build inputs in the receipt.
Use `crates/fv/lean4` as the project template, including its `ZirenDet.lean` root and pinned
configuration files; keep regenerated chip output in the separate regeneration directory.
Compiled proof modules are reusable only when `OUTROOT/.lean-cache.json` records the same
Lean library sources, dependency pins, compiler version and project path. Changed or unrecorded
inputs discard the compiled modules before rebuilding; an axiom audit alone cannot certify a
module compiled against a different library.

Keep the generated sources and checker receipts together outside Git. Regenerate and recheck
after constraint or generator changes; CI does not compare the archived proof checks with the
current checkout.
