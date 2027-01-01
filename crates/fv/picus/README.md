# Determinism extraction (Picus + Lean 4)

`zkm-picus` turns every chip of the MIPS machine into a set of *determinism modules* and writes
them as

- `*.picus` programs for the Picus solver, and
- Lean 4 files whose theorems state the same obligations, to be checked (and proved) in Lean.

A module is deterministic when its outputs are a function of its inputs.  For an AIR that means:
given everything a row receives from other tables, the values it produces for other tables are
forced by its constraints.

## Pipeline

1. `MipsAir::<KoalaBear>::chips()` supplies the chips; `--chip NAME` (repeatable), `--all`, or
   `--list`.
2. [`PicusBuilder`](src/picus_builder.rs) evaluates the chip's AIR once.  Its `Expr` type is
   Plonky3's `SymbolicExpression<KoalaBear>`, so the builder is an ordinary `AirBuilder` +
   `MessageBuilder` that records `assert_zero` polynomials and `send` / `receive` lookups.
3. [`lower`](src/lower.rs) turns the recorded symbolic trees into Picus expressions over a fixed
   variable numbering (main column `i` is variable `i`), memoizing shared sub-trees and binding
   sub-trees larger than `--reify-threshold` to fresh variables.
4. The interface is derived from the lookups (see the table in `picus_builder.rs`): program
   fetches, memory reads, the received CPU / precompile state and syscall arguments are inputs;
   memory writes, the sent state, syscall calls and global sends are outputs.  Byte-table lookups
   become range / bit constraints or calls to abstract helper modules (`byte_and`, …).
   More inputs: preprocessed columns are fixed by the verifying key, so every preprocessed
   column is an input (`preprocessed[i]`); the verifier fixes the public values, so every
   public value a module reads is an input (`public_values[i]`); and a column that a bus fixes but no
   local constraint mentions is assumed deterministic (`CHOSEN_ASSUMED` in `picus_builder.rs`,
   today ShaCompressControl's `initial_state`, which the compress worker reads from memory
   and matches on the `PrecompileChain` bus).
5. One module is emitted per `#[picus(selector)]` column, specialized with that selector at one,
   the others at zero and `is_real` at one (`Chip__is_xxx`); a chip without selectors gets one
   module.  A `top` module proves the selector shape (boolean, mutually exclusive, or a partition
   of the real rows when the chip declares `selectors_partition_real_rows`).
6. `--format picus|lean|both` writes `<picus-out-dir>/<Chip>.picus` and
   `<lean-out-dir>/ZirenDet/Chips/<Chip>.lean` (plus `ZirenDet.lean` and the prelude
   `ZirenDet/Basic.lean`).

Every chip is a single-row AIR today (cross-row sequencing lives on lookup buses: `State`,
`GlobalAccumulation`, `PrecompileChain`, …), so one extraction phase suffices; the old
`FirstRow` / `Transition` / `LastRow` phases and the Instruction-bus opcode routing are gone.

## Annotations

Annotations are metadata on the column struct; they never change the AIR.

```rust
use zkm_derive::{AlignedBorrow, PicusAnnotations};
use zkm_pcs::PicusInfo;

#[derive(AlignedBorrow, PicusAnnotations, Default, Clone, Copy)]
#[repr(C)]
pub struct AddSubCols<T> {
    #[picus(input)]
    pub pc: T,
    pub next_pc: T,
    #[picus(selector)]
    pub is_add: T,
    #[picus(selector)]
    pub is_sub: T,
    pub frame: RTypeFrameCols<T>,
}
```

and on the chip:

```rust
fn picus_info(&self) -> PicusInfo {
    AddSubCols::<u8>::picus_info()
}
```

- `#[picus(selector)]` — an opcode / row-type flag; one specialized module per selector.
- `#[picus(input)]` / `#[picus(output)]` — add a column to the interface on top of what the
  lookups imply.  Most chips need none: the interface is inferred.
- A field named `is_real` is detected automatically and specialized to one.
- `#[picus(transition_input)]` / `#[picus(transition_output)]` are accepted for compatibility
  with the multi-row history; with single-row chips they have no effect.
- `#[derive(PicusProjection)]` describes a semantic slice of a larger witness layout for
  operation summaries (see `PicusProjectionInfo`); no chip uses it after the sub-AIRs were
  inlined.

Chip-level hooks on `MachineAir`: `selectors_partition_real_rows()` (stronger `top` contract) and
`picus_selector_specialization_allowed(name)` (skip impossible selector values).

## Usage

```bash
cargo run -p zkm-picus -- --list
cargo run -p zkm-picus -- --chip AddSub --picus-out-dir picus_out --lean-out-dir lean_out
cargo run -p zkm-picus -- --all --format lean --lean-out-dir /scratch/chips
PICUS_SNIPPET_DIR=/path/to/snippets cargo run -p zkm-picus -- --chip DivRem --format lean --derive
```

`--picus-out-dir` defaults to `picus_out` and `--lean-out-dir` to `lean_out`, both relative to the
working directory and ignored by Git. `--analyze` without `--derive` writes no file.

Options: `--assume-selectors-deterministic`, `--shrcarry-summary abstract|precise`,
`--column-output-mode interactions-only|all-non-inputs-are-outputs`, `--reify-threshold N`
(0 disables), `--keep-padding` (do not specialize `is_real = 1`).

## Lean

`--format lean` writes `ZirenDet/Chips/<Chip>.lean`, the prelude `ZirenDet/Basic.lean` and a
root `ZirenDet.lean` under `--lean-out-dir`. For every module `M` the generated file contains a
witness structure `M.W`,
`M.constraints`, `M.inputs`, `M.outputs`, `M.assumed`, the relation `M.rel`, and a theorem
`M.deterministic` saying that two satisfying rows agreeing on their inputs agree on their
outputs. Determinism of the abstract byte-table helpers enters as a hypothesis, never an
axiom, and the closing tactic leaves a `sorry` when it cannot finish, so files always
elaborate and open obligations are the `declaration uses 'sorry'` warnings.

### Where the Lean library is

The generated files do not build on their own. Each one imports `ZirenDet.Basic`,
`ZirenDet.Tactic.Replay` and `ZirenDet.Proof.GadgetProofs`, and the generated proofs name lemmas
of that library (`ZirenDet.bit_cases`, `ZirenDet.GtBytes.gt_bytes_det`,
`ZirenDet.OneHot.onehot_lin_det`, `ZirenDet.OneHot.onehot2_lin_det`, `Keccak.limb16_inj`). The
library, the snippets and the check scripts were `crates/fv/lean4` and now live in
[ProjectZKM/ziren-formal](https://github.com/ProjectZKM/ziren-formal) under
[`Projects/Ziren/ZkmCoreMachine/ZirenDet`](https://github.com/ProjectZKM/ziren-formal/tree/main/Projects/Ziren/ZkmCoreMachine/ZirenDet).
That copy was taken unchanged from Ziren `72bd054c`, and this extractor emits for it. A rename on
either side breaks the other, so change the two together.

ziren-formal pins one Ziren commit, builds this crate from it, and compiles and audits the
generated files there. Its [README](https://github.com/ProjectZKM/ziren-formal/tree/main/Projects/Ziren/ZkmCoreMachine/ZirenDet/README.md)
lists the checks, and the
[description moved with the library](https://github.com/ProjectZKM/ziren-formal/tree/main/Projects/Ziren/ZkmCoreMachine/ZirenDet/lean4/README.md)
covers the theorem shape, the proof automation and how to read the open obligations. Nothing in
this repository compiles a Lean file.

### Snippets

Some modules need a hand-written proof: a `gadget_det` lemma that the replayed derivation cites,
or the proof of a `postconditions` theorem. The extractor reads them from the directory named by
the environment variable `PICUS_SNIPPET_DIR`, one file `<Module>.lean` or
`<Module>_postconditions.lean` per module, and splices them into the chip file. The snippets are
kept in ziren-formal with the library. There is no default directory:

- With `PICUS_SNIPPET_DIR` unset or empty no snippet is read, and the extractor says so on
  standard error.
- A value that is not a directory is an error (exit status 2).
- If a requested file is missing, extraction uses the fallback tactics. Other read errors,
  including invalid UTF-8, report the path and stop extraction (exit status 1). In the default
  mode the extractor renders the entire Lean chip before writing either output. A snippet
  error leaves both the `.picus` and `.lean` files for that chip untouched.
- A module without a snippet keeps the same statements. Its `gadget_det` lemma is not written,
  the steps that would cite it go to the generic tactic chain, and `postconditions` falls back to
  `picus_post`. A step those tactics cannot close prints `PICUS_OPEN` when Lean elaborates the
  file and is admitted with `sorry`. The file still elaborates, and the theorem is then open, not
  proved.

The determinism and selector statements are independent of the proof snippets.

### Regression tests

Build the extractor and use the snippets from the `baseline.ziren_formal` commit in
[`fv-manifest.json`](fv-manifest.json). CI checks out this revision at `.fv/formal`.

```bash
cargo build --locked --release -p zkm-picus
PICUS_SNIPPET_DIR=/path/to/ziren-formal/Projects/Ziren/ZkmCoreMachine/ZirenDet/lean4/snippets \
    python3 crates/fv/picus/scripts/test_picus_cli.py
python3 crates/core/executor/tests/spec_vectors/test_lean_generators.py
```

The CLI tests exercise the CloClz gadget and ShaCompress selector proofs, optional and
unreadable snippets, output paths and analysis mode. The ISA tests check the counts and
SHA-256 digests of both generated files. Ziren keeps its own expectations so the generator
tests can run offline. For an intentional output change, review the generated diff and update
`tests/spec_vectors/test_lean_generators.py` under `crates/core/executor`. When advancing
the Ziren pin in ziren-formal, update the corresponding inputs, counts and digests in
`Projects/Ziren/ZkmCoreMachine/Isa/check.py` and run `make check-vm-isa`.

## Tracking changes to proof inputs

[`fv-manifest.json`](fv-manifest.json) records the extraction of each chip in this tree.
[ziren-formal](https://github.com/ProjectZKM/ziren-formal) replays the Lean proofs at one
specific Ziren commit. CI checks each extraction against the manifest and reports which chips
have changed since that replay.

### Updating a chip

Run the check from the repository root. For an intentional change, open a corresponding
ziren-formal issue or pull request and commit the updated manifest in the same Ziren PR.

```bash
python3 crates/fv/picus/scripts/fv_manifest.py --check
python3 crates/fv/picus/scripts/fv_manifest.py --update \
    --reason "Describe the change" --formal-ref "ziren-formal#NUMBER"
```

Replace `NUMBER` with the issue or pull request number. A full GitHub issue or pull request
URL is also accepted. The PR workflow resolves new references in ProjectZKM/ziren-formal.

| Field | Meaning |
|---|---|
| `baseline.ziren`, `baseline.ziren_formal` | Exact source commit and the commit containing its proof audits. |
| `extractor` | Picus options used for the extraction. Snippets and proof derivation are disabled. |
| `prelude` | SHA-256 of the shared `ZirenDet/Basic.lean`. |
| `chips.<Chip>.modules.<Module>` | Hashes of constraints and helper relations, ports and assumptions, and theorem statements. Includes the list of theorem names. |
| `chips.<Chip>.picus` | SHA-256 of the generated Picus program. |
| `chips.<Chip>.fingerprint` | SHA-256 of the module records and Picus hash. |
| `stale.<Chip>` | Baseline fingerprint (`null` for a new chip) and the reason, formal reference and parent commit for each change. |
| `stale_prelude` | Baseline prelude hash and change history. While present, every chip needs replay. |

Column renumbering changes the fingerprint because proofs refer to generated column names.
The scanner excludes proof bodies and documentation comments. Restoring the original prelude
clears only `stale_prelude`. Any independent chip changes remain visible. With a fixed baseline,
`--check --against BASE_MANIFEST` requires each change to extend the recorded history or restore
the original fingerprint.

### Verifying the baseline

After a successful replay in ziren-formal, use `--rebaseline --ziren REV --ziren-formal REV`
with the two full commit IDs. Check the result with clean checkouts of both pinned commits.

```bash
python3 crates/fv/picus/scripts/fv_manifest.py --verify-baseline \
    --repo /path/to/pinned-Ziren --formal-repo /path/to/pinned-ziren-formal
```

CI runs this verification when the manifest is introduced or changed, on pushes to main,
and in scheduled and manual runs. It requires the formal commit to be on the history of
`main`. The checker reads `sources.json` and the
[replay records](https://github.com/ProjectZKM/ziren-formal/tree/3c78468e4536df69ca77144d2adfbc4860288f48/Projects/Ziren/ZkmCoreMachine/Legacy/Batch)
at the exact formal commit. It rebuilds the pinned extractor, compares the prelude and all
chip fingerprints, and matches each extracted theorem name to one successful audit in
`current.json`, `second.json` or `transfer.json`. Only the selected positive selector proofs
count. The allowed axioms are `propext`, `Classical.choice` and `Quot.sound`.

Proof replay and the correspondence of theorem statements to Lean proofs remain in
ziren-formal. A matching fingerprint records unchanged inputs. Each theorem retains its
own hypotheses and scope.

`scripts/test_fv_manifest.py` tests the scanner and policy. With `--mutations` it edits
three ALU chips in turn, rebuilds, checks that each edit affects exactly one chip, and
restores the original files.

## Adding a chip

1. Make sure `MipsAir::chips()` includes it and `name()` is stable.
2. Derive `PicusAnnotations` on its column struct, mark selectors, add `picus_info()`.
3. Run the extractor on it and read the module interface in the `.picus` file (inputs first,
   then outputs); if a value the chip is responsible for is missing, annotate it as
   `#[picus(output)]`.
4. If the AIR uses a new lookup kind, add its direction to `Emitter::handle_lookup`.
5. Follow [Updating a chip](#updating-a-chip) to record the new chip and its formal reference.
