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
cargo run -p zkm-picus -- --chip AddSub --picus-out-dir picus_out --lean-out-dir crates/fv/lean4
cargo run -p zkm-picus -- --all --format lean --lean-out-dir crates/fv/lean4
```

Options: `--assume-selectors-deterministic`, `--shrcarry-summary abstract|precise`,
`--column-output-mode interactions-only|all-non-inputs-are-outputs`, `--reify-threshold N`
(0 disables), `--keep-padding` (do not specialize `is_real = 1`).

## Lean

`--format lean` writes into [`crates/fv/lean4`](../lean4), a Lake project pinned to Mathlib
`v4.33.1`. For every module `M` the generated file contains a witness structure `M.W`,
`M.constraints`, `M.inputs`, `M.outputs`, `M.assumed`, the relation `M.rel`, and a theorem
`M.deterministic` saying that two satisfying rows agreeing on their inputs agree on their
outputs. Determinism of the abstract byte-table helpers enters as a hypothesis, never an
axiom, and the closing tactic leaves a `sorry` when it cannot finish, so files always
elaborate and open obligations are the `declaration uses 'sorry'` warnings.

That project's [README](../lean4/README.md) covers the theorem shape, the proof automation,
how to build it on the GPU box, and how to read the open obligations. Builds never run on the
dev host.

## The manifest: which chips the proofs still cover

The determinism proofs are kept in [ziren-formal](https://github.com/ProjectZKM/ziren-formal),
which pins one Ziren commit. A proof says nothing about a chip whose constraints changed after
that commit, so [`fv-manifest.json`](fv-manifest.json) records a fingerprint of what this
extractor writes for every chip, and CI (`.github/workflows/fv.yml`) fails a pull request whose
chips no longer match it.

```bash
cargo build --release -p zkm-picus
python3 crates/fv/picus/scripts/fv_manifest.py --check          # what CI runs
python3 crates/fv/picus/scripts/fv_manifest.py --update \
    --reason "why the constraints changed" --formal-ref <issue or PR in ziren-formal>
```

| Field | Meaning |
|---|---|
| `baseline.ziren`, `baseline.ziren_formal` | The Ziren commit ziren-formal pins, and the ziren-formal commit whose proofs were checked against it. |
| `extractor` | The `zkm-picus` runs the fingerprints come from: `--all`, then the chips extracted with other options. No snippet and no `--derive`, so only the AIR and the extractor decide the output. |
| `prelude` | SHA-256 of the generated `ZirenDet/Basic.lean`. |
| `chips.<Chip>.modules.<Module>` | SHA-256 of the module's `constraints` (witness structure, `constraints*`, `rel`, helper relations), of its `ports` (origins, `in_*`, `out_*`, `inputs`, `outputs`, `assumed`) and of its `statements` (each theorem up to `:=`); `theorems` lists them. |
| `chips.<Chip>.picus` | SHA-256 of the chip's `.picus` program. |
| `chips.<Chip>.fingerprint` | SHA-256 of the two entries above. |
| `stale.<Chip>` | A chip that differs from what was proved: `proved_fingerprint` (its fingerprint at the baseline, `null` for a new chip) and `changes`, one entry per update with its `reason`, the `ziren_formal` reference and the commit the update was made on. |

The text is hashed as generated. A renumbered variable changes the fingerprint, because the proofs
name the variables; a proof body or a comment does not. Nothing depends on the checkout path.

A chip that is not under `stale` has the fingerprint it had at `baseline.ziren`. `--update` keeps
that true: it lists every chip it changes and needs a reason. `--check --against BASE` (the target
branch's manifest, in CI) refuses a fingerprint that changed without a new `stale` entry. The list
is cleared only by `--rebaseline --ziren REV --ziren-formal REV`, once ziren-formal has replayed
its proofs at `REV` and pins it; the nightly job runs `--verify-baseline` on a checkout of the
baseline and compares the pin with ziren-formal's `sources.json`.

`scripts/test_fv_manifest.py` tests the script; with `--mutations` it edits three ALU chips in
turn, rebuilds, and requires that the check names exactly the edited chip.

## Adding a chip

1. Make sure `MipsAir::chips()` includes it and `name()` is stable.
2. Derive `PicusAnnotations` on its column struct, mark selectors, add `picus_info()`.
3. Run the extractor on it and read the module interface in the `.picus` file (inputs first,
   then outputs); if a value the chip is responsible for is missing, annotate it as
   `#[picus(output)]`.
4. If the AIR uses a new lookup kind, add its direction to `Emitter::handle_lookup`.
5. Run `scripts/fv_manifest.py --update --reason "new chip"`: the chip is listed under `stale`
   until ziren-formal proves it.
