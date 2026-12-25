# ZirenDet — the Lean 4 half of the formal-verification flow

This Lake project holds the machine-checked part of Ziren's verification collateral. It
answers two questions that testing alone cannot:

1. **Is each chip's constraint system deterministic?** Given everything a row receives from
   other tables, are the values it produces for other tables *forced* by its constraints? A
   chip that is not deterministic admits two satisfying rows with the same inputs and
   different outputs, which means a malicious prover can choose the output.
2. **Does the emulator implement MIPS32r2?** An executable Lean model of the ISA is replayed
   against the same oracle vectors the Rust emulator is checked against, so the oracle, the
   emulator and the model must agree on every vector.

The first is generated from the circuits by the sibling crate
[`crates/fv/picus`](../picus); the second is generated from the specification vectors in
`crates/core/executor/tests/spec_vectors`. Nothing here is written by hand except the
prelude, the tactic and the ISA model.

[`CLAIMS.md`](CLAIMS.md) lists what is proved, what a reader has to trust and what is not covered.

## Why determinism is the right property

Determinism is weaker than functional correctness and much easier to discharge, but it is
what closes the gap that soundness leaves open. An accepting proof implies a *satisfying*
trace. Determinism says a satisfying trace is *unique* given the entry state and the program
image (Theorem "trace uniqueness" in the paper, §5.6): the bus arguments chain the rows, and
determinism of each chip propagates the uniqueness along the chain. Since an honest execution
produces one satisfying trace, uniqueness means it is the only one, and therefore that the
proved output is the emulator's output.

The notion is Picus's, adapted to the interaction language: a row's **inputs** are the tuples
it receives, the instruction it fetches, and the previous values of the addresses it reads;
its **outputs** are the tuples it sends and the new values it writes. Note the polarity — a
program fetch and a previous memory value are *sends* on the bus but *inputs* to the row.

## Layout

| Path | Origin | What it is |
|---|---|---|
| `ZirenDet/Spec/Field.lean` | hand-written, trusted | The field `F = ZMod (2^31 - 2^24 + 1)`. |
| `ZirenDet/Tactic/` | hand-written | The lifting lemmas from `F` to bounded integers and the `picus_det` tactic (`Lib.lean`), the step replay (`Replay.lean`). |
| `ZirenDet/Proof/` | hand-written | Lemmas the gadget proofs of `snippets/` rest on; `Keccak.lean`, a Keccak-f[1600] specification and the proof that the Keccak layer maps compute it, with test vectors in `KeccakVectors.lean`. |
| `ZirenDet/Tactic/Safe.lean` | hand-written | `picus_safe`, a wrapper that catches any runtime failure of the automation and admits the goal, so a generated file always elaborates. |
| `ZirenDet/Basic.lean` | generated | The prelude every generated chip file imports. |
| `ZirenDet/Chips/*.lean` | generated, not committed (72 files, `check/regen_all.sh`) | One file per chip; inside, one *module* per opcode selector, each with its determinism theorem. |
| `ZirenDet/Chips.lean` | generated, not committed | Imports every generated chip file and the bridges built on them. |
| `ZirenDet/Spec/Isa.lean` | hand-written, trusted | Executable MIPS32r2 semantics: `decode`, `step`, `run`. Little-endian, delay slots, `$zero` sink, separate `HI`/`LO`. |
| `ZirenDet/IsaVectors.lean` | generated, not committed | 770 specification vectors replayed through `Isa.run`, each `by decide +kernel`. |
| `ZirenDet/IsaDecode.lean` | generated, not committed | 2275 decodings of real instruction words checked against the emulator's decoder output. |
| `ZirenDet/Bridge/*.lean` | hand-written | The *functional* direction: this chip computes *that* ISA function. One worked example (`AddSub`), still open; it builds against the generated chip files. |

## What a generated theorem looks like

For every module `M` (a chip specialised to one opcode selector) the file defines a witness
structure `M.W` with one field per column, the predicate `M.constraints`, the projections
`M.inputs` / `M.outputs` / `M.assumed`, and:

```lean
theorem M.deterministic
    (h_Aux : ∀ i o o', Aux.rel i o → Aux.rel i o' → o = o')   -- one per byte-table helper
    (w w' : W) (hw : constraints w) (hw' : constraints w')
    (hin : inputs w = inputs w') (hassume : assumed w = assumed w') :
    outputs w = outputs w'
```

Byte-table operations are `opaque rel`s, so their determinism enters as a *hypothesis* of the
caller rather than an axiom.

One chip also takes a fact proved outside its AIR as a hypothesis on both rows. `KeccakSponge`
proves its rounds by sumchecks (`zkm_pcs::keccak_layers`), not by constraints, so each of its
modules has

```lean
def layerRel (w : W) : Prop := Keccak.layerRel [flags…] [state…] [out…]

theorem deterministic (w w' : W) (hw : constraints w) (hw' : constraints w')
    (h_layerRel : layerRel w) (h_layerRel' : layerRel w')
    (hin : inputs w = inputs w') (hassume : assumed w = assumed w') :
    outputs w = outputs w'
```

`Keccak.layerRel` (`ZirenDet/Proof/Keccak.lean`) says the output limbs are four rounds of the layer
maps on the state, and `layerRel_spec` proves that on bits these are Keccak-f rounds. The
generator states the hypothesis from its table `CHOSEN_RELATIONS` (`picus_builder.rs`) and writes
the proof itself; [`CLAIMS.md`](CLAIMS.md) says what is assumed. Columns are named after their provenance
(`in_mem_read_0_val`, `out_mem_write_2_val`, `in_program_op_a_0`), which is what makes the
bridge theorems readable.

## How the automation closes a goal

`picus_det` lifts the statement out of the field. Each column is replaced by an integer
carrying the bound its range fact gives — a bit, a byte, a 16-bit limb, or `[0, p)` when
nothing constrains it — every field equation becomes an exact integer equation once its slack
is shown to vanish under those bounds, and the residue is linear arithmetic over bounded
integers for `omega`. Between the lift and the decision it replays Picus's propagation loop
inside the proof assistant: prove one pair of corresponding columns equal, substitute, resolve
selector bits to constants, and case-split only on selector bits already known to agree.

`picus_safe` wraps every call. A heartbeat overrun or a recursion-depth overflow is caught,
the state is restored and the goal is admitted, so an expensive chip degrades to an open
obligation instead of breaking the build. The budget is an option, in the same thousands unit
as `maxHeartbeats`:

```lean
set_option picus.safeHeartbeats 40000000   -- what the generator emits
```

Set it lower to fail fast while iterating on the tactic. Setting it too low silently converts
every theorem into a `sorry`, so check the count after changing it.

## Building

**Build on a machine with plenty of memory, not a laptop.** Mathlib plus the generated chip files
is tens of gigabytes of elaboration, and a large chip file built as one module has peaked above
200 GB of resident memory. Build the library with `lake`, and check chip files with
`check/check.py`, which splits each into modules built in parallel under a memory gate
(`check/README.md`).

```bash
cd crates/fv/lean4
lake build                      # ZirenDet: the library and the gadget proofs
```

Point `ELAN_HOME` and `XDG_CACHE_HOME` at a disk with room when the home filesystem is small, and
put `$ELAN_HOME/bin` on `PATH` in non-interactive shells, or `lake` cannot find or re-downloads
the toolchain. Keep the project and Mathlib's compiled files on a local or in-memory disk: every
module loads them, which takes about 3 s there and close to a minute from a network disk.

The chip files are generated, not committed. `check/regen_all.sh OUT` writes all of them, with
their gadget snippets, under `OUT`; `zkm-picus --chip NAME --format lean --derive --lean-out-dir
crates/fv/lean4` writes one into this project. To work on one chip, build its module alone (the
files are independent), or check a large one in parallel with `check/check.py`:

```bash
lake build ZirenDet.Chips.AddSub
```

Kill a runaway file by explicit PID (`ps -o pid,rss,args -C lean --sort=-rss`). Never
`pkill -f lean`: the pattern can match the shell that launched the build and take down the
other files with it.

## Reading the result

Every theorem statement compiles; an unproved one carries an explicit `sorry` and surfaces as
a warning. The count of open obligations is therefore a grep over the build log:

```bash
grep -c "declaration uses 'sorry'" build.log        # open obligations
grep -n  "declaration uses 'sorry'" build.log       # and where they are
```

Open obligations fall into a few families, and the family matters more than the count:

- **Integer units** whose constraints multiply by `2^24` or `2^32` and are only meaningful
  modulo `p` — multiply, the conditional moves, the memory-argument units. The integer lifting
  does not model these, so the tactic cannot close them as written.
- **Accelerator units** above the size threshold: the same theorem at one to five thousand
  conjuncts.
- **Comparison case-splits** introduced by the byte-table summaries, which the tactic does not
  yet handle.
- **Timeouts**, admitted by `picus_safe`.

An open obligation is not a known bug. It is an unchecked claim, and the four families above
say which kind of work would close it.

## Regenerating

The generated groups have separate generators. Regenerate after any change to the corresponding
source of truth.

```bash
# 1. chip determinism theorems, after any AIR change: regenerate all chip files (with their
#    generated gadget snippets), then check the chips that changed
cargo build -r -p zkm-picus
SNIPPET_TOOLS=/path/to/snippets/tools crates/fv/lean4/check/regen_all.sh /scratch/regen
LEAN_PROJECT=/path/to/lake/project crates/fv/lean4/check/check.py \
    /scratch/regen/ZirenDet/Chips/DivRem.lean /scratch/divrem SpDivRem

# 2. ISA conformance checks, after changing the ISA model, the instructions or the vectors
#    SPEC_LEAN_PER_INSTRUCTION defaults to 2; use 10 for the full 770-example set
SPEC_LEAN_PER_INSTRUCTION=10 python3 crates/core/executor/tests/spec_vectors/gen_lean.py
python3 crates/core/executor/tests/spec_vectors/gen_decode.py
cd crates/fv/lean4 && lake build ZirenDet.IsaVectors ZirenDet.IsaDecode
```

The two scripts write `ZirenDet/IsaVectors.lean` and `ZirenDet/IsaDecode.lean`, which are not
committed and which `lake build` alone does not check. Look at the counts they print (770 and
2275): a truncated vector set looks exactly like a successful run.

## After a constraint change

A chip's determinism theorem is extracted from the same constraint description the prover
evaluates, so changing a chip's AIR changes its statement, and the proofs have to follow. The flow
is regenerate, check, and, if a statement no longer holds, treat it as a finding: either the
constraints are fixed, or the value the prover chooses is declared a free value of the statement
(the three soundness gaps in the paper's findings table were found this way).

What makes this manual today:

- **Indices.** The analyser names columns by position (`w.v123`), and so do the hand-written
  parts: the `DivRem` and `Global` snippets and their generators. A column added or
  moved breaks them although nothing proved has changed.
- **Gadget shapes.** Each snippet generator recognises its gadget by the shape of the extracted
  constraints; a gadget whose internal layout changes no longer matches, and the generator has to
  be edited. Moving columns or adding unrelated constraints needs no edit.
- **Coverage evidence.** The chip files and checker receipts are kept outside Git. The completed
  check contains 104 kernel-checked determinism theorems over 57 chips; three preprocessed tables
  and two SHA-256 control chips are excluded. After a constraint or generator change, regenerate
  and recheck the affected proofs. CI does not check whether archived proof coverage is current.

Maintaining coverage and improving the extraction:

1. **Regenerate and check after changes.** Keep the regenerated sources and strict checker receipts
   together outside Git. The generator files also stay outside Git; select their directory with
   `SNIPPET_TOOLS` when running `check/regen_all.sh`. A receipt identifies the checked source by
   its hash and records the theorem list and Lean build inputs.
2. **Stable column names.** The `AlignedBorrow` derive emits each chip's column names (field paths
   such as `frame.op_a_access.prev_value[2]`), and the analyser uses them, so snippets refer to
   names rather than positions.
3. **Gadget lemmas.** Each gadget type registers its instances through the `annotate` hook, its
   determinism is one library lemma, and a chip's snippet instantiates it; a gadget that changes
   internally changes one lemma, not a generator.

`check/` stays independent of any chip: `check.py` applies a table of rewrites selected by the
theorem they target, and the chip-specific snippet recipes live with the generators
(`recipes.tsv`).

### Pinning the statements

A closed theorem is only as strong as its statement, and the statement is generated. A
regeneration, a generator or snippet edit, or an extractor change can weaken it (a value moved
into `assumed`, an output dropped, an input added, a new helper hypothesis) while every chip
still has the same number of theorems. `check/pin_statements.py` compares what each statement
says, for every module of every chip file, between a regeneration of the base commit and one of
the change. Neither the chip files nor their manifests are committed:

```bash
# in a checkout of the base commit, then in one of the change
SNIPPET_TOOLS=/path/to/snippets/tools crates/fv/lean4/check/regen_all.sh /scratch/base
SNIPPET_TOOLS=/path/to/snippets/tools crates/fv/lean4/check/regen_all.sh /scratch/new
python3 crates/fv/lean4/check/pin_statements.py compare \
    /scratch/base/ZirenDet /scratch/new/ZirenDet                    # exit 1 on a weakening
```

`snapshot DIR` writes the manifest of one regeneration, which `compare` takes in place of a
directory.

For each module the manifest records the `deterministic` and `postconditions` statements (their
binders, the `h_*` helper hypotheses and the conclusion, or the postcondition conjuncts), the
`inputs`, `outputs` and `assumed` ports, which ports share one column, the `rel` and interface
definitions, and the declaration of each opaque helper relation, each with a hash. A port is
written `provenance <- column`: the lookup it comes from and the name of the column that carries
it (`derived` for an expression the extractor names), so renumbering or inserting columns changes
nothing that is pinned. Constraint bodies, the witness layout and the proof lemmas change with
every AIR edit; their hashes and counts are recorded for information only. The constraints are
the AIR itself and every proof is re-checked against them: dropping a constraint weakens the
theorem's hypotheses, which makes the claim harder to prove, not weaker.

**Source-binding receipt (manifest format 2).** For each labeled port, the snapshot also records
the field's first-occurrence identity in the *entire* generated constraint expression, plus a
SHA-256 of that expression after consistently renumbering its variables on first use. When the
full normalized expressions agree, a port moved to a different source-constrained field now
requires review even if both fields have the same base name. Mere generated field renumbering
and adding an unused field do not change these receipts. This is an exact source-binding check,
**not** a proof that a flagged swap is semantically weakening or an equivalence check across
different constraints. Constraint edits remain informational under the existing policy; source
binding identities are not compared when the full normalized constraints differ. Fields absent
from all constraints have no such identity.

`compare` classifies each difference:

| Class | Differences |
|---|---|
| WEAKENING (exit 1) | a module or a pinned theorem removed; `inputs` or `assumed` gained a port; `outputs` lost a port; a port now carried by a different column, source-constrained field under unchanged normalized constraints, or now sharing a column with another port; a positional `inputs`, `outputs`, or `assumed` list reordered; a helper hypothesis added; binders, conclusion or interface definitions changed; a postcondition conjunct lost; a helper relation redefined; an `axiom` declared |
| INFO (exit 0) | a module, theorem or helper added, a helper removed; the opposite port, sharing and hypothesis changes, which strengthen the statement; constraint bodies, range facts and helper calls; witness columns added, removed or renamed one to one; proof lemmas and snippet sections |

A weakening is not necessarily wrong, but it changes what is proved, so it needs a reviewer who
reads the reported difference against the AIR change that caused it: a dropped output must no
longer be sent anywhere, a selector split must cover the module it replaces, and a port moved to
another column must carry the same value on every satisfying row. Coordinated reordering of
port labels and fields must also be reviewed: `rel` consumes positional `List F` values, and
the origin labels are metadata rather than a replacement for list positions. A pull
request that changes a chip's AIR, the extractor or a snippet states the result of `compare`,
with that review when it reports a weakening. `snapshot` of a regeneration is byte-identical for
identical checkout and snippet inputs.

## Known limits

- **Determinism, not correctness.** A closed theorem says the chip has *one* behaviour, not
  that it is the *right* one. The `Bridge/` files state the right-behaviour direction against
  `ZirenDet.Isa`; only the `AddSub` example exists, and it is still `sorry`. Completing the
  bridge for every chip is what would turn the flow into machine-checked functional
  correctness of the arithmetisation.
- **The trace-uniqueness theorem is on paper.** The per-chip theorems here are its premises.
  The two bus lemmas and the induction that composes them are written in the paper (§5), not
  in Lean.
- **The recursion machine is out of scope.** Nothing here covers the leaf, compose, shrink or
  wrap programs.
- **The ISA model is checked, not proved.** `Isa.lean` agrees with the oracle on 770 vectors
  and with the emulator's decoder on 2275 words. That is conformance evidence, not a proof
  that the model is the specification.
