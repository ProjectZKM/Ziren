# What is proved, and what to read to trust it

A theorem is worth as much as its statement. This page lists the claims, the text a reader has to
trust, and what no theorem here covers. Everything else in this project is checked by Lean.

## Claims

| Claim | Where it is stated | How it is checked |
|---|---|---|
| **Each chip is deterministic.** Two rows that satisfy a module's constraints and agree on its inputs (and on the values it assumes) agree on its outputs. 131 theorems over the 72 chips of the MIPS machine. | `theorem deterministic` of each module of a generated chip file | `check/check.py`, one receipt per chip |
| **The selectors are well formed.** Each selector column of a chip is boolean and the constraints give the shape its modules assume. 29 theorems. | `theorem postconditions` | the same |
| **The Keccak layer maps compute Keccak-f.** On bits, with flag `i` set, the four rounds of the layer maps are Keccak-f[1600] rounds `4i … 4i+3`, as FIPS 202 writes them. | `round4_spec`, `layerRel_spec` in `ZirenDet/Proof/Keccak.lean` | `lake build` |
| **The ISA model agrees with the test vectors**, 770 programs, and with the emulator's decoder on 2275 instruction words. | `ZirenDet/IsaVectors.lean`, `ZirenDet/IsaDecode.lean` (generated) | `lake build` of the two files |

A chip passes only if its theorems rest on `propext`, `Classical.choice` and `Quot.sound`, Lean's
standard axioms. The ISA checks are evaluated by Lean's kernel, not by compiled code.

### Keccak

`ZirenDet/Proof/Keccak.lean` holds:

- `Spec`: Keccak-f[1600] as FIPS 202 writes it: θ, ρ, π, χ, ι on `A x y z`, the round constants
  from the LFSR `rc`, the rotations from the `ρ` walk.
- The three layer maps of `layer_outputs_with` (`crates/pcs/src/keccak_layers`) over `F`: `xorF`
  (`a + b − 2ab`), `parityL`, `thetaL`, `chiL` (χ with ι), and `round4`, `outLimb`, `layerRel`.
  They are written as the Rust code writes them, with its tables.
- Proved by the kernel: the Rust tables are the FIPS ones (`RC_spec`, `R_spec`), and `source`
  is the ρ/π table the Rust code fills (`source_fill`, `source_fill_covers`), each by `decide` over
  its finite index set. The per-bit steps are proved symbolically (`xorF_ofBool`, `andn_ofBool`,
  `iotaF_onehot`), then each layer (`column_embed`, `theta_embed`, `chi_embed`), one round
  (`roundL_embed`) and four (`round4_embed`, `round4_spec`) for every state of bits, not by
  evaluation.
- Checked by evaluation only (`#guard`, `ZirenDet/Proof/KeccakVectors.lean`): the XKCP vectors of
  Keccak-f[1600] on `Spec.keccakF`, twice, and on the layer maps over `F`, six rows from the zero
  state, down to the 100 output limbs.

That the Lean layer maps are the Rust ones is a matter of reading the two side by side; no
theorem relates them, and the test vectors are the evidence beyond that.

## What a reader has to trust

- `ZirenDet/Spec/Field.lean`: the field.
- `ZirenDet/Spec/Isa.lean`: the ISA model.
- `crates/fv/picus`: that the generated `constraints`, `inputs`, `outputs` and `assumed` of a chip
  are those of its AIR. A port is named after the lookup it comes from.
- Lean's kernel.

`ZirenDet/Tactic` and `ZirenDet/Proof` need no trust: they can only fail to prove something. The
one exception to keep in mind is a statement that uses a definition from them. Only the
`KeccakSponge` statements do: they assume `Keccak.layerRel`, below. A wrong definition there can
weaken those theorems, which is why `layerRel_spec` says what it means on bits.

## Assumed values

`ShaCompressControl` takes its 32 `initial_state` bytes as given. The first eight rows of
`ShaCompress` bind them to memory. That step is an argument about the two chips together and is not
a theorem here.

`KeccakSponge` takes a relation as given. Its AIR only makes the 1,600 state bits and six flags
boolean, with at most one flag set; nothing in it fixes the 100 output limbs. Each of its six
modules (one per flag) assumes, on both rows, the layer relation `layerRel w`: the limbs are those
of `round4` of the state with the row's flags. Under it and the AIR the outputs are forced. A padding
row, with no flag set, sends and receives nothing and has no module.

The relation is what the twelve layer sumchecks and the zerocheck slot that binds them to the
committed columns prove for every row below the chip's height (`zkm_pcs::keccak_layers`). Their
soundness is not proved here: there is no machine-checked statement of the sumcheck reduction, and
these files do not claim one.

## Theorems that say little

In three chips every output is itself an input or an assumed value, so determinism holds whatever
the constraints are: `MemoryBump`, `ShaCompressControl` and `ShaExtendControl`. Their constraints
matter to other properties, and removing one would not be noticed here.

## Do the constraints matter?

`check/controls.py` answers that per constraint. For a module it finds an honest row, which shows
the theorem is not vacuous, and for each constraint two rows that satisfy all the others and agree
on the inputs but not on the outputs. Lean's kernel checks each pair. It covers 48 modules and
shows 1497 of their 2696 constraints to be needed. The others are open: some are implied by the
rest or by the inputs, for some the search found no pair. Modules that call an abstract helper and
the largest chips are not covered yet, and the `KeccakSponge` modules are skipped: their outputs are
fixed by the assumed relation, which the search does not model.

## Not covered

- **Balance of the lookup buses**, including memory and the lookups between shards. The per-chip
  theorems are premises of the trace-uniqueness argument, which is on paper.
- **Correctness.** One behaviour is not the same as the right behaviour (README, "Known limits").
- **The recursion programs and the wrap circuit.**
- **The helper relations** (`byte_and` and the like) are assumed to be functions of their inputs;
  the byte table is preprocessed and part of the verifying key.
- **The Keccak sumchecks.** That the layer sumchecks and the binding slot prove `layerRel` on every
  row (above), and that the Lean layer maps are those of the Rust code.
