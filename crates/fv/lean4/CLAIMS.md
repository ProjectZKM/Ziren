# What is proved, and what to read to trust it

A theorem is worth as much as its statement. This page lists the claims, the text a reader has to
trust, and what no theorem here covers. Everything else in this project is checked by Lean.

## Claims

| Claim | Where it is stated | How it is checked |
|---|---|---|
| **Each chip is deterministic.** Two rows that satisfy a module's constraints and agree on its inputs (and on the values it assumes) agree on its outputs. 126 theorems over the 72 chips of the MIPS machine. | `theorem deterministic` of each module of a generated chip file | `check/check.py`, one receipt per chip |
| **The selectors are well formed.** Each selector column of a chip is boolean and the constraints give the shape its modules assume. 28 theorems. | `theorem postconditions` | the same |
| **The ISA model agrees with the test vectors**, 770 programs, and with the emulator's decoder on 2275 instruction words. | `ZirenDet/IsaVectors.lean`, `ZirenDet/IsaDecode.lean` (generated) | `lake build` of the two files |

A chip passes only if its theorems rest on `propext`, `Classical.choice` and `Quot.sound`, Lean's
standard axioms. The ISA checks are evaluated by Lean's kernel, not by compiled code.

## What a reader has to trust

- `ZirenDet/Spec/Field.lean`: the field.
- `ZirenDet/Spec/Isa.lean`: the ISA model.
- `crates/fv/picus`: that the generated `constraints`, `inputs`, `outputs` and `assumed` of a chip
  are those of its AIR. A port is named after the lookup it comes from.
- Lean's kernel.

`ZirenDet/Tactic` and `ZirenDet/Proof` need no trust: they can only fail to prove something. The
one exception to keep in mind is a statement that uses a definition from them; the determinism
statements do not.

## Assumed values

One chip assumes something about its rows: `ShaCompressControl` takes its 32 `initial_state` bytes
as given. The first eight rows of `ShaCompress` bind them to memory. That step is an argument about
the two chips together and is not a theorem here.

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
the largest chips are not covered yet.

## Not covered

- **Balance of the lookup buses**, including memory and the lookups between shards. The per-chip
  theorems are premises of the trace-uniqueness argument, which is on paper.
- **Correctness.** One behaviour is not the same as the right behaviour (README, "Known limits").
- **The recursion programs and the wrap circuit.**
- **The helper relations** (`byte_and` and the like) are assumed to be functions of their inputs;
  the byte table is preprocessed and part of the verifying key.
