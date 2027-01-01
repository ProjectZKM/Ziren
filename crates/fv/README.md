# `fv` — formal verification of the Ziren machine

One component lives here. The Lean half lives in another repository.

| Component | Where | What it does |
|---|---|---|
| [`picus/`](picus) | this repository, Rust (`zkm-picus`) | Reads every chip's AIR and emits determinism obligations, as `.picus` programs for the Picus solver and as Lean 4 files. |
| `ZirenDet` | [ProjectZKM/ziren-formal](https://github.com/ProjectZKM/ziren-formal), [`Projects/Ziren/ZkmCoreMachine/ZirenDet`](https://github.com/ProjectZKM/ziren-formal/tree/main/Projects/Ziren/ZkmCoreMachine/ZirenDet), Lean 4 + Mathlib | The library the generated Lean files import, the hand-written gadget and selector proofs (snippets), the check scripts, and the executable MIPS32r2 model. ziren-formal discharges the obligations and checks the model against the emulator's specification vectors. |

[`picus/fv-manifest.json`](picus/fv-manifest.json) tracks extracted constraints, ports,
theorem statements and the shared Lean prelude. CI checks changes against the pinned
[ziren-formal](https://github.com/ProjectZKM/ziren-formal) replay records. See
[Tracking changes to proof inputs](picus/README.md#tracking-changes-to-proof-inputs).

The Lean project used to be `crates/fv/lean4`. It was moved to ziren-formal unchanged, and this
repository no longer builds or checks any Lean file. ziren-formal pins one Ziren commit, runs the
extractor of that commit and replays the proofs; its
[README](https://github.com/ProjectZKM/ziren-formal/tree/main/Projects/Ziren/ZkmCoreMachine/ZirenDet/README.md) says what is checked and
the [upstream description](https://github.com/ProjectZKM/ziren-formal/tree/main/Projects/Ziren/ZkmCoreMachine/ZirenDet/lean4/README.md)
says what the theorems state and why.

The extractor is run from the repository root. Start with [`picus/README.md`](picus/README.md)
for how the obligations are produced.

The generator scripts next to the specification vectors,
`crates/core/executor/tests/spec_vectors/gen_lean.py` and `gen_decode.py`, write the two Lean
files that replay those vectors and the executor's decoding through the MIPS32r2 model. They take
the output path as their argument, and ziren-formal checks the result with `make check-vm-isa`.
