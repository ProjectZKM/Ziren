# Hand-written gadget proofs

A file `<Module>.lean` here is spliced by `zkm-picus --format lean` into the generated chip file
of that module, before its determinism theorem.  It proves

    theorem gadget_det (w w' : W) (hw : constraints w) (hw' : constraints w')
        (hin : inputs w = inputs w') : w.v… = w'.v… ∧ …

for the columns the analyser took from a gadget summary, and the replayed derivation uses it at
those steps.  The placeholders `%OPEN_W%`, `%OPEN_W'%`, `%OPEN_HW%`, `%OPEN_HW'%` are replaced
by the patterns that split the witnesses into fields `x…`, `y…` and the constraint sets into
conjuncts `c…`, `d…`.  `%PROJ_Cn%` and `%PROJ_Dn%` are replaced by the projection of conjunct
`n` out of `hw` and `hw'`, for a snippet that keeps both witnesses whole.

The snippets name constraints by index, so they follow the chip's AIR: regenerate them after
any change to it. The generators and recipes in `tools/` are not kept in the repository;
they are distributed with the archived snapshot of the checked files
(`src/crates/fv/lean4/snippets/tools`). Set `SNIPPET_TOOLS` to that directory when running
`../check/regen_all.sh`. Regenerate the snippets and recheck the chip proofs after changes to
the constraints or generator inputs.

The [archived snapshot](https://zkm-toolchain.s3.amazonaws.com/fv/ziren-fv-lean-20261001b.tar.gz)
contains all generator sources, but omitted `divrem_reference.txt`. After extracting it,
reconstruct that generated reference from the archived division constraints:

```bash
export SNIPPET_TOOLS=/path/to/ziren-fv-lean-20261001b/src/crates/fv/lean4/snippets/tools
python3 - /path/to/ziren-fv-lean-20261001b/generated/DivRem.lean <<'PY'
import os, sys
from pathlib import Path
module = Path(sys.argv[1]).read_text().split('namespace DivRem_is_div\n', 1)[1]
block = module.split('def constraints_0 (w : W) : Prop :=\n', 1)[1].split('\ndef constraints ', 1)[0]
lines = [line.strip() for line in block.splitlines() if line.strip() and not line.startswith('def ')]
Path(os.environ['SNIPPET_TOOLS'], 'divrem_reference.txt').write_text(
    '\n'.join(f'c{i}: {line}' for i, line in enumerate(lines)))
PY
```

This recreates the reference from the archived constraints; no generated tools or snippets need to
be committed.

- `CloClz_is_clz.lean` rests on `ZirenDet/Proof/LeadingOne.lean` and needs
  `--shrcarry-summary precise` (the default `abstract` summary has fewer conjuncts, so its
  `row_spec` names conjuncts that do not exist).
- `DivRem_is_*.lean` rest on `ZirenDet/Proof/DivRem.lean` and are produced by
  `tools/gen_divrem.py <split chip file> <1 signed | 0 unsigned> <out>`; `tools/mktest.py`
  builds a file that checks one snippet without the replayed derivation.

The field-operation, point and decompression snippets (`Bn254*`, `Bls12381*`, `Bls12831*`,
`Secp256k1*`, `Secp256r1*`, `Ed*`, `Uint256MulMod`, `*FpOpAssign_is_*`) are generated from the
chip files by `tools/gen_field.py`, `tools/gen_fpop.py`, `tools/gen_u256.py`,
`tools/gen_decompress.py`, `tools/gen_decompress_lex.py` and `tools/gen_eddecompress.py`.  At
0.5-9 MB each they are not kept here: `../check/regen_all.sh` generates every one from its chip's
module, its table naming the generator, module and arguments of each, and then the chip files.
- `EdDecompress.lean` rests on `ZirenDet/Proof/Edwards.lean` and `ZirenDet/Proof/FieldOp.lean`; produce it with
  `tools/gen_eddecompress.py <chip module file> <out>`.  Its `gadget_det` also determines the square
  root and its negation (the analyser takes those columns from the gadget), and the chip file needs
  `PICUS_BUDGET_S` above the 60 s default on a loaded machine (the analysis takes ~70 s).
- `KeccakSponge` has no snippet.  Its determinism proofs are written by the generator itself
  (`keccak_layers_proof` in `crates/fv/picus/src/lean.rs`) from `Keccak.limb16_inj` and the
  layer relation the statement assumes (`ZirenDet/Proof/Keccak.lean`).  `tools/gen_keccak.py` was
  for the earlier 24-row chip: drop its line from `recipes.tsv`, or `regen_all.sh` stops there.
- `top_postconditions.lean` holds hand-written proofs of the `postconditions` theorem of a chip's
  `top` module (`ShaCompress`, `MiscInstrs`, `Bls12381FpOpAssign`, `CloClz`, `AddSub`/`AddSubImm`,
  `DivRem`, `LoadNarrow`, `LoadWord`, `MemoryUnaligned`, `KeccakSponge`), where the generated proof runs out of its
  tactic budget and would be admitted; the generator uses a proof only
  when its statement is exactly the generated one.
