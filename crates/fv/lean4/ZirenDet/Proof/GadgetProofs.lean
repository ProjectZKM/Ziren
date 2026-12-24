import ZirenDet.Proof.LeadingOne
import ZirenDet.Proof.DivRem
import ZirenDet.Proof.CanonicalWord
import ZirenDet.Proof.CanonicalLimbs
import ZirenDet.Proof.FieldOp
import ZirenDet.Proof.Primes
import ZirenDet.Proof.Edwards
import ZirenDet.Proof.Keccak
import ZirenDet.Proof.OneHot
import ZirenDet.Proof.GtBytes

/-!
# Gadget proofs (hand-maintained)

The libraries the hand-written proofs of `snippets/` rest on.  A snippet is spliced into a
generated chip file before its determinism theorem and proves `gadget_det`, which the replayed
derivation uses at the steps the analyser took from a gadget summary.
-/
