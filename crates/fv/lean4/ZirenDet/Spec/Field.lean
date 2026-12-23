import Mathlib

/-!
# The field of the constraints

Every column of a chip is an element of `F`, and every constraint is an identity or a bound on
`ZMod.val` over it.  This file and the generated definitions are all that a determinism statement
refers to.
-/

namespace ZirenDet

/-- The KoalaBear prime `2^31 - 2^24 + 1`. -/
abbrev KB : ℕ := 2130706433

-- `KB` is prime; the `norm_num` certificate for a 31-bit prime needs a deeper kernel recursion
-- limit than the default (it checks in about 3 s).
set_option maxRecDepth 100000 in
instance : Fact (Nat.Prime KB) := ⟨by norm_num⟩

/-- The base field of every Ziren AIR. -/
abbrev F := ZMod KB

end ZirenDet
