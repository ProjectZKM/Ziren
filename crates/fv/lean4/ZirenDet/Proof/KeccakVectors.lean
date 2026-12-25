import ZirenDet.Proof.Keccak

/-!
# Keccak test vectors

The XKCP intermediate values of Keccak-f[1600] (`KeccakF-1600-IntermediateValues.txt`, the
vectors the `keccak` crate's tests use): the permutation of the zero state, and of that.

`Spec.keccakF` is checked on both, and the layer maps over `F`, six rows of four rounds, on the
first, down to the output limbs.  These are `#guard`s: Lean evaluates them, the kernel does not
check them.  The theorems of `Keccak.lean` do not depend on them.
-/

namespace ZirenDet.Keccak.Vectors

open ZirenDet ZirenDet.Keccak

/-- The zero state, permuted. -/
def first : List ℕ :=
  [0xF1258F7940E1DDE7, 0x84D5CCF933C0478A, 0xD598261EA65AA9EE, 0xBD1547306F80494D,
   0x8B284E056253D057, 0xFF97A42D7F8E6FD4, 0x90FEE5A0A44647C4, 0x8C5BDA0CD6192E76,
   0xAD30A6F71B19059C, 0x30935AB7D08FFC64, 0xEB5AA93F2317D635, 0xA9A6E6260D712103,
   0x81A57C16DBCF555F, 0x43B831CD0347C826, 0x01F22F1A11A5569F, 0x05E5635A21D9AE61,
   0x64BEFEF28CC970F2, 0x613670957BC46611, 0xB87C5A554FD00ECB, 0x8C3EE88A1CCF32C8,
   0x940C7922AE3A2614, 0x1841F924A2C509E4, 0x16F53526E70465C2, 0x75F644E97F30A13B,
   0xEAF1FF7B5CECA249]

/-- `first`, permuted. -/
def second : List ℕ :=
  [0x2D5C954DF96ECB3C, 0x6A332CD07057B56D, 0x093D8D1270D76B6C, 0x8A20D9B25569D094,
   0x4F9C4F99E5E7F156, 0xF957B9A2DA65FB38, 0x85773DAE1275AF0D, 0xFAF4F247C3D810F7,
   0x1F1B9EE6F79A8759, 0xE4FECC0FEE98B425, 0x68CE61B6B9CE68A1, 0xDEEA66C4BA8F974F,
   0x33C43D836EAFB1F5, 0xE00654042719DBD9, 0x7CF8A9F009831265, 0xFD5449A6BF174743,
   0x97DDAD33D8994B40, 0x48EAD5FC5D0BE774, 0xE3B8C8EE55B7B03C, 0x91A0226E649E42E9,
   0x900E3129E7BADD7B, 0x202A9EC5FAA3CCE8, 0x5B3402464E1C3DB6, 0x609F4E62A44C1059,
   0x20D06CD26A8FBF5C]

/-- A state from its 25 lanes, lane `5y + x`. -/
def ofWords (l : List ℕ) : Spec.Lanes := fun x y z => (l.getD (5 * y + x) 0).testBit z

/-- A state as 1,600 bits, index `bit(x, y, z)`. -/
def toArr (A : Spec.Lanes) : Array Bool :=
  Array.ofFn (n := 1600) fun k => A ⟨k / 64 % 5, by omega⟩ ⟨k / 64 / 5, by omega⟩ ⟨k % 64, by omega⟩

/-- The state of 1,600 bits. -/
def ofArr (a : Array Bool) : Spec.Lanes := fun x y z => a.getD (bit x y z) false

theorem ofArr_toArr (A : Spec.Lanes) : ofArr (toArr A) = A := by
  funext x y z
  have hk : bit x y z < 1600 := by unfold bit; omega
  obtain ⟨h1, h2, h3⟩ := coords_bit x y z x.isLt y.isLt z.isLt
  simp only [ofArr, toArr, Array.getD_eq_getD_getElem?, Array.getElem?_ofFn, hk, dite_true,
    Option.getD_some]
  congr 1 <;> simp [Fin.ext_iff, h1, h2, h3]

/-- `Spec.rounds`, with the state stored between rounds. -/
def roundsArr (first : ℕ) : ℕ → Array Bool → Array Bool
  | 0, a => a
  | n + 1, a => roundsArr (first + 1) n (toArr (Spec.round first (ofArr a)))

theorem roundsArr_spec (first n : ℕ) (A : Spec.Lanes) :
    ofArr (roundsArr first n (toArr A)) = Spec.rounds first n A := by
  induction n generalizing first A with
  | zero => exact ofArr_toArr A
  | succ n ih => simp only [roundsArr, Spec.rounds, ofArr_toArr, ih]

#guard roundsArr 0 24 (toArr (ofWords (List.replicate 25 0))) == toArr (ofWords first)
#guard roundsArr 0 24 (toArr (ofWords first)) == toArr (ofWords second)

/-- One round of the layer maps, `roundL t` with flag `i` set, with the state stored. -/
def roundArrF (t i : ℕ) (a : Array F) : Array F :=
  Array.ofFn (n := 1600) fun k => roundL t (onehot i) (fun m => a.getD m 0) k

/-- Row `i`: four rounds. -/
def rowArrF (i : ℕ) (a : Array F) : Array F :=
  roundArrF 3 i (roundArrF 2 i (roundArrF 1 i (roundArrF 0 i a)))

theorem roundArrF_getD (t i : ℕ) (a : Array F) (k : ℕ) (hk : k < 1600) :
    (roundArrF t i a).getD k 0 = roundL t (onehot i) (fun m => a.getD m 0) k := by
  simp [roundArrF, Array.getD_eq_getD_getElem?, hk]

theorem rowArrF_getD (i : ℕ) (a : Array F) (k : ℕ) (hk : k < 1600) :
    (rowArrF i a).getD k 0 = round4 (onehot i) (fun m => a.getD m 0) k := by
  unfold rowArrF round4
  rw [roundArrF_getD _ _ _ _ hk]
  exact roundL_congr 3 _ (fun m hm => by
    rw [roundArrF_getD _ _ _ _ hm]
    exact roundL_congr 2 _ (fun m hm => by
      rw [roundArrF_getD _ _ _ _ hm]
      exact roundL_congr 1 _ (fun m hm => by rw [roundArrF_getD _ _ _ _ hm]) m) m) k

/-- The six rows of a permutation. -/
def permArrF (a : Array F) : Array F :=
  rowArrF 5 (rowArrF 4 (rowArrF 3 (rowArrF 2 (rowArrF 1 (rowArrF 0 a)))))

/-- A state as field elements. -/
def toArrF (A : Spec.Lanes) : Array F := (toArr A).map ofBool

/-- The output limbs of a state: four 16-bit limbs per lane, low first. -/
def limbsOfWords (l : List ℕ) : List F :=
  (List.range 100).map fun j => (((l.getD (j / 4) 0) >>> (16 * (j % 4)) % 65536 : ℕ) : F)

#guard permArrF (toArrF (ofWords (List.replicate 25 0))) == toArrF (ofWords first)
#guard (List.range 100).map
    (outLimb fun m => (permArrF (toArrF (ofWords (List.replicate 25 0)))).getD m 0) ==
  limbsOfWords first

end ZirenDet.Keccak.Vectors
