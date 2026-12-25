import ZirenDet.Tactic.Replay

/-!
# Keccak rounds of the worker chip

The worker chip `KeccakSponge` holds, on each row, 1,600 state bits, six flags and 100 output
limbs.  Its AIR makes the bits and flags boolean, with at most one flag set; that the limbs are
four Keccak-f rounds of the bits is proved outside the AIR, by the twelve layer sumchecks of
`zkm_pcs::keccak_layers` and the zerocheck slot that binds them to the committed columns.

This file states what those sumchecks prove, `layerRel`, and shows that it is Keccak:

* `Spec`: Keccak-f[1600] as FIPS 202 writes it, on `Fin 5 → Fin 5 → Fin 64 → Bool`, with the
  round constants from the LFSR `rc` and the rotation offsets from the `ρ` walk.
* `xorF`, `parityL`, `thetaL`, `chiL`, `roundL`, `round4`, `outLimb`: the three layer maps of
  `layer_outputs_with`, over `F`, written as the Rust code writes them, with its tables `RC`
  and `R` and its `ρ`/`π` table (`source`).
* `RC_spec`, `R_spec`, `source_fill`: the Rust tables are the FIPS 202 ones, and `source` is
  the table the Rust code fills.
* `round4_spec`: on bits, with flag `i` set, `round4` is Keccak-f rounds `4i … 4i + 3`.
* `layerRel_spec`: the same, for the relation the generated module of the chip assumes.
* `limb16_inj`: the lemma the generated determinism proofs use: a 16-bit limb of bits fixes
  its bits.

The definitions over `F` mirror the Rust code by reading; no theorem relates them to it.  The
test vectors in `KeccakVectors.lean` check them by evaluation.
-/

namespace ZirenDet.Keccak

open ZirenDet

/-! ## Keccak-f[1600] (FIPS 202) -/

namespace Spec

/-- A state: `A x y z` is bit `z` of lane `(x, y)`. -/
abbrev Lanes := Fin 5 → Fin 5 → Fin 64 → Bool

/-- The parity of column `(x, z)`. -/
def column (A : Lanes) (x : Fin 5) (z : Fin 64) : Bool :=
  A x 0 z ^^ A x 1 z ^^ A x 2 z ^^ A x 3 z ^^ A x 4 z

/-- θ. -/
def theta (A : Lanes) : Lanes := fun x y z =>
  A x y z ^^ (column A (x - 1) z ^^ column A (x + 1) (z - 1))

/-- The lane `ρ` visits at step `t`, from `(1, 0)`. -/
def rhoWalk : ℕ → Fin 5 × Fin 5
  | 0 => (1, 0)
  | t + 1 => ((rhoWalk t).2, 2 * (rhoWalk t).1 + 3 * (rhoWalk t).2)

/-- The rotation of lane `(x, y)`: `(t + 1)(t + 2)/2 mod 64` at the step `t` that visits it, `0`
for `(0, 0)`. -/
def rhoOffset (x y : Fin 5) : ℕ :=
  match (List.range 24).find? (fun t => rhoWalk t = (x, y)) with
  | some t => (t + 1) * (t + 2) / 2 % 64
  | none => 0

/-- ρ. -/
def rho (A : Lanes) : Lanes := fun x y z => A x y (z - ⟨rhoOffset x y % 64, by omega⟩)

/-- π. -/
def pi (A : Lanes) : Lanes := fun x y z => A (x + 3 * y) x z

/-- χ. -/
def chi (A : Lanes) : Lanes := fun x y z => A x y z ^^ (!A (x + 1) y z && A (x + 2) y z)

/-- One step of the LFSR of `rc`, on `R[0] … R[7]`. -/
def lfsrStep (R : List Bool) : List Bool :=
  let R := false :: R
  let r8 := R.getD 8 false
  (List.range 8).map fun i =>
    if i = 0 ∨ i = 4 ∨ i = 5 ∨ i = 6 then R.getD i false ^^ r8 else R.getD i false

/-- `rc(t)`, FIPS 202 Algorithm 5. -/
def rc (t : ℕ) : Bool :=
  (lfsrStep^[t % 255] [true, false, false, false, false, false, false, false]).getD 0 false

/-- Bit `z` of the round constant of round `ir`: `rc(j + 7·ir)` at `z = 2^j − 1`, `j ≤ 6`. -/
def rcLane (ir : ℕ) (z : Fin 64) : Bool :=
  (List.range 7).any fun j => z.val == 2 ^ j - 1 && rc (j + 7 * ir)

/-- ι. -/
def iota (ir : ℕ) (A : Lanes) : Lanes := fun x y z =>
  if x = 0 ∧ y = 0 then A x y z ^^ rcLane ir z else A x y z

/-- Round `ir`. -/
def round (ir : ℕ) (A : Lanes) : Lanes := iota ir (chi (pi (rho (theta A))))

/-- Rounds `first … first + n − 1`. -/
def rounds (first : ℕ) : ℕ → Lanes → Lanes
  | 0, A => A
  | n + 1, A => rounds (first + 1) n (round first A)

/-- Keccak-f[1600]. -/
def keccakF (A : Lanes) : Lanes := rounds 0 24 A

end Spec

/-! ## The tables of `keccak_layers` -/

/-- `RC`, the round constants. -/
def RC : List ℕ :=
  [0x0000000000000001, 0x0000000000008082, 0x800000000000808A, 0x8000000080008000,
   0x000000000000808B, 0x0000000080000001, 0x8000000080008081, 0x8000000000008009,
   0x000000000000008A, 0x0000000000000088, 0x0000000080008009, 0x000000008000000A,
   0x000000008000808B, 0x800000000000008B, 0x8000000000008089, 0x8000000000008003,
   0x8000000000008002, 0x8000000000000080, 0x000000000000800A, 0x800000008000000A,
   0x8000000080008081, 0x8000000000008080, 0x0000000080000001, 0x8000000080008008]

/-- `R[x][y]`, the rotation offsets. -/
def R : List (List ℕ) :=
  [[0, 36, 3, 41, 18], [1, 44, 10, 45, 2], [62, 6, 43, 15, 61], [28, 55, 25, 21, 56],
   [27, 20, 39, 8, 14]]

/-- `R[x][y]`. -/
def rotation (x y : ℕ) : ℕ := (R.getD x []).getD y 0

/-- The table `RC` holds the FIPS 202 round constants. -/
theorem RC_spec : ∀ ir : Fin 24, ∀ z : Fin 64,
    decide ((RC.getD ir 0 >>> z.val) &&& 1 = 1) = Spec.rcLane ir z := by
  decide +kernel

/-- The table `R` holds the FIPS 202 rotation offsets. -/
theorem R_spec : ∀ x y : Fin 5, rotation x y = Spec.rhoOffset x y := by
  decide +kernel

/-- `bit(x, y, z)`: the index of bit `z` of lane `(x, y)`. -/
def bit (x y z : ℕ) : ℕ := 64 * (5 * y + x) + z

/-- `parity(x, z)`: the index of bit `z` of column parity `x`. -/
def parity (x z : ℕ) : ℕ := 64 * x + z

/-- `rc_bit(RC, t, i, z)`: bit `z` of the constant of round `4i + t`. -/
def rcBit (t i z : ℕ) : Bool := (RC.getD (4 * i + t) 0 >>> z) &&& 1 = 1

/-- `pi_rho_source()[k]`: the state bit `ρ` then `π` moves to position `k`. -/
def source (k : ℕ) : ℕ :=
  let X := k / 64 % 5
  let Y := k / 64 / 5 % 5
  let z := k % 64
  let x := (X + 3 * Y) % 5
  bit x X ((z + 64 - rotation x X) % 64)

/-- `source` is the table `pi_rho_source` fills: entry `bit(y, (2x + 3y) % 5, z)` is
`bit(x, y, (z + 64 − R[x][y]) % 64)`. -/
theorem source_fill : ∀ x < 5, ∀ y < 5, ∀ z < 64,
    source (bit y ((2 * x + 3 * y) % 5) z) = bit x y ((z + 64 - rotation x y) % 64) := by
  decide +kernel

/-- The entries `pi_rho_source` fills are all 1,600. -/
theorem source_fill_covers : ∀ k < 1600,
    bit (k / 64 % 5) ((2 * ((k / 64 % 5 + 3 * (k / 320)) % 5) + 3 * (k / 64 % 5)) % 5) (k % 64) =
      k ∧ (k / 64 % 5 + 3 * (k / 320)) % 5 < 5 := by
  decide +kernel

/-! ## The layer maps of `layer_outputs_with` -/

/-- `xor(a, b) = a + b − 2ab`. -/
def xorF (a b : F) : F := a + b - (a * b + a * b)

/-- The parity layer: `P[x][z] = ⊕_y S[x][y][z]`. -/
def parityL (u : ℕ → F) : ℕ → F := fun p =>
  let x := p / 64
  let z := p % 64
  xorF (xorF (xorF (xorF (u (bit x 0 z)) (u (bit x 1 z))) (u (bit x 2 z))) (u (bit x 3 z)))
    (u (bit x 4 z))

/-- The θ layer: `T[x][y][z] = S[x][y][z] ⊕ P[x − 1][z] ⊕ P[x + 1][z − 1]`. -/
def thetaL (u p : ℕ → F) : ℕ → F := fun k =>
  let x := k / 64 % 5
  let z := k % 64
  xorF (u k) (xorF (p (parity ((x + 4) % 5) z)) (p (parity ((x + 1) % 5) ((z + 63) % 64))))

/-- `ι`'s bit `z` in round `4i + t`: the sum of the flags `i` whose constant has bit `z`. -/
def iotaF (t : ℕ) (f : ℕ → F) (z : ℕ) : F :=
  ((List.range 6).filter fun i => rcBit t i z).foldl (fun acc i => acc + f i) 0

/-- The χ layer with ι: `S[x][y][z] = B[x] ⊕ (1 − B[x + 1])·B[x + 2]`, `B = π(ρ(T))`, and on lane
`(0, 0)` the flags' round constant. -/
def chiL (t : ℕ) (f u : ℕ → F) : ℕ → F := fun k =>
  let x := k / 64 % 5
  let y := k / 64 / 5
  let z := k % 64
  let b := fun x y z => u (source (bit (x % 5) y z))
  let v := xorF (b x y z) ((1 - b (x + 1) y z) * b (x + 2) y z)
  if x = 0 ∧ y = 0 then xorF v (iotaF t f z) else v

/-- Round `4i + t` of the row with flags `f`: parity, θ, then χ with ι. -/
def roundL (t : ℕ) (f u : ℕ → F) : ℕ → F := chiL t f (thetaL u (parityL u))

/-- The row's four rounds. -/
def round4 (f u : ℕ → F) : ℕ → F := roundL 3 f (roundL 2 f (roundL 1 f (roundL 0 f u)))

/-- Output limb `j`: bits `16j … 16j + 15` of the state. -/
def outLimb (s : ℕ → F) (j : ℕ) : F := ∑ b ∈ Finset.range 16, 2 ^ b * s (16 * j + b)

/-- The relation the layer sumchecks prove on a row with flags `flags`, state bits `state` and
output limbs `out`: the limbs are those of the row's four rounds. -/
def layerRel (flags state out : List F) : Prop :=
  out = (List.range 100).map (outLimb (round4 (fun i => flags.getD i 0) (fun k => state.getD k 0)))

/-! ## On bits the layers compute Keccak-f -/

/-- A bit as a field element. -/
def ofBool (b : Bool) : F := if b then 1 else 0

/-- The flags of row `i`. -/
def onehot (i : ℕ) : ℕ → F := fun j => if j = i then 1 else 0

/-- A state as field elements, `0` from index 1600 on. -/
def embed (A : Spec.Lanes) : ℕ → F := fun k =>
  if h : k < 1600 then
    ofBool (A ⟨k / 64 % 5, by omega⟩ ⟨k / 64 / 5, by omega⟩ ⟨k % 64, by omega⟩)
  else 0

theorem one_ne_zero_F : (1 : F) ≠ 0 := by decide

theorem xorF_ofBool (a b : Bool) : xorF (ofBool a) (ofBool b) = ofBool (a ^^ b) := by
  cases a <;> cases b <;> simp [xorF, ofBool]

theorem andn_ofBool (a b : Bool) : (1 - ofBool a) * ofBool b = ofBool (!a && b) := by
  cases a <;> cases b <;> simp [ofBool]

theorem iotaF_onehot (t z i : ℕ) (hi : i < 6) :
    iotaF t (onehot i) z = ofBool (rcBit t i z) := by
  simp only [iotaF, List.range_succ, List.range_zero, List.nil_append, List.filter_append,
    List.filter_cons, List.filter_nil, List.foldl_append]
  interval_cases i <;>
    cases rcBit t 0 z <;> cases rcBit t 1 z <;> cases rcBit t 2 z <;> cases rcBit t 3 z <;>
    cases rcBit t 4 z <;> cases rcBit t 5 z <;> simp [onehot, ofBool]

theorem embed_bit (A : Spec.Lanes) (x y z : ℕ) (hx : x < 5) (hy : y < 5) (hz : z < 64) :
    embed A (bit x y z) = ofBool (A ⟨x, hx⟩ ⟨y, hy⟩ ⟨z, hz⟩) := by
  have hk : bit x y z < 1600 := by unfold bit; omega
  simp only [embed, hk, dite_true]
  congr 3
  all_goals (unfold bit; omega)

/-- `x − 1` and `x + 1` in `Fin 5`, as the Rust code writes them. -/
theorem fin5_sub_one : ∀ x : Fin 5, ((x - 1 : Fin 5) : ℕ) = (x + 4) % 5 := by decide
theorem fin5_add_one : ∀ x : Fin 5, ((x + 1 : Fin 5) : ℕ) = (x + 1) % 5 := by decide
theorem fin5_add_two : ∀ x : Fin 5, ((x + 2 : Fin 5) : ℕ) = (x + 2) % 5 := by decide
theorem fin64_sub_one : ∀ z : Fin 64, ((z - 1 : Fin 64) : ℕ) = (z + 63) % 64 := by decide

/-- `ρ` then `π` read through `source`. -/
theorem source_spec : ∀ X Y : Fin 5, ∀ z : Fin 64,
    source (bit X Y z) = bit (X + 3 * Y : Fin 5) X
      (z - ⟨Spec.rhoOffset (X + 3 * Y) X % 64, by omega⟩ : Fin 64) := by
  decide +kernel

theorem column_embed (A : Spec.Lanes) (x : Fin 5) (z : Fin 64) :
    parityL (embed A) (parity x z) = ofBool (Spec.column A x z) := by
  have h1 : parity x z / 64 = x := by unfold parity; omega
  have h2 : parity x z % 64 = z := by unfold parity; omega
  simp only [parityL, h1, h2]
  rw [embed_bit A _ _ _ x.isLt (by norm_num) z.isLt, embed_bit A _ _ _ x.isLt (by norm_num) z.isLt,
    embed_bit A _ _ _ x.isLt (by norm_num) z.isLt, embed_bit A _ _ _ x.isLt (by norm_num) z.isLt,
    embed_bit A _ _ _ x.isLt (by norm_num) z.isLt]
  simp only [xorF_ofBool, Spec.column]
  rfl

/-- Bit `k` of a state below 1600 is `bit(x, y, z)` of its coordinates. -/
theorem bit_coords (k : ℕ) (hk : k < 1600) : k = bit (k / 64 % 5) (k / 64 / 5) (k % 64) := by
  unfold bit; omega

theorem coords_bit (x y z : ℕ) (hx : x < 5) (hy : y < 5) (hz : z < 64) :
    bit x y z / 64 % 5 = x ∧ bit x y z / 64 / 5 = y ∧ bit x y z % 64 = z := by
  unfold bit; omega

/-- The parity and θ layers compute θ. -/
theorem theta_embed (A : Spec.Lanes) (x y : Fin 5) (z : Fin 64) :
    thetaL (embed A) (parityL (embed A)) (bit x y z) = ofBool (Spec.theta A x y z) := by
  obtain ⟨h1, -, h3⟩ := coords_bit x y z x.isLt y.isLt z.isLt
  simp only [thetaL, h1, h3]
  rw [← fin5_sub_one, ← fin5_add_one, ← fin64_sub_one, column_embed, column_embed,
    embed_bit A _ _ _ x.isLt y.isLt z.isLt]
  simp only [xorF_ofBool, Spec.theta]


/-- The χ layer with ι computes `ι ∘ χ ∘ π ∘ ρ` with the constant of round `4i + t`. -/
theorem chi_embed (t i : ℕ) (ht : t < 4) (hi : i < 6) (B : Spec.Lanes) (x y : Fin 5) (z : Fin 64) :
    chiL t (onehot i) (embed B) (bit x y z) =
      ofBool (Spec.iota (4 * i + t) (Spec.chi (Spec.pi (Spec.rho B))) x y z) := by
  obtain ⟨h1, h2, h3⟩ := coords_bit x y z x.isLt y.isLt z.isLt
  have hx : (x : ℕ) % 5 = x := Nat.mod_eq_of_lt x.isLt
  simp only [chiL, h1, h2, h3, hx]
  rw [← fin5_add_one, ← fin5_add_two, source_spec, source_spec, source_spec, embed_bit _ _ _ _ (Fin.isLt _) (Fin.isLt _) (Fin.isLt _),
    embed_bit _ _ _ _ (Fin.isLt _) (Fin.isLt _) (Fin.isLt _),
    embed_bit _ _ _ _ (Fin.isLt _) (Fin.isLt _) (Fin.isLt _)]
  simp only [Fin.eta, andn_ofBool, xorF_ofBool, iotaF_onehot t z i hi]
  have hrc : rcBit t i z = Spec.rcLane (4 * i + t) z := RC_spec ⟨4 * i + t, by omega⟩ z
  have h00 : ((x : ℕ) = 0 ∧ (y : ℕ) = 0) ↔ (x = 0 ∧ y = 0) :=
    ⟨fun ⟨a, b⟩ => ⟨Fin.ext a, Fin.ext b⟩, fun ⟨a, b⟩ => ⟨by rw [a]; rfl, by rw [b]; rfl⟩⟩
  simp only [Spec.iota, Spec.chi, Spec.pi, Spec.rho, hrc]
  by_cases h : x = 0 ∧ y = 0
  · rw [if_pos (h00.mpr h), if_pos h]
  · rw [if_neg (fun h' => h (h00.mp h')), if_neg h]

theorem source_lt (k : ℕ) : source k < 1600 := by
  simp only [source, bit]; omega

theorem chiL_congr (t : ℕ) (f : ℕ → F) {u u' : ℕ → F} (h : ∀ m < 1600, u m = u' m) (k : ℕ) :
    chiL t f u k = chiL t f u' k := by
  simp only [chiL, h _ (source_lt _)]

theorem parityL_congr {u u' : ℕ → F} (h : ∀ m < 1600, u m = u' m) (p : ℕ) (hp : p < 320) :
    parityL u p = parityL u' p := by
  simp only [parityL]
  rw [h _ (by unfold bit; omega), h _ (by unfold bit; omega), h _ (by unfold bit; omega),
    h _ (by unfold bit; omega), h _ (by unfold bit; omega)]

theorem thetaL_congr {u u' : ℕ → F} (h : ∀ m < 1600, u m = u' m) (k : ℕ) (hk : k < 1600) :
    thetaL u (parityL u) k = thetaL u' (parityL u') k := by
  simp only [thetaL]
  rw [h k hk, parityL_congr h _ (by unfold parity; omega), parityL_congr h _ (by unfold parity; omega)]

/-- A round reads its input only below 1600. -/
theorem roundL_congr (t : ℕ) (f : ℕ → F) {u u' : ℕ → F} (h : ∀ m < 1600, u m = u' m) (k : ℕ) :
    roundL t f u k = roundL t f u' k :=
  chiL_congr t f (fun m hm => thetaL_congr h m hm) k

/-- The parity and θ layers compute θ, at every state index. -/
theorem thetaL_embed (A : Spec.Lanes) (m : ℕ) (hm : m < 1600) :
    thetaL (embed A) (parityL (embed A)) m = embed (Spec.theta A) m := by
  have hx : m / 64 % 5 < 5 := by omega
  have hy : m / 64 / 5 < 5 := by omega
  have hz : m % 64 < 64 := by omega
  rw [bit_coords m hm]
  rw [theta_embed A ⟨_, hx⟩ ⟨_, hy⟩ ⟨_, hz⟩, embed_bit _ _ _ _ hx hy hz]

/-- One round on bits: `roundL t` with flag `i` set is Keccak-f round `4i + t`. -/
theorem roundL_embed (t i : ℕ) (ht : t < 4) (hi : i < 6) (A : Spec.Lanes) (k : ℕ) (hk : k < 1600) :
    roundL t (onehot i) (embed A) k = embed (Spec.round (4 * i + t) A) k := by
  have hx : k / 64 % 5 < 5 := by omega
  have hy : k / 64 / 5 < 5 := by omega
  have hz : k % 64 < 64 := by omega
  unfold roundL
  rw [chiL_congr t _ (thetaL_embed A) k, bit_coords k hk,
    chi_embed t i ht hi _ ⟨_, hx⟩ ⟨_, hy⟩ ⟨_, hz⟩, embed_bit _ _ _ _ hx hy hz]
  rfl

/-- Four rounds on bits: `round4` with flag `i` set is Keccak-f rounds `4i … 4i + 3`. -/
theorem round4_embed (i : ℕ) (hi : i < 6) (A : Spec.Lanes) (k : ℕ) (hk : k < 1600) :
    round4 (onehot i) (embed A) k = embed (Spec.rounds (4 * i) 4 A) k := by
  have r := fun t (ht : t < 4) (A : Spec.Lanes) => roundL_embed t i ht hi A
  simp only [Spec.rounds]
  unfold round4
  have e0 := r 0 (by norm_num) A
  have e1 := r 1 (by norm_num) (Spec.round (4 * i + 0) A)
  have e2 := r 2 (by norm_num) (Spec.round (4 * i + 1) (Spec.round (4 * i + 0) A))
  have e3 := r 3 (by norm_num)
    (Spec.round (4 * i + 2) (Spec.round (4 * i + 1) (Spec.round (4 * i + 0) A)))
  simp only [Nat.add_zero] at e0 e1 e2 e3
  rw [roundL_congr 3 _ (fun m hm => by
    rw [roundL_congr 2 _ (fun m hm => by
      rw [roundL_congr 1 _ (fun m hm => e0 m hm) m, e1 m hm]) m, e2 m hm]) k, e3 k hk]

/-- The state a row of bits holds. -/
def lanesOf (s : ℕ → F) : Spec.Lanes := fun x y z => decide (s (bit x y z) = 1)

theorem embed_lanesOf (s : ℕ → F) (hs : ∀ k < 1600, s k = 0 ∨ s k = 1) (k : ℕ) (hk : k < 1600) :
    s k = embed (lanesOf s) k := by
  simp only [embed, hk, dite_true, lanesOf]
  rw [← bit_coords k hk]
  rcases hs k hk with h | h <;> simp [h, ofBool]

theorem round4_congr (f : ℕ → F) {u u' : ℕ → F} (h : ∀ m < 1600, u m = u' m) (k : ℕ) :
    round4 f u k = round4 f u' k := by
  unfold round4
  exact roundL_congr 3 f (fun m _ => roundL_congr 2 f (fun m _ =>
    roundL_congr 1 f (fun m _ => roundL_congr 0 f h m) m) m) k

/-- **The layer maps compute Keccak.**  On bits, with flag `i` set, the row's four rounds are
Keccak-f rounds `4i … 4i + 3` of the state. -/
theorem round4_spec (i : ℕ) (hi : i < 6) (s : ℕ → F) (hs : ∀ k < 1600, s k = 0 ∨ s k = 1)
    (k : ℕ) (hk : k < 1600) :
    round4 (onehot i) s k = embed (Spec.rounds (4 * i) 4 (lanesOf s)) k := by
  rw [round4_congr _ (embed_lanesOf s hs) k, round4_embed i hi _ k hk]

/-- **The relation, on bits.**  With flag `i` set and bit inputs, the layer relation says that
`out` holds the limbs of Keccak-f rounds `4i … 4i + 3` of the state. -/
theorem layerRel_spec (i : ℕ) (hi : i < 6) (flags state out : List F)
    (hf : ∀ j, flags.getD j 0 = onehot i j)
    (hs : ∀ k < 1600, state.getD k 0 = 0 ∨ state.getD k 0 = 1) :
    layerRel flags state out ↔ out = (List.range 100).map
      (outLimb (embed (Spec.rounds (4 * i) 4 (lanesOf fun k => state.getD k 0)))) := by
  have hf' : (fun j => flags.getD j 0) = onehot i := funext hf
  unfold layerRel
  rw [hf']
  constructor <;> intro h <;> rw [h] <;> apply List.map_congr_left <;> intro j hj <;>
    simp only [List.mem_range] at hj <;> unfold outLimb <;> apply Finset.sum_congr rfl <;>
    intro b hb <;> simp only [Finset.mem_range] at hb <;>
    rw [round4_spec i hi _ hs _ (by omega)]

/-! ## A limb of bits fixes its bits -/

theorem bit_nat {x : F} (h : x * (x - 1) = 0) : ∃ a : ℕ, a ≤ 1 ∧ x = (a : F) := by
  rcases ZirenDet.bit_cases h with rfl | rfl
  · exact ⟨0, by norm_num, by simp⟩
  · exact ⟨1, le_rfl, by simp⟩

/-- Two 16-bit limbs of bits that are equal have equal bits. -/
theorem limb16_inj {L L' s0 s1 s2 s3 s4 s5 s6 s7 s8 s9 s10 s11 s12 s13 s14 s15 t0 t1 t2 t3 t4 t5 t6 t7 t8 t9 t10 t11 t12 t13 t14 t15 : F}
    (h : L - (s0 + s1 * 2 + s2 * 4 + s3 * 8 + s4 * 16 + s5 * 32 + s6 * 64 + s7 * 128 + s8 * 256 + s9 * 512 + s10 * 1024 + s11 * 2048 + s12 * 4096 + s13 * 8192 + s14 * 16384 + s15 * 32768) = 0) (h' : L' - (t0 + t1 * 2 + t2 * 4 + t3 * 8 + t4 * 16 + t5 * 32 + t6 * 64 + t7 * 128 + t8 * 256 + t9 * 512 + t10 * 1024 + t11 * 2048 + t12 * 4096 + t13 * 8192 + t14 * 16384 + t15 * 32768) = 0) (hL : L = L')
    (b0 : s0 * (s0 - 1) = 0)
    (b1 : s1 * (s1 - 1) = 0)
    (b2 : s2 * (s2 - 1) = 0)
    (b3 : s3 * (s3 - 1) = 0)
    (b4 : s4 * (s4 - 1) = 0)
    (b5 : s5 * (s5 - 1) = 0)
    (b6 : s6 * (s6 - 1) = 0)
    (b7 : s7 * (s7 - 1) = 0)
    (b8 : s8 * (s8 - 1) = 0)
    (b9 : s9 * (s9 - 1) = 0)
    (b10 : s10 * (s10 - 1) = 0)
    (b11 : s11 * (s11 - 1) = 0)
    (b12 : s12 * (s12 - 1) = 0)
    (b13 : s13 * (s13 - 1) = 0)
    (b14 : s14 * (s14 - 1) = 0)
    (b15 : s15 * (s15 - 1) = 0)
    (c0 : t0 * (t0 - 1) = 0)
    (c1 : t1 * (t1 - 1) = 0)
    (c2 : t2 * (t2 - 1) = 0)
    (c3 : t3 * (t3 - 1) = 0)
    (c4 : t4 * (t4 - 1) = 0)
    (c5 : t5 * (t5 - 1) = 0)
    (c6 : t6 * (t6 - 1) = 0)
    (c7 : t7 * (t7 - 1) = 0)
    (c8 : t8 * (t8 - 1) = 0)
    (c9 : t9 * (t9 - 1) = 0)
    (c10 : t10 * (t10 - 1) = 0)
    (c11 : t11 * (t11 - 1) = 0)
    (c12 : t12 * (t12 - 1) = 0)
    (c13 : t13 * (t13 - 1) = 0)
    (c14 : t14 * (t14 - 1) = 0)
    (c15 : t15 * (t15 - 1) = 0) :
    s0 = t0 ∧ s1 = t1 ∧ s2 = t2 ∧ s3 = t3 ∧ s4 = t4 ∧ s5 = t5 ∧ s6 = t6 ∧ s7 = t7 ∧ s8 = t8 ∧ s9 = t9 ∧ s10 = t10 ∧ s11 = t11 ∧ s12 = t12 ∧ s13 = t13 ∧ s14 = t14 ∧ s15 = t15 := by
  obtain ⟨a0, ha0, rfl⟩ := bit_nat b0
  obtain ⟨d0, hd0, rfl⟩ := bit_nat c0
  obtain ⟨a1, ha1, rfl⟩ := bit_nat b1
  obtain ⟨d1, hd1, rfl⟩ := bit_nat c1
  obtain ⟨a2, ha2, rfl⟩ := bit_nat b2
  obtain ⟨d2, hd2, rfl⟩ := bit_nat c2
  obtain ⟨a3, ha3, rfl⟩ := bit_nat b3
  obtain ⟨d3, hd3, rfl⟩ := bit_nat c3
  obtain ⟨a4, ha4, rfl⟩ := bit_nat b4
  obtain ⟨d4, hd4, rfl⟩ := bit_nat c4
  obtain ⟨a5, ha5, rfl⟩ := bit_nat b5
  obtain ⟨d5, hd5, rfl⟩ := bit_nat c5
  obtain ⟨a6, ha6, rfl⟩ := bit_nat b6
  obtain ⟨d6, hd6, rfl⟩ := bit_nat c6
  obtain ⟨a7, ha7, rfl⟩ := bit_nat b7
  obtain ⟨d7, hd7, rfl⟩ := bit_nat c7
  obtain ⟨a8, ha8, rfl⟩ := bit_nat b8
  obtain ⟨d8, hd8, rfl⟩ := bit_nat c8
  obtain ⟨a9, ha9, rfl⟩ := bit_nat b9
  obtain ⟨d9, hd9, rfl⟩ := bit_nat c9
  obtain ⟨a10, ha10, rfl⟩ := bit_nat b10
  obtain ⟨d10, hd10, rfl⟩ := bit_nat c10
  obtain ⟨a11, ha11, rfl⟩ := bit_nat b11
  obtain ⟨d11, hd11, rfl⟩ := bit_nat c11
  obtain ⟨a12, ha12, rfl⟩ := bit_nat b12
  obtain ⟨d12, hd12, rfl⟩ := bit_nat c12
  obtain ⟨a13, ha13, rfl⟩ := bit_nat b13
  obtain ⟨d13, hd13, rfl⟩ := bit_nat c13
  obtain ⟨a14, ha14, rfl⟩ := bit_nat b14
  obtain ⟨d14, hd14, rfl⟩ := bit_nat c14
  obtain ⟨a15, ha15, rfl⟩ := bit_nat b15
  obtain ⟨d15, hd15, rfl⟩ := bit_nat c15
  have e : L = ((a0 + a1 * 2 + a2 * 4 + a3 * 8 + a4 * 16 + a5 * 32 + a6 * 64 + a7 * 128 + a8 * 256 + a9 * 512 + a10 * 1024 + a11 * 2048 + a12 * 4096 + a13 * 8192 + a14 * 16384 + a15 * 32768 : ℕ) : F) := by push_cast; linear_combination h
  have e' : L' = ((d0 + d1 * 2 + d2 * 4 + d3 * 8 + d4 * 16 + d5 * 32 + d6 * 64 + d7 * 128 + d8 * 256 + d9 * 512 + d10 * 1024 + d11 * 2048 + d12 * 4096 + d13 * 8192 + d14 * 16384 + d15 * 32768 : ℕ) : F) := by push_cast; linear_combination h'
  rw [e, e'] at hL
  have hn := (ZMod.natCast_eq_natCast_iff' _ _ KB).mp hL
  rw [Nat.mod_eq_of_lt (by show _ < 2130706433; omega),
    Nat.mod_eq_of_lt (by show _ < 2130706433; omega)] at hn
  have : a0 = d0 ∧ a1 = d1 ∧ a2 = d2 ∧ a3 = d3 ∧ a4 = d4 ∧ a5 = d5 ∧ a6 = d6 ∧ a7 = d7 ∧ a8 = d8 ∧ a9 = d9 ∧ a10 = d10 ∧ a11 = d11 ∧ a12 = d12 ∧ a13 = d13 ∧ a14 = d14 ∧ a15 = d15 := by omega
  obtain ⟨rfl, rfl, rfl, rfl, rfl, rfl, rfl, rfl, rfl, rfl, rfl, rfl, rfl, rfl, rfl, rfl⟩ := this
  exact ⟨rfl, rfl, rfl, rfl, rfl, rfl, rfl, rfl, rfl, rfl, rfl, rfl, rfl, rfl, rfl, rfl⟩

end ZirenDet.Keccak
