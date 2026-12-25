//! Keccak-f by layered sumchecks.
//!
//! The Keccak worker chip commits six rows per permutation.  Row `i` holds the 1,600
//! state bits before round `4i`, a one-hot flag for `i` and the state four rounds later
//! as 100 16-bit limbs.  Its AIR only checks that the bits are boolean and hands the
//! state from row to row on a bus; the four rounds in between are proved here.
//!
//! Twelve sumchecks over [`NUM_VARS`] row variables run right after the shard's LogUp-GKR,
//! three per round: chi with iota, theta's XOR, theta's column parities.  They start
//! from the LogUp openings of the output limbs at `ζ` and end in claims on the state
//! bits and flags at a new point `r_K`.  One more slot of the zerocheck
//! ([`ZerocheckBinding`]) ties those claims to the committed columns.
//!
//! Points are LSB first: coordinate `k` is row bit `k`.  Bits are combined as
//! `xor(a, b) = a + b − 2ab`.
//!
//! # Soundness of the row bound
//!
//! The sumchecks run over rows below `2^NUM_VARS`.  A row above it would enter the first
//! claim's limbs but no layer, so both verifiers reject a chip of `2^NUM_VARS` rows or
//! more.
//!
//! # Zero knowledge
//!
//! The sub-proof is sent in the clear, so a zero-knowledge shard cannot hold the worker
//! chip, and its prover and verifier refuse one.  Supporting it takes a mask for each of
//! the 216 round messages, masked values at the end of every layer, random rows in the
//! chip that the layer map accepts, and a binding slot over the chip's real rows.

mod binding;
mod prover;
#[cfg(test)]
mod tests;

use std::sync::OnceLock;

use p3_challenger::{CanObserve, FieldChallenger};
use p3_field::{BasedVectorSpace, ExtensionField, Field, PrimeCharacteristicRing};
use serde::{Deserialize, Serialize};

pub use binding::{
    combined_rows, skip_sums, BindingRounds, BindingTable, HostBindingTable, ZerocheckBinding,
};
pub use prover::{prove, prove_with, HostLayers, LayerBackend};

/// Name of the chip whose rounds the layers prove.
pub const CHIP_NAME: &str = "KeccakSponge";
/// Row variables of the layer sumchecks: the chip has fewer than `2^NUM_VARS` rows.
pub const NUM_VARS: usize = 18;
/// State bits per row.
pub const STATE_BITS: usize = 1600;
/// Row flags: flag `i` marks row `i` of a permutation.
pub const NUM_FLAGS: usize = 6;
/// Theta's column parities per round.
pub const NUM_PARITY: usize = 320;
/// Output limbs per row.
pub const OUT_LIMBS: usize = 100;
/// First state-bit column.
pub const COL_STATE: usize = 0;
/// First flag column.
pub const COL_FLAGS: usize = COL_STATE + STATE_BITS;
/// First output-limb column.
pub const COL_OUT: usize = COL_FLAGS + NUM_FLAGS;
/// Main columns of the chip: the layer columns, then shard, clock and block.
pub const WIDTH: usize = COL_OUT + OUT_LIMBS + 3;
/// The columns the zerocheck binds, from column 0: the state bits and the flags.
pub const BOUND_COLUMNS: usize = STATE_BITS + NUM_FLAGS;
/// Rows per permutation.
pub const ROWS_PER_PERM: usize = NUM_FLAGS;
/// Rounds per row.
pub const ROUNDS_PER_ROW: usize = 24 / ROWS_PER_PERM;
/// Layer sumchecks per shard.
pub const NUM_LAYERS: usize = 3 * ROUNDS_PER_ROW;
/// Most permutations a shard holds: its rows, padded to a multiple of 32, stay below
/// `2^NUM_VARS`.
pub const MAX_PERMS_PER_SHARD: usize = ((1 << NUM_VARS) - 32) / ROWS_PER_PERM;

/// Whether the layers prove the rounds of the chip `name`.
#[must_use]
pub fn is_layered_chip(name: &str) -> bool {
    name == CHIP_NAME
}

/// The Keccak-f round constants.
pub const RC: [u64; 24] = [
    0x0000000000000001,
    0x0000000000008082,
    0x800000000000808A,
    0x8000000080008000,
    0x000000000000808B,
    0x0000000080000001,
    0x8000000080008081,
    0x8000000000008009,
    0x000000000000008A,
    0x0000000000000088,
    0x0000000080008009,
    0x000000008000000A,
    0x000000008000808B,
    0x800000000000008B,
    0x8000000000008089,
    0x8000000000008003,
    0x8000000000008002,
    0x8000000000000080,
    0x000000000000800A,
    0x800000008000000A,
    0x8000000080008081,
    0x8000000000008080,
    0x0000000080000001,
    0x8000000080008008,
];

/// Rotation offsets `R[x][y]`.
pub const R: [[u32; 5]; 5] = [
    [0, 36, 3, 41, 18],
    [1, 44, 10, 45, 2],
    [62, 6, 43, 15, 61],
    [28, 55, 25, 21, 56],
    [27, 20, 39, 8, 14],
];

/// Index of bit `z` of lane `(x, y)`.
#[inline]
pub const fn bit(x: usize, y: usize, z: usize) -> usize {
    64 * (5 * y + x) + z
}

/// Index of bit `z` of column parity `x`.
#[inline]
pub const fn parity(x: usize, z: usize) -> usize {
    64 * x + z
}

/// Bit `z` of the constant `rc` gives round `4i + t`.
#[inline]
const fn rc_bit(rc: &[u64; 24], t: usize, i: usize, z: usize) -> bool {
    (rc[ROUNDS_PER_ROW * i + t] >> z) & 1 == 1
}

/// `B[X][Y][z] = T[source(X, Y, z)]` (rho then pi).
pub fn pi_rho_source() -> &'static [usize; STATE_BITS] {
    static MAP: OnceLock<[usize; STATE_BITS]> = OnceLock::new();
    MAP.get_or_init(|| {
        let mut map = [0usize; STATE_BITS];
        for (x, rotations) in R.iter().enumerate() {
            for (y, &rotation) in rotations.iter().enumerate() {
                for z in 0..64 {
                    let source = (z + 64 - rotation as usize) % 64;
                    map[bit(y, (2 * x + 3 * y) % 5, z)] = bit(x, y, source);
                }
            }
        }
        map
    })
}

/// One layer sumcheck.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Layer {
    /// `S_{t+1} = chi(pi(rho(T_t))) ⊕ iota`; inputs `[T_t, f]`, outputs `[S_{t+1}, f]`.
    Chi(usize),
    /// `T_t = S_t ⊕ D(P_t)`; inputs `[S_t, P_t, f]`, outputs `[T_t, f]`.
    Theta(usize),
    /// `P_t = ⊕_y S_t`; inputs `[S_t, f]`, outputs `[S_t, P_t, f]`.
    Parity(usize),
}

/// The twelve layers in proving order (from the output back to the committed state).
#[must_use]
pub fn layers() -> Vec<Layer> {
    (0..ROUNDS_PER_ROW)
        .rev()
        .flat_map(|t| [Layer::Chi(t), Layer::Theta(t), Layer::Parity(t)])
        .collect()
}

impl Layer {
    /// Degree of the layer map in the inputs.
    #[must_use]
    pub const fn degree(self) -> usize {
        match self {
            Layer::Chi(_) => 4,
            Layer::Theta(_) => 3,
            Layer::Parity(_) => 5,
        }
    }

    /// Coefficients of one round message (the eq factor included).
    #[must_use]
    pub const fn message_len(self) -> usize {
        self.degree() + 2
    }

    /// Coefficients of the layer's round messages together.
    #[must_use]
    pub const fn messages_len(self) -> usize {
        NUM_VARS * self.message_len()
    }

    /// Values the prover sends at the end of the layer.
    #[must_use]
    pub const fn num_inputs(self) -> usize {
        match self {
            Layer::Chi(_) | Layer::Parity(_) => STATE_BITS + NUM_FLAGS,
            Layer::Theta(_) => STATE_BITS + NUM_PARITY + NUM_FLAGS,
        }
    }

    /// Claims the layer starts from.
    #[must_use]
    pub const fn num_outputs(self) -> usize {
        match self {
            Layer::Chi(_) | Layer::Theta(_) => STATE_BITS + NUM_FLAGS,
            Layer::Parity(_) => STATE_BITS + NUM_PARITY + NUM_FLAGS,
        }
    }
}

#[inline]
fn xor<K: PrimeCharacteristicRing + Clone>(a: K, b: K) -> K {
    let ab = a.clone() * b.clone();
    a + b - ab.double()
}

/// The layer map: outputs from inputs, over any ring (field elements or circuit
/// expressions).
pub fn layer_outputs<K: PrimeCharacteristicRing + Clone>(layer: Layer, u: &[K]) -> Vec<K> {
    layer_outputs_with(layer, u, &RC)
}

/// [`layer_outputs`] of the permutation with the round constants `rc`.
fn layer_outputs_with<K: PrimeCharacteristicRing + Clone>(
    layer: Layer,
    u: &[K],
    rc: &[u64; 24],
) -> Vec<K> {
    assert_eq!(u.len(), layer.num_inputs());
    let mut out = Vec::with_capacity(layer.num_outputs());
    match layer {
        Layer::Chi(t) => {
            let source = pi_rho_source();
            let flags = &u[STATE_BITS..];
            let b = |x: usize, y: usize, z: usize| u[source[bit(x % 5, y, z)]].clone();
            for y in 0..5 {
                for x in 0..5 {
                    for z in 0..64 {
                        let mut v = xor(b(x, y, z), (K::ONE - b(x + 1, y, z)) * b(x + 2, y, z));
                        if x == 0 && y == 0 {
                            let iota = (0..NUM_FLAGS)
                                .filter(|&i| rc_bit(rc, t, i, z))
                                .fold(K::ZERO, |acc, i| acc + flags[i].clone());
                            v = xor(v, iota);
                        }
                        out.push(v);
                    }
                }
            }
            out.extend(flags.iter().cloned());
        }
        Layer::Theta(_) => {
            let p = &u[STATE_BITS..STATE_BITS + NUM_PARITY];
            for y in 0..5 {
                for x in 0..5 {
                    for z in 0..64 {
                        let d = xor(
                            p[parity((x + 4) % 5, z)].clone(),
                            p[parity((x + 1) % 5, (z + 63) % 64)].clone(),
                        );
                        out.push(xor(u[bit(x, y, z)].clone(), d));
                    }
                }
            }
            out.extend(u[STATE_BITS + NUM_PARITY..].iter().cloned());
        }
        Layer::Parity(_) => {
            out.extend(u[..STATE_BITS].iter().cloned());
            for x in 0..5 {
                for z in 0..64 {
                    let first = u[bit(x, 0, z)].clone();
                    out.push((1..5).fold(first, |acc, y| xor(acc, u[bit(x, y, z)].clone())));
                }
            }
            out.extend(u[STATE_BITS..].iter().cloned());
        }
    }
    out
}

/// `Σ_j w_j·out_j(u)` with the round constants `rc`.
fn weighted_output<K, EF>(layer: Layer, u: &[K], w: &[EF], rc: &[u64; 24]) -> EF
where
    K: Field,
    EF: ExtensionField<K>,
{
    layer_outputs_with(layer, u, rc).iter().zip(w).fold(EF::ZERO, |acc, (&o, &w)| acc + w * o)
}

/// `eq(a, b) = Π_k (a_k b_k + (1 − a_k)(1 − b_k))`.
pub fn eq_eval<EF: Field>(a: &[EF], b: &[EF]) -> EF {
    assert_eq!(a.len(), b.len());
    a.iter().zip(b).fold(EF::ONE, |acc, (&x, &y)| acc * (x * y + (EF::ONE - x) * (EF::ONE - y)))
}

/// `[1, g, g^2, …]`, `n` long.
pub fn powers<EF: Field>(g: EF, n: usize) -> Vec<EF> {
    let mut out = Vec::with_capacity(n);
    let mut acc = EF::ONE;
    for _ in 0..n {
        out.push(acc);
        acc *= g;
    }
    out
}

/// Weights and claim of the first layer: `w_{16j+b} = γ^j 2^b` on the output limbs,
/// claim `Σ_j γ^j out_j(ζ)`.
pub fn first_layer_weights<EF: Field>(gamma: EF, out_at_zeta: &[EF]) -> (Vec<EF>, EF) {
    assert_eq!(out_at_zeta.len(), OUT_LIMBS);
    let g = powers(gamma, OUT_LIMBS);
    let mut w = vec![EF::ZERO; STATE_BITS + NUM_FLAGS];
    for j in 0..OUT_LIMBS {
        let mut two = EF::ONE;
        for b in 0..16 {
            w[16 * j + b] = g[j] * two;
            two = two.double();
        }
    }
    let claim = g.iter().zip(out_at_zeta).fold(EF::ZERO, |a, (&g, &o)| a + g * o);
    (w, claim)
}

/// `Π_{k ≥ NUM_VARS} (1 − ζ_k)`: the weight of the chip's rows in the full cube.
pub fn high_scale<EF: Field>(zeta: &[EF]) -> EF {
    zeta[NUM_VARS..].iter().fold(EF::ONE, |a, &z| a * (EF::ONE - z))
}

/// The sub-proof of a shard's layers.  Empty for every chip but [`CHIP_NAME`].
///
/// Every shard proof carries one, compressed proofs too, so its encoding is part of the
/// published proof format: an empty sub-proof is two empty vectors.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(bound(serialize = "EF: Serialize", deserialize = "EF: Deserialize<'de>"))]
pub struct KeccakLayersProof<EF> {
    /// The round messages, as coefficients, layer after layer in [`layers`] order.
    pub messages: Vec<EF>,
    /// The input values at each layer's point, layer after layer.
    pub values: Vec<EF>,
}

impl<EF> Default for KeccakLayersProof<EF> {
    fn default() -> Self {
        Self { messages: Vec::new(), values: Vec::new() }
    }
}

impl<EF> KeccakLayersProof<EF> {
    /// Whether there is no sub-proof.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.messages.is_empty() && self.values.is_empty()
    }

    /// Whether the sub-proof has the length of every sub-proof.
    #[must_use]
    pub fn is_well_formed(&self) -> bool {
        self.messages.len() == layers().iter().map(|l| l.messages_len()).sum::<usize>()
            && self.values.len() == layers().iter().map(|l| l.num_inputs()).sum::<usize>()
    }

    /// Each layer with its messages and values.
    ///
    /// # Panics
    /// Panics unless [`Self::is_well_formed`].
    pub fn split(&self) -> impl Iterator<Item = (Layer, &[EF], &[EF])> {
        assert!(self.is_well_formed(), "a Keccak sub-proof of the wrong length");
        let (mut messages, mut values) = (&self.messages[..], &self.values[..]);
        layers().into_iter().map(move |layer| {
            let (m, rest) = messages.split_at(layer.messages_len());
            messages = rest;
            let (v, rest) = values.split_at(layer.num_inputs());
            values = rest;
            (layer, m, v)
        })
    }
}

impl<EF: PrimeCharacteristicRing + Clone> KeccakLayersProof<EF> {
    /// A sub-proof of the right length, all zeros.
    #[must_use]
    pub fn dummy() -> Self {
        Self {
            messages: vec![EF::ZERO; layers().iter().map(|l| l.messages_len()).sum()],
            values: vec![EF::ZERO; layers().iter().map(|l| l.num_inputs()).sum()],
        }
    }
}

/// What the layers leave for the zerocheck to bind.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct KeccakClaims<EF> {
    /// `r_K`, [`NUM_VARS`] coordinates, LSB first.
    pub point: Vec<EF>,
    /// The [`BOUND_COLUMNS`] at `r_K`.
    pub values: Vec<EF>,
}

#[inline]
fn observe_ext<F: Field, EF: BasedVectorSpace<F>, Ch: CanObserve<F>>(ch: &mut Ch, v: &EF) {
    for c in v.as_basis_coefficients_slice() {
        ch.observe(*c);
    }
}

fn horner<EF: Field>(coeffs: &[EF], x: EF) -> EF {
    coeffs.iter().rev().fold(EF::ZERO, |acc, &c| acc * x + c)
}

/// Why a sub-proof is rejected.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum KeccakLayersError {
    /// The sub-proof, the LogUp point or the limb openings have the wrong length.
    Shape,
    /// The weight of the chip's rows in the cube is zero at the LogUp point, so the
    /// first claim says nothing about them.
    ZeroScale,
    /// A round message does not add up to the claim before it.
    RoundSum {
        /// Position of the layer in [`layers`].
        layer: usize,
        /// Round within the layer.
        round: usize,
    },
    /// A layer's last claim is not the layer map of its values.
    FinalClaim {
        /// Position of the layer in [`layers`].
        layer: usize,
    },
}

impl core::fmt::Display for KeccakLayersError {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match self {
            Self::Shape => write!(f, "Keccak layers: a length is wrong"),
            Self::ZeroScale => write!(f, "Keccak layers: the rows have weight zero"),
            Self::RoundSum { layer, round } => {
                write!(f, "Keccak layer {layer}, round {round}: p(0) + p(1) is not the claim")
            }
            Self::FinalClaim { layer } => {
                write!(f, "Keccak layer {layer}: the final claim does not match the values")
            }
        }
    }
}

/// Verify the layers from the LogUp point `zeta` (LSB first, the full cube) and the
/// output limbs there.  Returns the claims the zerocheck must bind.
pub fn verify<F, EF, Ch>(
    proof: &KeccakLayersProof<EF>,
    zeta: &[EF],
    out_at_zeta: &[EF],
    challenger: &mut Ch,
) -> Result<KeccakClaims<EF>, KeccakLayersError>
where
    F: Field,
    EF: ExtensionField<F>,
    Ch: FieldChallenger<F>,
{
    verify_with::<F, EF, Ch>(proof, zeta, out_at_zeta, challenger, &RC)
}

/// [`verify`] for the permutation with the round constants `rc`.
fn verify_with<F, EF, Ch>(
    proof: &KeccakLayersProof<EF>,
    zeta: &[EF],
    out_at_zeta: &[EF],
    challenger: &mut Ch,
    rc: &[u64; 24],
) -> Result<KeccakClaims<EF>, KeccakLayersError>
where
    F: Field,
    EF: ExtensionField<F>,
    Ch: FieldChallenger<F>,
{
    if !proof.is_well_formed() || zeta.len() < NUM_VARS || out_at_zeta.len() != OUT_LIMBS {
        return Err(KeccakLayersError::Shape);
    }
    let mut scale = high_scale(zeta);
    if scale == EF::ZERO {
        return Err(KeccakLayersError::ZeroScale);
    }
    let gamma: EF = challenger.sample_algebra_element();
    let (mut w, mut claim) = first_layer_weights(gamma, out_at_zeta);
    let mut claims = KeccakClaims { point: zeta[..NUM_VARS].to_vec(), values: Vec::new() };
    for (k, (layer, messages, values)) in proof.split().enumerate() {
        let mut alphas = Vec::with_capacity(NUM_VARS);
        for (round, p) in messages.chunks(layer.message_len()).enumerate() {
            if p[0] + horner(p, EF::ONE) != claim {
                return Err(KeccakLayersError::RoundSum { layer: k, round });
            }
            for c in p {
                observe_ext::<F, EF, Ch>(challenger, c);
            }
            let alpha: EF = challenger.sample_algebra_element();
            claim = horner(p, alpha);
            alphas.push(alpha);
        }
        let output = weighted_output(layer, values, &w, rc);
        if scale * eq_eval(&claims.point, &alphas) * output != claim {
            return Err(KeccakLayersError::FinalClaim { layer: k });
        }
        for v in values {
            observe_ext::<F, EF, Ch>(challenger, v);
        }
        let gamma: EF = challenger.sample_algebra_element();
        w = powers(gamma, values.len());
        claim = w.iter().zip(values).fold(EF::ZERO, |a, (&w, &v)| a + w * v);
        scale = EF::ONE;
        claims = KeccakClaims { point: alphas, values: values.to_vec() };
    }
    Ok(claims)
}

/// `eq(point, i)` for `i < len`, bits of `i` against `point` (LSB first).
fn eq_prefix<EF: Field>(point: &[EF], len: usize) -> Vec<EF> {
    let mut table = vec![EF::ONE];
    for &p in point {
        if table.len() >= len {
            break;
        }
        let mut next = Vec::with_capacity(table.len() * 2);
        next.extend(table.iter().map(|&e| e * (EF::ONE - p)));
        next.extend(table.iter().map(|&e| e * p));
        table = next;
    }
    let rest = point
        .iter()
        .skip(table.len().trailing_zeros() as usize)
        .fold(EF::ONE, |a, &p| a * (EF::ONE - p));
    table.truncate(len);
    table.iter_mut().for_each(|e| *e *= rest);
    table
}

fn column_parities(state: &[u64; 25]) -> [u64; 5] {
    core::array::from_fn(|x| (0..5).fold(0, |a, y| a ^ state[5 * y + x]))
}

fn theta(state: &mut [u64; 25]) {
    let c = column_parities(state);
    for (lane, v) in state.iter_mut().enumerate() {
        let x = lane % 5;
        *v ^= c[(x + 4) % 5] ^ c[(x + 1) % 5].rotate_left(1);
    }
}

fn rho_pi_chi(state: &mut [u64; 25]) {
    let mut b = [0u64; 25];
    for (x, rotations) in R.iter().enumerate() {
        for (y, &rotation) in rotations.iter().enumerate() {
            b[5 * ((2 * x + 3 * y) % 5) + y] = state[5 * y + x].rotate_left(rotation);
        }
    }
    for (lane, v) in state.iter_mut().enumerate() {
        let (x, row) = (lane % 5, lane - lane % 5);
        *v = b[lane] ^ (!b[row + (x + 1) % 5] & b[row + (x + 2) % 5]);
    }
}

/// Rounds `first..first + n` of Keccak-f on a state indexed `5y + x`.
pub fn keccak_rounds(state: &mut [u64; 25], first: usize, n: usize) {
    for constant in &RC[first..first + n] {
        theta(state);
        rho_pi_chi(state);
        state[0] ^= constant;
    }
}
