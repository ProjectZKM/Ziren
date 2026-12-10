//! The claims of a zk shard on its mask region ([`zkm_pcs::zk_mask`]) in
//! the circuit.
//!
//! Every native weight reads one extension cell: the `DIM` base cells from
//! an offset, each weighed by the same factor times a basis element.  A
//! circuit weight `(o, w)` stands for those `DIM` weights `(o + ℓ, w·e_ℓ)`,
//! so the circuit computes one product per extension cell.

use p3_field::{Field, PrimeCharacteristicRing};
use zkm_pcs::shard_level::univariate_skip::{SKIP_BITS, SKIP_SIZE};
use zkm_pcs::zk_mask::{
    GkrRoundCells, ZkCellLayout, GKR_MASK_DEGREE, SKIP_MASK_COEFFICIENTS,
};
use zkm_pcs::{InnerChallenge, InnerVal};
use zkm_recursion_compiler::ir::{Builder, Ext, SymbolicExt};

use crate::CircuitConfig;

/// The extension's dimension over the base field.
pub const DIM: usize = zkm_recursion_core::D;

/// `Σ_k Σ_ℓ w_k·e_ℓ·cell[o_k + ℓ] = value`: the circuit form of
/// [`zkm_pcs::zk_mask::ZkCellClaim`], one weight per extension cell.
#[derive(Clone)]
pub struct ZkCellClaimVariable<C: CircuitConfig> {
    pub value: Ext<C::F, C::EF>,
    pub weights: Vec<(usize, Ext<C::F, C::EF>)>,
}

/// The circuit form of [`zkm_pcs::zk_mask::JaggedMaskClaim`].
#[derive(Clone, Copy)]
pub struct JaggedMaskClaimVariable<C: CircuitConfig> {
    pub rho: Ext<C::F, C::EF>,
    pub weight: Ext<C::F, C::EF>,
    pub scale: Ext<C::F, C::EF>,
}

/// The basis of the extension over the base field.
pub fn basis() -> Vec<InnerChallenge> {
    zkm_pcs::zk_mask::basis::<InnerVal, InnerChallenge>()
}

/// The weights of `scale·g(point)` for a mask of `degree` whose cells start
/// at `offset` ([`zkm_pcs::zk_mask::mask_claim_weights`]): `scale·(z_i^j −
/// 1/2)` on the extension cell of `c_{i,j}`.
pub fn mask_claim_weights<C: CircuitConfig<F = InnerVal, EF = InnerChallenge>>(
    builder: &mut Builder<C>,
    offset: usize,
    degree: usize,
    point: &[Ext<C::F, C::EF>],
    scale: Ext<C::F, C::EF>,
) -> Vec<(usize, Ext<C::F, C::EF>)> {
    let half = InnerChallenge::TWO.inverse();
    let mut weights = Vec::with_capacity(point.len() * degree);
    for (i, &z) in point.iter().enumerate() {
        let mut power: Ext<C::F, C::EF> = z;
        for j in 0..degree {
            if j > 0 {
                power = builder.eval(power * z);
            }
            let w: Ext<C::F, C::EF> = builder.eval((SymbolicExt::from(power) - half) * scale);
            weights.push((offset + (i * degree + j) * DIM, w));
        }
    }
    weights
}

/// The weights of `scale·g(point)` for the zerocheck's mask whose cells
/// start at `offset` ([`zkm_pcs::zk_mask::zerocheck_claim_weights`]): the
/// skip coefficients `c_{0,j}` weighed by `r0^j − [16 | j]`, `r0` the last
/// coordinate, then the round univariates over the high coordinates.
pub fn zerocheck_claim_weights<C: CircuitConfig<F = InnerVal, EF = InnerChallenge>>(
    builder: &mut Builder<C>,
    offset: usize,
    point: &[Ext<C::F, C::EF>],
    scale: Ext<C::F, C::EF>,
) -> Vec<(usize, Ext<C::F, C::EF>)> {
    let n = point.len();
    assert!(n > SKIP_BITS, "zerocheck mask point of {n} coordinates");
    let r0 = point[n - 1];
    let mut weights = Vec::with_capacity(SKIP_MASK_COEFFICIENTS);
    let mut power: Ext<C::F, C::EF> = r0;
    for j in 1..=SKIP_MASK_COEFFICIENTS {
        if j > 1 {
            power = builder.eval(power * r0);
        }
        let w: Ext<C::F, C::EF> = if j % SKIP_SIZE == 0 {
            builder.eval((SymbolicExt::from(power) - InnerChallenge::ONE) * scale)
        } else {
            builder.eval(power * scale)
        };
        weights.push((offset + (j - 1) * DIM, w));
    }
    weights.extend(mask_claim_weights(
        builder,
        offset + SKIP_MASK_COEFFICIENTS * DIM,
        zkm_pcs::zk_mask::ZEROCHECK_MASK_DEGREE,
        &point[..n - SKIP_BITS],
        scale,
    ));
    weights
}

/// A public affine function of the mask cells, `constant + Σ_k w_k·cell[o_k]`
/// over extension cells: the circuit form of
/// [`zkm_pcs::shard_level::row_gkr::zk::CellAffine`].
#[derive(Clone)]
pub struct CellAffineVariable<C: CircuitConfig> {
    pub constant: SymbolicExt<C::F, C::EF>,
    pub weights: Vec<(usize, SymbolicExt<C::F, C::EF>)>,
}

impl<C: CircuitConfig<F = InnerVal, EF = InnerChallenge>> CellAffineVariable<C> {
    pub fn zero() -> Self {
        Self { constant: SymbolicExt::ZERO, weights: Vec::new() }
    }

    pub fn scaled(&self, s: SymbolicExt<C::F, C::EF>) -> Self {
        Self {
            constant: self.constant.clone() * s.clone(),
            weights: self.weights.iter().map(|(o, w)| (*o, w.clone() * s.clone())).collect(),
        }
    }

    pub fn add(&mut self, other: &Self) {
        self.constant = self.constant.clone() + other.constant.clone();
        self.weights.extend(other.weights.iter().cloned());
    }

    /// The claim `Σ w·cell = total − constant` of a transcript value `total`
    /// that this function must equal.
    pub fn claim(
        &self,
        builder: &mut Builder<C>,
        total: SymbolicExt<C::F, C::EF>,
    ) -> ZkCellClaimVariable<C> {
        let value = builder.eval(total - self.constant.clone());
        let weights = self.weights.iter().map(|(o, w)| (*o, builder.eval(w.clone()))).collect();
        ZkCellClaimVariable { value, weights }
    }
}

/// `E_N = Z·(a_0 + a_1 ℓ)` and `E_D = Z·(b_0 + b_1 ℓ)`: what a round's layer
/// mask adds to the masked layer evaluation at the line point
/// ([`zkm_pcs::shard_level::row_gkr::zk::layer_offsets`]).
pub fn layer_offsets<C: CircuitConfig<F = InnerVal, EF = InnerChallenge>>(
    cells: &GkrRoundCells,
    z: SymbolicExt<C::F, C::EF>,
    line: SymbolicExt<C::F, C::EF>,
) -> (CellAffineVariable<C>, CellAffineVariable<C>) {
    let cell = |k: usize| cells.layer + k * DIM;
    let numerator = vec![(cell(0), z.clone()), (cell(1), z.clone() * line.clone())];
    let denominator = vec![(cell(2), z.clone()), (cell(3), z * line)];
    (
        CellAffineVariable { constant: SymbolicExt::ZERO, weights: numerator },
        CellAffineVariable { constant: SymbolicExt::ZERO, weights: denominator },
    )
}

/// The virtual slice at `(z_h, z_c)`
/// ([`zkm_pcs::shard_level::row_gkr::zk::virtual_leaves`]): numerator
/// `p·eq(z_c, 0)·(1 − 2z_h)`, denominator
/// `1 + eq(z_c, 1)·[(1 − z_h)(u_0 − 1) + z_h(u_1 − 1)]`.
pub fn virtual_leaves<C: CircuitConfig<F = InnerVal, EF = InnerChallenge>>(
    layout: &ZkCellLayout,
    z_h: SymbolicExt<C::F, C::EF>,
    z_c: &[SymbolicExt<C::F, C::EF>],
) -> (CellAffineVariable<C>, CellAffineVariable<C>) {
    assert!(!z_c.is_empty(), "the virtual slice needs an interaction variable");
    assert_eq!(layout.dim, DIM, "the mask layout is of another extension");
    let one = SymbolicExt::<C::F, C::EF>::ONE;
    let rest = z_c[1..].iter().fold(one.clone(), |acc, z| acc * (one.clone() - z.clone()));
    let eq0 = (one.clone() - z_c[0].clone()) * rest.clone();
    let eq1 = z_c[0].clone() * rest;
    let cell = |k: usize| layout.virtual_leaves + k * DIM;
    let numerator = CellAffineVariable {
        constant: SymbolicExt::ZERO,
        weights: vec![(cell(0), eq0 * (one.clone() - z_h.clone() - z_h.clone()))],
    };
    let denominator = CellAffineVariable {
        constant: one.clone() - eq1.clone(),
        weights: vec![(cell(1), eq1.clone() * (one - z_h.clone())), (cell(2), eq1 * z_h)],
    };
    (numerator, denominator)
}

/// The claim function a masked LogUp-GKR round leaves, `κ + ρ·g(r')`
/// ([`zkm_pcs::shard_level::row_gkr::zk`]): `κ = (λ·E_N + E_D) / 2^m` over
/// the offsets the round entered with, and the round's sumcheck mask at the
/// reduced point.
pub fn round_claim_function<C: CircuitConfig<F = InnerVal, EF = InnerChallenge>>(
    builder: &mut Builder<C>,
    cells: &GkrRoundCells,
    offsets: (&CellAffineVariable<C>, &CellAffineVariable<C>),
    lambda: Ext<C::F, C::EF>,
    rho: Ext<C::F, C::EF>,
    reduced_point: &[Ext<C::F, C::EF>],
) -> CellAffineVariable<C> {
    let m = reduced_point.len();
    let mut kappa = offsets.0.scaled(lambda.into());
    kappa.add(offsets.1);
    let inverse = InnerChallenge::TWO.exp_u64(m as u64).inverse();
    let mut function = kappa.scaled(SymbolicExt::from(inverse));
    function.weights.extend(
        mask_claim_weights(builder, cells.sumcheck, GKR_MASK_DEGREE, reduced_point, rho)
            .into_iter()
            .map(|(o, w)| (o, w.into())),
    );
    function
}
