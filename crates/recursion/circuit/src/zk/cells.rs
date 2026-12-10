//! The claims of a zk shard on its mask region ([`zkm_pcs::zk_mask`]) in
//! the circuit.
//!
//! Every native weight reads one extension cell: the `DIM` base cells from
//! an offset, each weighed by the same factor times a basis element.  A
//! circuit weight `(o, w)` stands for those `DIM` weights `(o + ℓ, w·e_ℓ)`,
//! so the circuit computes one product per extension cell.

use p3_field::{Field, PrimeCharacteristicRing};
use zkm_pcs::shard_level::univariate_skip::{SKIP_BITS, SKIP_SIZE};
use zkm_pcs::zk_mask::SKIP_MASK_COEFFICIENTS;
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
