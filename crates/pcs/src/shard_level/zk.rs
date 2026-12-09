//! Random rows for the zk compress configuration: the trace-level half of the
//! zero-knowledge shard proof (feature `zk` for the sampling; the rules and
//! the verifier's arithmetic are always compiled, so one verifier serves
//! both builds).
//!
//! The verifier of a shard learns every main column's multilinear extension
//! at two points: the LogUp-GKR anchor and the zerocheck's reduced point.
//! On the zk configuration every chip therefore commits [`ZK_RANDOM_ROWS`] extra
//! rows after its real ones, so that each column's two openings carry a
//! uniformly random summand and reveal nothing of the real cells.  The real
//! rows are first padded with zero rows to a multiple of the zerocheck's
//! 16-row skip block, so the random rows fill a block of their own
//! ([`committed_height`]).  The proof states each chip's real height next to
//! its committed one, as a second set of degree bits, and the transcript
//! observes both.
//!
//! The random rows must leave both arguments of the shard proof intact:
//!
//! * **Constraints.**  A random row satisfies no constraint, so the
//!   zerocheck drops the blocks that hold them: after the univariate skip
//!   it weighs the constraint polynomial with the equality table cut at the
//!   first random block ([`constraint_weight_table`]), and it takes the
//!   padded-row correction of the zero rows at the real height
//!   ([`skip_constraint_tables`]).  The skip message keeps its degree, as
//!   every block's constraint part still vanishes on the skip domain, and
//!   the cut table's value at the reduced point ([`masked_eq_eval`]) is
//!   what the verifier multiplies the constraint evaluation by.  The trace
//!   openings keep the plain table: they are openings of the committed
//!   columns, random rows included.
//! * **Lookups.**  Past the real height the LogUp first layer counts every
//!   lookup with its multiplicity less that of a zero row, so a zero row
//!   counts nothing and the verifier reconstructs every numerator with the
//!   real height.  The random rows come in pairs that carry the same lookup
//!   values and opposite counts, so their fractions cancel for every
//!   challenge and the lookup argument's balance is unchanged
//!   ([`RandomRowPlan`]).  A lookup whose multiplicity does not depend on
//!   the main columns ([`multiplicity_is_constant_on_main`]) counts zero on
//!   every such row.
//!
//! A column's two openings in the degree-5 extension are ten base-field
//! values, so its random summand is uniform only when the column is free in
//! both the pair's sum and its difference: two scalars per pair, ten over
//! the five pairs.  [`RandomRowPlan::exposed_columns`] names the columns a chip's
//! lookups pin on both and [`RandomRowPlan::half_hidden_columns`] those
//! pinned on one, for the tests to assert both empty.
//!
//! A chip without main columns commits no random rows and is proved and
//! verified as on a plain shard.

use alloc::vec::Vec;

use p3_air::{PairCol, VirtualPairCol};
use p3_field::{BasedVectorSpace, ExtensionField, Field};

use crate::air::MachineAir;
use crate::lookup::Lookup;
use crate::Chip;

/// Random rows appended to every main trace of a zk shard: one per
/// base-field coordinate of a column's two openings, so twice the
/// extension's degree.  In the degree-5 extension that is ten rows, five
/// pairs of two free scalars each.  They fit in one skip block.
pub const ZK_RANDOM_ROWS: usize =
    2 * <crate::InnerChallenge as BasedVectorSpace<crate::InnerVal>>::DIMENSION;
const _: () = assert!(ZK_RANDOM_ROWS <= crate::shard_level::univariate_skip::SKIP_SIZE);

/// Does a configuration's shard carry the random rows?  The zk compress configuration's does;
/// prover and verifier both read it off their own configuration type, never off a
/// proof.
#[cfg(feature = "zk")]
pub fn ring_has_random_rows<SC: crate::WhirRing>() -> bool {
    SC::WHIR_PROFILE == crate::whir::jagged::WhirProfile::ZkCompress
}

/// Without the `zk` feature no configuration carries random rows.
#[cfg(not(feature = "zk"))]
pub fn ring_has_random_rows<SC: crate::WhirRing>() -> bool {
    false
}

/// `log2` of the interaction axis of a shard's LogUp-GKR, as the first
/// layer sizes it: the chips' interactions rounded up to a power of two.
pub fn num_interaction_variables<F: Field, A: MachineAir<F>>(chips: &[&Chip<F, A>]) -> usize {
    let total: usize = chips.iter().map(|chip| chip.sends().len() + chip.receives().len()).sum();
    total.max(1).next_power_of_two().trailing_zeros() as usize
}

/// The committed height of a zk chip with `real` real rows: a chip with
/// main columns pads its real rows with zero rows to a multiple of the
/// zerocheck's 16-row skip block and commits [`ZK_RANDOM_ROWS`] random rows
/// after them, so the random rows fill one block of their own; a chip
/// without main columns has nothing to hide.
pub fn committed_height(real: usize, main_width: usize) -> usize {
    if main_width == 0 {
        real
    } else {
        real.next_multiple_of(crate::shard_level::univariate_skip::SKIP_SIZE) + ZK_RANDOM_ROWS
    }
}

/// Does `lookup`'s multiplicity ignore the main columns?  Such a lookup
/// keeps its multiplicity on a random row (the preprocessed columns are
/// zero there), so its leaf is masked past the constrained height instead
/// of cancelled within the pair.
pub fn multiplicity_is_constant_on_main<F: Field>(lookup: &Lookup<F>) -> bool {
    lookup
        .multiplicity
        .column_weights()
        .iter()
        .all(|(column, weight)| matches!(column, PairCol::Preprocessed(_)) || *weight == F::ZERO)
}

/// The main-column weights and the constant of a virtual column on a row
/// whose preprocessed columns are zero.
fn main_affine<F: Field>(column: &VirtualPairCol<F>, width: usize) -> (Vec<F>, F) {
    let mut weights = alloc::vec![F::ZERO; width];
    for (col, weight) in column.column_weights().iter() {
        if let PairCol::Main(i) = col {
            weights[*i] += *weight;
        }
    }
    (weights, column.constant_term())
}

/// Row-reduce `rows · x = rhs` over `n` unknowns: a particular solution and
/// a basis of the homogeneous solutions, or `None` when the system is
/// inconsistent.
fn solve_affine<F: Field>(
    mut rows: Vec<Vec<F>>,
    mut rhs: Vec<F>,
    n: usize,
) -> Option<(Vec<F>, Vec<Vec<F>>)> {
    let m = rows.len();
    let mut pivot_cols: Vec<usize> = Vec::new();
    let mut r = 0usize;
    for c in 0..n {
        if r == m {
            break;
        }
        let Some(p) = (r..m).find(|&i| rows[i][c] != F::ZERO) else {
            continue;
        };
        rows.swap(r, p);
        rhs.swap(r, p);
        let inv = rows[r][c].inverse();
        for v in rows[r].iter_mut() {
            *v *= inv;
        }
        rhs[r] *= inv;
        let pivot_row = rows[r].clone();
        let pivot_rhs = rhs[r];
        for i in 0..m {
            if i == r || rows[i][c] == F::ZERO {
                continue;
            }
            let f = rows[i][c];
            for (v, p) in rows[i].iter_mut().zip(pivot_row.iter()) {
                *v -= f * *p;
            }
            rhs[i] -= f * pivot_rhs;
        }
        pivot_cols.push(c);
        r += 1;
    }
    if rhs[r..].iter().any(|v| *v != F::ZERO) {
        return None;
    }
    let mut particular = alloc::vec![F::ZERO; n];
    for (i, &c) in pivot_cols.iter().enumerate() {
        particular[c] = rhs[i];
    }
    let mut is_pivot = alloc::vec![false; n];
    for &c in pivot_cols.iter() {
        is_pivot[c] = true;
    }
    let null: Vec<Vec<F>> = (0..n)
        .filter(|&f| !is_pivot[f])
        .map(|f| {
            let mut v = alloc::vec![F::ZERO; n];
            v[f] = F::ONE;
            for (i, &c) in pivot_cols.iter().enumerate() {
                v[c] = -rows[i][f];
            }
            v
        })
        .collect();
    Some((particular, null))
}

/// How one chip's random rows are drawn: the linear spaces a pair's row sum
/// `s = x + x'` and row difference `d = x' − x` range over.
///
/// For every lookup `j` with multiplicity `c_j + L_j·x` and values
/// `e_{j,k} + V_{j,k}·x` on the main columns, the first layer counts a row
/// at or past the real height with `L_j·x` (its multiplicity less that of a
/// zero row, see [`skip_constraint_tables`]), so the pair cancels iff
/// `L_j·s = 0` (opposite counts) and `V_{j,k}·d = 0` (equal values, hence
/// equal denominators for every challenge).  Lookups whose multiplicity is
/// constant on the main columns count zero there and put no condition on
/// the pair.
#[derive(Clone, Debug)]
pub struct RandomRowPlan<F> {
    width: usize,
    sum_null: Vec<Vec<F>>,
    diff_null: Vec<Vec<F>>,
    exposed_dimension: usize,
}

/// The rank of `rows` over `n` unknowns.
fn rank<F: Field>(rows: Vec<Vec<F>>, n: usize) -> usize {
    let m = rows.len();
    let (_, null) = solve_affine(rows, alloc::vec![F::ZERO; m], n).expect("homogeneous");
    n - null.len()
}

impl<F: Field> RandomRowPlan<F> {
    /// The plan of `chip`'s random rows over `width` main columns.
    pub fn new<A: MachineAir<F>>(chip: &Chip<F, A>, width: usize) -> Self {
        let lookups: Vec<&Lookup<F>> = chip.sends().iter().chain(chip.receives().iter()).collect();
        let mut sum_rows = Vec::new();
        let mut sum_rhs = Vec::new();
        let mut diff_rows = Vec::new();
        for lookup in lookups.iter().filter(|l| !multiplicity_is_constant_on_main(l)) {
            let (weights, _) = main_affine(&lookup.multiplicity, width);
            sum_rows.push(weights);
            sum_rhs.push(F::ZERO);
            for value in lookup.values.iter() {
                let (weights, _) = main_affine(value, width);
                diff_rows.push(weights);
            }
        }
        let diff_rhs = alloc::vec![F::ZERO; diff_rows.len()];
        let sum_rows_for_rank = sum_rows.clone();
        let (_, sum_null) =
            solve_affine(sum_rows, sum_rhs, width).expect("a homogeneous system is consistent");
        let sum_rank = width - sum_null.len();
        let diff_rank = rank(diff_rows.clone(), width);
        let joint_rank =
            rank(sum_rows_for_rank.into_iter().chain(diff_rows.clone()).collect(), width);
        let (_, diff_null) =
            solve_affine(diff_rows, diff_rhs, width).expect("a homogeneous system is consistent");
        let exposed_dimension = sum_rank + diff_rank - joint_rank;
        Self { width, sum_null, diff_null, exposed_dimension }
    }

    /// The dimension of the linear functionals of a row that the random
    /// rows leave in the clear: the combinations of main columns that are at
    /// once a combination of the lookups' multiplicities and one of their
    /// values, since both the pair's sum and its difference are fixed on
    /// them.  Their multilinear extensions at the two opening points are
    /// what the shard proof still reveals of the real rows; zero means the
    /// openings reveal nothing.
    pub fn exposed_dimension(&self) -> usize {
        self.exposed_dimension
    }

    /// The main columns the lookups pin in both the sum and the difference
    /// of a pair: their random rows are determined, so their openings would
    /// stay in the clear.
    pub fn exposed_columns(&self) -> Vec<usize> {
        (0..self.width)
            .filter(|&k| {
                self.sum_null.iter().all(|v| v[k] == F::ZERO)
                    && self.diff_null.iter().all(|v| v[k] == F::ZERO)
            })
            .collect()
    }

    /// The main columns free in just one of a pair's sum and difference:
    /// one random scalar per pair, five over the five pairs, where the ten
    /// base-field coordinates of two openings need ten.
    pub fn half_hidden_columns(&self) -> Vec<usize> {
        (0..self.width)
            .filter(|&k| {
                self.sum_null.iter().any(|v| v[k] != F::ZERO)
                    != self.diff_null.iter().any(|v| v[k] != F::ZERO)
            })
            .collect()
    }

    /// `pairs` cancelling pairs of rows, row-major, drawn with `random`.
    pub fn sample(&self, pairs: usize, mut random: impl FnMut() -> F) -> Vec<F> {
        let half = F::TWO.inverse();
        let mut out = Vec::with_capacity(2 * pairs * self.width);
        for _ in 0..pairs {
            let mut s = alloc::vec![F::ZERO; self.width];
            for basis in self.sum_null.iter() {
                let r = random();
                for (si, bi) in s.iter_mut().zip(basis) {
                    *si += r * *bi;
                }
            }
            let mut d = alloc::vec![F::ZERO; self.width];
            for basis in self.diff_null.iter() {
                let r = random();
                for (di, bi) in d.iter_mut().zip(basis) {
                    *di += r * *bi;
                }
            }
            out.extend(s.iter().zip(&d).map(|(&si, &di)| (si - di) * half));
            out.extend(s.iter().zip(&d).map(|(&si, &di)| (si + di) * half));
        }
        out
    }
}

/// The zerocheck's constraint weight on a zk chip: the big-endian equality
/// table of `anchor` on the rows below `constrained`, zero on the rows from
/// there to `committed`.  Its multilinear extension replaces the plain
/// table on the constraint part of the chip's zerocheck polynomial.
pub fn constraint_weight_table<EF: Field>(
    anchor: &[EF],
    constrained: usize,
    committed: usize,
) -> Vec<EF> {
    let mut table =
        crate::shard_level::zerocheck_poly::partial_lagrange_prefix(anchor, constrained);
    table.resize(committed, EF::ZERO);
    table
}

/// Whether the random rows hide a column opened at the LogUp-GKR anchor and
/// at the zerocheck's skip point `(r0, z_hi)`: the `2·D` base-field
/// coordinates of its two openings (`D` the extension's degree) are
/// `A·w + B·r` for the real rows `w` and the random rows `r` of rows
/// `start..start + ZK_RANDOM_ROWS`, and `B` is the square matrix of the two
/// openings' row weights at those rows, in coordinates: `eq(anchor, b)` for
/// the anchor and `L_{b mod 16}(r0) · eq(z_hi, ⌊b/16⌋)` for the skip point.
/// `B` of full rank makes the coordinates uniform; a lower rank leaves a
/// linear functional of the real rows in the clear, so the verifier rejects
/// the challenges
/// ([`crate::shard_level::verifier::JaggedShardVerifyError::DegenerateChallenge`]).
/// Both points are big-endian as in [`masked_eq_eval`].
///
/// The random rows fill one skip block, so the rows share their high bits,
/// whose weights scale each opening's coordinates invertibly: the rank is
/// that of the rows' weights inside the block, the anchor's last
/// `SKIP_BITS` coordinates and `r0`'s Lagrange values.  Uniform challenges
/// meet a singular `B` with negligible probability (Schwartz–Zippel on its
/// determinant), and an honest prover that meets one proves again.
///
/// # Panics
/// Panics if the points disagree on dimension or the random rows do not fit
/// the cube.
#[must_use]
pub fn random_rows_hide<F: p3_field::TwoAdicField, EF: ExtensionField<F>>(
    anchor: &[EF],
    r0: EF,
    z_hi: &[EF],
    start: usize,
) -> bool {
    use crate::shard_level::univariate_skip::{lagrange_weights, SKIP_BITS, SKIP_SIZE};
    let m = anchor.len();
    assert_eq!(
        z_hi.len() + SKIP_BITS,
        m,
        "random_rows_hide: anchor and point disagree on dimension"
    );
    assert!(start + ZK_RANDOM_ROWS <= 1usize << m, "random_rows_hide: rows do not fit");
    let eq_be = |point: &[EF], row: usize| -> EF {
        let n = point.len();
        point.iter().enumerate().fold(EF::ONE, |acc, (k, &x)| {
            acc * if (row >> (n - 1 - k)) & 1 == 1 { x } else { EF::ONE - x }
        })
    };
    let lagrange = lagrange_weights::<F, EF>(r0);
    let dim = <EF as BasedVectorSpace<F>>::DIMENSION;
    let mut rows: Vec<Vec<F>> = alloc::vec![Vec::with_capacity(ZK_RANDOM_ROWS); 2 * dim];
    for row in start..start + ZK_RANDOM_ROWS {
        let skip = lagrange[row % SKIP_SIZE] * eq_be(z_hi, row / SKIP_SIZE);
        for (p, weight) in [eq_be(anchor, row), skip].into_iter().enumerate() {
            for (c, &coordinate) in weight.as_basis_coefficients_slice().iter().enumerate() {
                rows[p * dim + c].push(coordinate);
            }
        }
    }
    rank(rows, ZK_RANDOM_ROWS) == 2 * dim
}

/// `Σ_{b < rows} eq(anchor, b) · eq(z, b)` over the big-endian rows `b` of
/// the cube (`anchor[0]` and `z[0]` pair with the row's top bit): the value
/// at `z` of the multilinear extension of [`constraint_weight_table`].
pub fn masked_eq_eval<EF: Field>(anchor: &[EF], z: &[EF], rows: usize) -> EF {
    let m = anchor.len();
    assert_eq!(z.len(), m, "masked_eq_eval: anchor and point disagree on dimension");
    assert!(rows <= 1usize << m, "masked_eq_eval: {rows} rows do not fit 2^{m}");
    let lo = |k: usize| (EF::ONE - anchor[k]) * (EF::ONE - z[k]);
    let hi = |k: usize| anchor[k] * z[k];
    let mut suffix = alloc::vec![EF::ONE; m + 1];
    for k in (0..m).rev() {
        suffix[k] = suffix[k + 1] * (lo(k) + hi(k));
    }
    if rows == 1usize << m {
        return suffix[0];
    }
    let mut acc = EF::ZERO;
    let mut prefix = EF::ONE;
    let mut remaining = rows;
    for k in 0..m {
        if remaining == 0 {
            break;
        }
        let half = 1usize << (m - 1 - k);
        if remaining >= half {
            acc += prefix * lo(k) * suffix[k + 1];
            prefix *= hi(k);
            remaining -= half;
        } else {
            prefix *= lo(k);
        }
    }
    acc
}

/// The zk constraint tables of one chip over its folded 16-row blocks,
/// after the univariate skip sampled `r0` (`weights` = `L_b(r0)`):
///
/// * the weight `W(x) = eq#(ζ_lo, r0) · eq(ζ_hi, x)` on the blocks below the
///   random rows (`x < ⌈real/16⌉`) and zero on the others, with `anchor_hi`
///   the GKR point's high coordinates (big-endian) and `eq_sharp_r0` its
///   low-bit factor at `r0`;
/// * the padded-row indicator `G(x) = Σ_{b : 16x + b ≥ real} L_b(r0)`, which
///   is nonzero only on the last real block (its zero rows) and above.  The
///   table stops at the chip's last block, so its extension is the skip
///   threshold at `real` less the one at `16·blocks`.
///
/// `blocks` is the number of folded blocks the chip holds.
pub fn skip_constraint_tables<EF: Field>(
    anchor_hi: &[EF],
    eq_sharp_r0: EF,
    weights: &[EF; crate::shard_level::univariate_skip::SKIP_SIZE],
    real: usize,
    blocks: usize,
) -> (Vec<EF>, Vec<EF>) {
    use crate::shard_level::univariate_skip::{tail_weight, SKIP_SIZE};
    let constrained_blocks = real.div_ceil(SKIP_SIZE);
    let weight: Vec<EF> = constraint_weight_table(anchor_hi, constrained_blocks, blocks)
        .into_iter()
        .map(|w| w * eq_sharp_r0)
        .collect();
    let padding: Vec<EF> = (0..blocks)
        .map(|x| {
            let row0 = x * SKIP_SIZE;
            if row0 >= real {
                EF::ONE
            } else if row0 + SKIP_SIZE <= real {
                EF::ZERO
            } else {
                tail_weight(weights, real - row0)
            }
        })
        .collect();
    (weight, padding)
}

/// A uniform element of `F`: a uniform draw below the field order.
#[cfg(feature = "zk")]
pub fn random_element<F: p3_field::PrimeField64>(rng: &mut impl rand::Rng) -> F {
    F::from_u64(rng.gen_range(0..F::ORDER_U64))
}

/// Append [`ZK_RANDOM_ROWS`] random rows to every main trace of a shard,
/// drawn under the chip's [`RandomRowPlan`].  A chip without main columns
/// is left alone.  The traces keep their cube.
///
/// # Panics
/// When a trace names no chip, a chip's lookups admit no cancelling pair,
/// or a chip has an odd number of random rows to draw.
#[cfg(feature = "zk")]
pub fn append_random_rows<F, A>(
    chips: &[Chip<F, A>],
    traces: crate::traces::Traces<F>,
    rng: &mut impl rand::Rng,
) -> crate::traces::Traces<F>
where
    F: p3_field::PrimeField64,
    A: MachineAir<F>,
{
    use crate::multilinear::PaddedMle;
    use crate::whir::mle::Mle;
    use p3_matrix::dense::RowMajorMatrix;

    assert!(ZK_RANDOM_ROWS.is_multiple_of(2), "random rows come in pairs");
    let named_traces = traces
        .named_traces
        .into_iter()
        .map(|(name, pm)| {
            let width = pm.num_polynomials();
            let Some(mle) = pm.inner().as_ref() else {
                return (name, pm);
            };
            if width == 0 {
                return (name, pm);
            }
            let chip = chips
                .iter()
                .find(|chip| chip.name() == name)
                .unwrap_or_else(|| panic!("zk random rows: trace {name} names no chip"));
            let plan = RandomRowPlan::new(chip, width);
            let exposed = plan.exposed_columns();
            let half_hidden = plan.half_hidden_columns();
            if !exposed.is_empty() || !half_hidden.is_empty() {
                tracing::warn!(
                    chip = %name,
                    pinned = ?exposed,
                    half_hidden = ?half_hidden,
                    "zk random rows: the chip's lookups pin these main columns, their openings \
                     are not hidden"
                );
            }
            let mut values: Vec<F> = mle.guts().as_slice().to_vec();
            let real = values.len() / width;
            values.resize(
                real.next_multiple_of(crate::shard_level::univariate_skip::SKIP_SIZE) * width,
                F::ZERO,
            );
            values.extend(plan.sample(ZK_RANDOM_ROWS / 2, || random_element::<F>(rng)));
            debug_assert_eq!(values.len(), committed_height(real, width) * width);
            let padded = PaddedMle::padded_with_zeros(
                alloc::sync::Arc::new(Mle::from_row_major(RowMajorMatrix::new(values, width))),
                pm.num_variables(),
            )
            .with_zk_real_height(real);
            (name, padded)
        })
        .collect();
    crate::traces::Traces { named_traces }
}

/// The numerator and denominator one lookup contributes on `main_row`
/// (preprocessed columns zero), for the tests.
#[cfg(test)]
fn lookup_fraction<F: Field, EF: p3_field::ExtensionField<F>>(
    lookup: &Lookup<F>,
    main_row: &[F],
    alpha: EF,
    betas: &[EF],
) -> (F, EF) {
    crate::shard_level::row_gkr::first_layer::generate_interaction_vals::<F, EF>(
        lookup,
        &[],
        main_row,
        true,
        alpha,
        betas,
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::lookup::LookupKind;
    use crate::{InnerChallenge as EF, InnerVal as F};
    use p3_air::VirtualPairCol;
    use p3_field::PrimeCharacteristicRing;

    fn lookup(values: Vec<VirtualPairCol<F>>, multiplicity: VirtualPairCol<F>) -> Lookup<F> {
        Lookup {
            values,
            multiplicity,
            kind: LookupKind::Byte,
            scope: crate::air::LookupScope::Local,
            instance: 0,
        }
    }

    fn lcg(seed: &mut u64) -> F {
        *seed = seed.wrapping_mul(6364136223846793005).wrapping_add(1442695040888963407);
        F::from_u64(*seed >> 11)
    }

    fn ef(seed: &mut u64) -> EF {
        EF::from(lcg(seed)) + EF::from(lcg(seed)) * EF::from_u64(1 << 20)
    }

    /// A plan built from a lookup list rather than a chip: the chip-level
    /// constructor only collects the chip's lookups.
    fn plan_of(lookups: &[Lookup<F>], width: usize) -> RandomRowPlan<F> {
        let mut sum_rows = Vec::new();
        let mut sum_rhs = Vec::new();
        let mut diff_rows = Vec::new();
        for l in lookups.iter().filter(|l| !multiplicity_is_constant_on_main(l)) {
            let (w, _) = main_affine(&l.multiplicity, width);
            sum_rows.push(w);
            sum_rhs.push(F::ZERO);
            for v in l.values.iter() {
                diff_rows.push(main_affine(v, width).0);
            }
        }
        let n = diff_rows.len();
        let (_, sum_null) = solve_affine(sum_rows.clone(), sum_rhs, width).unwrap();
        let sum_rank = width - sum_null.len();
        let diff_rank = rank(diff_rows.clone(), width);
        let joint_rank = rank(sum_rows.into_iter().chain(diff_rows.clone()).collect(), width);
        let (_, diff_null) = solve_affine(diff_rows, alloc::vec![F::ZERO; n], width).unwrap();
        let exposed_dimension = sum_rank + diff_rank - joint_rank;
        RandomRowPlan { width, sum_null, diff_null, exposed_dimension }
    }

    /// The random rows hide a column at uniform challenges for every block
    /// they can start at, and the check rejects the challenges whose
    /// block weight vanishes at either opening, which leave half the
    /// coordinates in the clear.
    #[test]
    fn random_rows_hide_rejects_a_vanishing_block_weight() {
        use crate::shard_level::univariate_skip::SKIP_SIZE;
        let mut seed = 11u64;
        let mut ef = || EF::from_basis_coefficients_fn(|_| lcg(&mut seed));
        let m = 22;
        for start in [0, SKIP_SIZE, 5 * SKIP_SIZE, (1 << 18) + 3 * SKIP_SIZE] {
            for _ in 0..8 {
                let anchor: Vec<EF> = (0..m).map(|_| ef()).collect();
                let z_hi: Vec<EF> = (0..m - 4).map(|_| ef()).collect();
                let r0 = ef();
                assert!(random_rows_hide::<F, EF>(&anchor, r0, &z_hi, start));
                let mut flat = anchor.clone();
                flat[0] = EF::ONE;
                assert!(!random_rows_hide::<F, EF>(&flat, r0, &z_hi, start), "anchor's top bit");
                let mut flat_hi = z_hi.clone();
                flat_hi[0] = EF::ONE;
                assert!(
                    !random_rows_hide::<F, EF>(&anchor, r0, &flat_hi, start),
                    "skip point's top bit"
                );
            }
        }
    }

    #[test]
    fn solve_affine_particular_and_null_space() {
        let rows = alloc::vec![
            alloc::vec![F::ONE, F::TWO, F::ZERO, F::ONE],
            alloc::vec![F::ZERO, F::ONE, F::ONE, F::ZERO],
        ];
        let rhs = alloc::vec![F::from_u64(7), F::from_u64(3)];
        let (p, null) = solve_affine(rows.clone(), rhs.clone(), 4).unwrap();
        let apply = |x: &[F]| -> Vec<F> {
            rows.iter().map(|r| r.iter().zip(x).map(|(a, b)| *a * *b).sum()).collect()
        };
        assert_eq!(apply(&p), rhs);
        assert_eq!(null.len(), 2);
        for v in &null {
            assert!(apply(v).iter().all(|x| *x == F::ZERO));
        }
        let inconsistent = alloc::vec![alloc::vec![F::ONE, F::ONE], alloc::vec![F::TWO, F::TWO]];
        assert!(solve_affine(inconsistent, alloc::vec![F::ONE, F::ONE], 2).is_none());
    }

    /// Every pair's lookup fractions cancel for random challenges, the
    /// masked lookup keeps its constant multiplicity, and the free columns
    /// vary between draws.
    #[test]
    fn pairs_cancel_every_lookup() {
        let width = 5;
        let lookups = alloc::vec![
            lookup(
                alloc::vec![
                    VirtualPairCol::single_main(1),
                    VirtualPairCol::sum_main(alloc::vec![2, 3])
                ],
                VirtualPairCol::single_main(0),
            ),
            lookup(
                alloc::vec![VirtualPairCol::single_main(2)],
                VirtualPairCol::new_main(alloc::vec![(0, F::ONE), (4, F::TWO)], F::ONE),
            ),
            lookup(alloc::vec![VirtualPairCol::single_main(3)], VirtualPairCol::constant(F::ONE)),
        ];
        assert!(!multiplicity_is_constant_on_main(&lookups[0]));
        assert!(multiplicity_is_constant_on_main(&lookups[2]));
        let plan = plan_of(&lookups, width);
        assert!(plan.exposed_columns().is_empty(), "{:?}", plan.exposed_columns());
        assert_eq!(plan.exposed_dimension(), 0);
        let mut seed = 7u64;
        let rows = plan.sample(3, || lcg(&mut seed));
        assert_eq!(rows.len(), 6 * width);
        let alpha = ef(&mut seed);
        let betas: Vec<EF> = (0..3).map(|_| ef(&mut seed)).collect();
        let zero = alloc::vec![F::ZERO; width];
        for pair in rows.chunks_exact(2 * width) {
            let (a, b) = pair.split_at(width);
            for l in &lookups[..2] {
                let (n0, _) = lookup_fraction::<F, EF>(l, &zero, alpha, &betas);
                let (na, da) = lookup_fraction::<F, EF>(l, a, alpha, &betas);
                let (nb, db) = lookup_fraction::<F, EF>(l, b, alpha, &betas);
                assert_eq!(da, db, "equal values within the pair");
                assert_eq!((na - n0) + (nb - n0), F::ZERO, "opposite counts within the pair");
            }
            let (n0, _) = lookup_fraction::<F, EF>(&lookups[2], &zero, alpha, &betas);
            let (na, _) = lookup_fraction::<F, EF>(&lookups[2], a, alpha, &betas);
            assert_eq!(na - n0, F::ZERO, "a constant multiplicity counts zero on a random row");
        }
        let again = plan.sample(3, || lcg(&mut seed));
        assert_ne!(rows, again);
    }

    #[test]
    fn a_multiplicity_pinned_by_its_values_is_exposed() {
        let lookups = alloc::vec![lookup(
            alloc::vec![VirtualPairCol::single_main(0)],
            VirtualPairCol::single_main(0)
        )];
        let plan = plan_of(&lookups, 2);
        assert_eq!(plan.exposed_columns(), alloc::vec![0]);
        assert_eq!(plan.exposed_dimension(), 1);
        let diagonal = alloc::vec![lookup(
            alloc::vec![VirtualPairCol::sum_main(alloc::vec![0, 1])],
            VirtualPairCol::new_main(alloc::vec![(0, F::ONE), (1, F::ONE)], F::ZERO),
        )];
        let plan = plan_of(&diagonal, 2);
        assert!(plan.exposed_columns().is_empty());
        assert_eq!(plan.exposed_dimension(), 1, "the column sum is pinned though no column is");
    }

    #[test]
    fn a_column_pinned_on_one_side_is_half_hidden() {
        let lookups = alloc::vec![lookup(
            alloc::vec![VirtualPairCol::single_main(1)],
            VirtualPairCol::single_main(0)
        )];
        let plan = plan_of(&lookups, 3);
        assert!(plan.exposed_columns().is_empty());
        assert_eq!(plan.exposed_dimension(), 0);
        assert_eq!(plan.half_hidden_columns(), alloc::vec![0, 1]);
        let constant = alloc::vec![lookup(
            alloc::vec![VirtualPairCol::single_main(1)],
            VirtualPairCol::constant(F::ONE)
        )];
        assert!(plan_of(&constant, 3).half_hidden_columns().is_empty());
    }

    /// The closed form agrees with the brute-force sum over the cube at every
    /// cut, in the big-endian convention of the prover's table.
    #[test]
    fn masked_eq_matches_the_cut_table() {
        let mut seed = 3u64;
        for m in 0..=5usize {
            let anchor: Vec<EF> = (0..m).map(|_| ef(&mut seed)).collect();
            let z: Vec<EF> = (0..m).map(|_| ef(&mut seed)).collect();
            let eq_z = crate::shard_level::zerocheck_poly::partial_lagrange_prefix(&z, 1 << m);
            for rows in 0..=(1usize << m) {
                let table = constraint_weight_table(&anchor, rows, 1 << m);
                let brute: EF = table.iter().zip(&eq_z).map(|(w, e)| *w * *e).sum();
                assert_eq!(masked_eq_eval(&anchor, &z, rows), brute, "m={m} rows={rows}");
            }
        }
    }
}
