//! Shard-level zerocheck prover: ONE shard-level
//! [`super::types::PartialSumcheckProof<EF>`] covering every chip.
//!
//! # Algorithm
//!
//!   1. Receive `alpha` (per-chip constraint batching) and `gkr_batch_open`
//!      (GKR-opening batch powers), `lambda` (inter-chip RLC) — in this
//!      exact order; the verifier samples the same three.
//!   2. Build one lazy
//!      [`crate::shard_level::zerocheck_poly::ZeroCheckPoly`] per chip,
//!      summing only the chip's real rows with the padded tail handled
//!      analytically by `VirtualGeq`.
//!   3. Seed each chip's claim from its GKR openings
//!      (`Σ openings · β^(1..)`).
//!   4. Send the univariate skip message for the four lowest row
//!      variables ([`super::univariate_skip`], λ-RLC across chips, name
//!      order), sample `r0` and fold every 16-row block with `L_b(r0)`.
//!   5. Reduce the remaining variables via
//!      [`super::sumcheck_poly::reduce_sumcheck_to_evaluation`] into
//!      `univariate_polys` / `claimed_sum` / `point_and_eval`; the point
//!      carries `r0` in its last four slots.

use std::collections::BTreeMap;

use super::sumcheck_poly::append_to_rlc;
use super::types::PartialSumcheckProof;
use crate::air::MachineAir;
use crate::keccak_layers::{
    combined_rows, skip_sums, BindingRounds, HostBindingTable, KeccakClaims, ZerocheckBinding,
};
use crate::multilinear::PaddedMle;
use crate::{Challenge, Chip, StarkGenericConfig, Val};
use p3_challenger::FieldChallenger;
use p3_field::{BasedVectorSpace, Field};
use p3_matrix::dense::RowMajorMatrix;

/// Squeeze the two batching challenges [`prove_shard_zerocheck`] consumes, in
/// the order the verifier replays them.
///
/// The zerocheck transcript draws three EF elements: `alpha` (per-chip
/// constraint batching), `gkr_batch_open` (GKR-opening batch powers), then
/// `lambda` (inter-chip RLC, drawn inside the prove call).  The first two are
/// arguments so the prove call times the argument rather than the draws;
/// keeping their squeeze here keeps the ORDER defined in one place, next to
/// the `lambda` squeeze it must precede.
pub fn sample_zerocheck_batching_challenges<SC>(
    challenger: &mut SC::Challenger,
) -> (Challenge<SC>, Challenge<SC>)
where
    SC: StarkGenericConfig,
{
    let alpha: Challenge<SC> = challenger.sample_algebra_element::<Challenge<SC>>();
    let gkr_batch_open: Challenge<SC> = challenger.sample_algebra_element::<Challenge<SC>>();
    (alpha, gkr_batch_open)
}

/// Shard-level zerocheck prover.
///
/// Pipeline:
///   1. Receive `alpha` (per-chip constraint batching) and
///      `gkr_batch_open` (transcript alignment with the verifier),
///      `lambda` (inter-chip RLC).
///   2. Build one lazy `ZeroCheckPoly` per chip (real rows only; the
///      padded tail is handled analytically by `VirtualGeq`).
///   3. Seed per-chip claims from the GKR openings.
///   4. Send the univariate skip message, sample `r0`, fold each 16-row block.
///   5. Reduce the remaining variables via `reduce_sumcheck_to_evaluation`
///      (λ-RLC across chips).
///
/// * `alpha`, `gkr_batch_open`: squeezed by the caller in that order right
///   before this call; `lambda` is squeezed here, so the transcript order is
///   `alpha → gkr_batch_open → λ`.
/// * `shared_trace_mles`: per-chip main-trace MLE (chip-index order) over the
///   `max_log_row_count` cube, the only host main-trace source.  A host chip's
///   inner is `Mle::new(raw trace)`, so its cells are `inner().guts()`; a
///   device-resident or unexercised chip is a `dummy` (inner `None`, width 0)
///   whose cells come from the device fold / provider fallback.
#[allow(clippy::too_many_arguments)]
pub fn prove_shard_zerocheck<SC, A>(
    chips: &[&Chip<Val<SC>, A>],
    preprocessed_traces: &[crate::multilinear::PaddedMle<Val<SC>>],
    public_values: &[Val<SC>],
    alpha: Challenge<SC>,
    gkr_batch_open: Challenge<SC>,
    logup_evaluations: &super::types::LogUpEvaluations<Challenge<SC>>,
    max_log_row_count: usize,
    challenger: &mut SC::Challenger,
    shared_trace_mles: &[crate::multilinear::PaddedMle<Val<SC>>],
) -> (PartialSumcheckProof<Challenge<SC>>, std::collections::BTreeMap<String, Vec<Challenge<SC>>>)
where
    SC: StarkGenericConfig,
    A: super::constraint_folder::ShardProvableAir<SC>,
{
    let (proof, trace_at_z, _) = prove_shard_zerocheck_with_rows::<SC, A>(
        chips,
        preprocessed_traces,
        public_values,
        alpha,
        gkr_batch_open,
        logup_evaluations,
        max_log_row_count,
        challenger,
        shared_trace_mles,
        false,
        None,
        None,
    );
    (proof, trace_at_z)
}

/// What the zerocheck binds for the Keccak layers.
pub struct KeccakSlot<'a, F: Field, EF> {
    /// The layers' claims on the worker chip's columns.
    pub claims: &'a KeccakClaims<EF>,
    /// The worker chip's committed trace.
    pub trace: &'a PaddedMle<F>,
}

/// [`prove_shard_zerocheck`] over a shard that carries the zk random rows
/// when `zk_rows` is set: a chip's constraint part covers only the 16-row
/// blocks below its random rows, with the padded-row correction taken at its
/// real height ([`crate::shard_level::zk::skip_constraint_tables`]).  The
/// transcript shape is unchanged.
///
/// `mask`: the zk shard's zerocheck mask ([`crate::zk_mask::ZerocheckMask`]),
/// committed in the main round; its challenge `ρ` is drawn right after `λ`,
/// the skip message carries `ρ·2^m·g_0(Z)` and the rounds the rest; `ρ` is
/// returned.  `None` on a plain shard.
///
/// `keccak`: the slot of a shard with the Keccak worker chip.  Its challenge is drawn
/// after `λ` (and `ρ`), and it is the last entry of the λ-RLC.
#[allow(clippy::too_many_arguments)]
pub fn prove_shard_zerocheck_with_rows<SC, A>(
    chips: &[&Chip<Val<SC>, A>],
    preprocessed_traces: &[crate::multilinear::PaddedMle<Val<SC>>],
    public_values: &[Val<SC>],
    alpha: Challenge<SC>,
    gkr_batch_open: Challenge<SC>,
    logup_evaluations: &super::types::LogUpEvaluations<Challenge<SC>>,
    max_log_row_count: usize,
    challenger: &mut SC::Challenger,
    shared_trace_mles: &[crate::multilinear::PaddedMle<Val<SC>>],
    zk_rows: bool,
    mask: Option<&crate::zk_mask::ZerocheckMask<Challenge<SC>>>,
    keccak: Option<KeccakSlot<'_, Val<SC>, Challenge<SC>>>,
) -> (
    PartialSumcheckProof<Challenge<SC>>,
    std::collections::BTreeMap<String, Vec<Challenge<SC>>>,
    Option<Challenge<SC>>,
)
where
    SC: StarkGenericConfig,
    A: super::constraint_folder::ShardProvableAir<SC>,
{
    let n_chips = chips.len();
    assert_eq!(zk_rows, mask.is_some(), "a zk shard masks its zerocheck, a plain one does not");

    let lambda: Challenge<SC> = challenger.sample_algebra_element::<Challenge<SC>>();
    let rho: Option<Challenge<SC>> =
        mask.map(|_| challenger.sample_algebra_element::<Challenge<SC>>());
    let binding = keccak.map(|KeccakSlot { claims, trace }| {
        let binding = ZerocheckBinding::new::<Val<SC>, _>(claims, challenger);
        let cells = trace.inner().as_ref().map_or(&[][..], |m| m.guts().as_slice());
        let rows = combined_rows::<Val<SC>, Challenge<SC>>(cells, binding.gamma);
        (binding, rows)
    });

    let zeta: Vec<Challenge<SC>> = logup_evaluations.point.clone();
    let num_variables = max_log_row_count as u32;
    debug_assert_eq!(
        zeta.len(),
        num_variables as usize,
        "GKR eval point dim {} must equal max_log_row_count {}",
        zeta.len(),
        max_log_row_count,
    );
    let _ = n_chips;

    let mut name_order: Vec<usize> = (0..chips.len()).collect();
    name_order.sort_by(|&i, &j| chips[i].name().cmp(&chips[j].name()));

    use p3_field::PrimeCharacteristicRing;

    use crate::shard_level::zerocheck_poly::{
        compute_padded_row_adjustment, VirtualGeq, ZeroCheckPoly,
    };
    use p3_maybe_rayon::prelude::*;

    use crate::shard_level::univariate_skip::{
        eq_low_bits, fold_rows_16, lagrange_weights, skip_round_poly, tail_weight, SkipChipInput,
        SKIP_BITS, SKIP_SIZE,
    };
    use p3_challenger::CanObserve;

    struct ChipPrep<'c, F: p3_field::Field, EF> {
        main_cells: &'c [F],
        main_width: usize,
        prep_cells: Option<alloc::borrow::Cow<'c, [F]>>,
        prep_width: usize,
        height: usize,
        gkr_powers: Vec<EF>,
        pra: EF,
        zk_real: Option<usize>,
    }

    let mut chip_sumcheck_claims: Vec<Challenge<SC>> = Vec::with_capacity(chips.len());
    let mut preps: Vec<ChipPrep<'_, Val<SC>, Challenge<SC>>> = Vec::with_capacity(chips.len());
    for &chip_idx in name_order.iter() {
        let chip = chips[chip_idx];
        let pm = &shared_trace_mles[chip_idx];
        let name = chip.name().to_string();
        let opening = logup_evaluations
            .chip_openings
            .get(&name)
            .unwrap_or_else(|| panic!("chip {name} missing from logup_evaluations.chip_openings"));

        let prep_trace = &preprocessed_traces[chip_idx];
        let prep_width = prep_trace.num_polynomials();
        let (main_width, main_height): (usize, usize) =
            (pm.num_polynomials(), pm.num_real_entries());
        let zk_real = (zk_rows && main_width > 0).then(|| {
            let real = pm
                .zk_real_height()
                .unwrap_or_else(|| panic!("zk random rows: chip {name} carries no real height"));
            assert_eq!(
                crate::shard_level::zk::committed_height(real, main_width),
                main_height,
                "zk random rows: chip {name} committed {main_height} rows for {real} real ones"
            );
            real
        });

        let combined_width = main_width + prep_width;
        let mut gkr_powers: Vec<Challenge<SC>> = Vec::with_capacity(combined_width);
        {
            let mut acc = Challenge::<SC>::ONE;
            for _ in 0..combined_width {
                acc *= gkr_batch_open;
                gkr_powers.push(acc);
            }
        }
        let claim: Challenge<SC> = {
            let main_full = opening.main_trace_evaluations_full.as_deref().unwrap_or(&[]);
            let prep_full = opening.preprocessed_trace_evaluations_full.as_deref().unwrap_or(&[]);
            main_full
                .iter()
                .chain(prep_full.iter())
                .zip(gkr_powers.iter())
                .fold(Challenge::<SC>::ZERO, |acc, (o, p)| acc + *o * *p)
        };
        chip_sumcheck_claims.push(claim);

        let main_cells: &[Val<SC>] = match pm.inner().as_ref() {
            Some(mle) => mle.guts().as_slice(),
            None => &[],
        };
        let prep_cells: Option<alloc::borrow::Cow<'_, [Val<SC>]>> =
            prep_trace.real_trace_ref().map(|pt| {
                if zk_real.is_some() && pt.values.len() < main_height * prep_width {
                    let mut cells = pt.values.to_vec();
                    cells.resize(main_height * prep_width, Val::<SC>::ZERO);
                    alloc::borrow::Cow::Owned(cells)
                } else {
                    alloc::borrow::Cow::Borrowed(pt.values)
                }
            });
        let pra = compute_padded_row_adjustment::<Val<SC>, Challenge<SC>, A>(
            chip,
            alpha,
            public_values,
            main_width,
            prep_width,
        );
        preps.push(ChipPrep {
            main_cells,
            main_width,
            prep_cells,
            prep_width,
            height: main_height,
            gkr_powers,
            pra,
            zk_real,
        });
    }

    let skip_polys: Vec<crate::shard_level::types::UnivariatePolynomial<Challenge<SC>>> =
        name_order
            .par_iter()
            .zip(preps.par_iter())
            .map(|(&chip_idx, p)| {
                skip_round_poly::<Val<SC>, Challenge<SC>, A>(
                    &SkipChipInput {
                        chip: chips[chip_idx],
                        main_cells: p.main_cells,
                        num_main_cols: p.main_width,
                        prep_cells: p.prep_cells.as_deref(),
                        num_prep_cols: p.prep_width,
                        height: p.height,
                        gkr_powers: &p.gkr_powers,
                        padded_row_adjustment: p.pra,
                        zk_real: p.zk_real,
                    },
                    alpha,
                    public_values,
                    &zeta,
                )
            })
            .collect();
    let mut skip_msg = vec![Challenge::<SC>::ZERO; skip_polys[0].coefficients.len()];
    for sp in &skip_polys {
        for (acc, c) in skip_msg.iter_mut().zip(sp.coefficients.iter()) {
            *acc = *acc * lambda + *c;
        }
    }
    if let Some((b, rows)) = binding.as_ref() {
        let sums = skip_sums(&b.block_eq(rows.len()), rows);
        append_to_rlc(&mut skip_msg, &b.skip_message::<Val<SC>>(&sums), lambda);
    }
    if let Some((g, rho)) = mask.zip(rho) {
        let masking = g.skip_message(num_variables as usize - SKIP_BITS);
        if skip_msg.len() < masking.len() {
            skip_msg.resize(masking.len(), Challenge::<SC>::ZERO);
        }
        for (acc, c) in skip_msg.iter_mut().zip(masking) {
            *acc += rho * c;
        }
    }
    for c in &skip_msg {
        for b in c.as_basis_coefficients_slice() {
            challenger.observe(*b);
        }
    }
    let r0: Challenge<SC> = challenger.sample_algebra_element::<Challenge<SC>>();
    let weights = lagrange_weights::<Val<SC>, Challenge<SC>>(r0);
    let eq_lo = eq_low_bits(&zeta[..SKIP_BITS]);
    let eq_sharp_r0 =
        eq_lo.iter().zip(weights.iter()).fold(Challenge::<SC>::ZERO, |a, (&e, &w)| a + e * w);
    let zeta_anchor_hi: Vec<Challenge<SC>> = zeta[SKIP_BITS..].iter().rev().copied().collect();
    let num_vars_hi = num_variables - SKIP_BITS as u32;

    let post_claims: Vec<Challenge<SC>> =
        skip_polys.iter().map(|sp| sp.eval_at_point(r0)).collect();
    let zerocheck_polys: Vec<ZeroCheckPoly<Val<SC>, Challenge<SC>, Challenge<SC>, A>> = name_order
        .iter()
        .zip(preps)
        .map(|(&chip_idx, p)| {
            let h = p.height;
            let main_folded =
                fold_rows_16::<Val<SC>, Challenge<SC>>(p.main_cells, p.main_width, h, &weights);
            let prep_folded = p
                .prep_cells
                .as_deref()
                .map(|c| fold_rows_16::<Val<SC>, Challenge<SC>>(c, p.prep_width, h, &weights));
            let rho = tail_weight(&weights, h % SKIP_SIZE);
            let virtual_geq = VirtualGeq::new(
                (h / SKIP_SIZE) as u32,
                Challenge::<SC>::ONE,
                rho - Challenge::<SC>::ONE,
                num_vars_hi,
            );
            let initial_geq_value =
                if h > 0 { Challenge::<SC>::ZERO } else { Challenge::<SC>::ONE };
            let zk_tables = p.zk_real.map(|real| {
                crate::shard_level::zk::skip_constraint_tables(
                    &zeta_anchor_hi,
                    eq_sharp_r0,
                    &weights,
                    real,
                    h.div_ceil(SKIP_SIZE),
                )
            });
            let poly = ZeroCheckPoly::<Val<SC>, Challenge<SC>, Challenge<SC>, A>::new(
                chips[chip_idx],
                public_values,
                alpha,
                p.gkr_powers,
                zeta_anchor_hi.clone(),
                main_folded,
                p.main_width,
                prep_folded,
                p.prep_width,
                h.div_ceil(SKIP_SIZE),
                num_vars_hi,
                eq_sharp_r0,
                initial_geq_value,
                p.pra,
                virtual_geq,
            )
            .folded_rows();
            match zk_tables {
                Some((weight, padding)) => poly.with_constraint_weight(weight, padding),
                None => poly,
            }
        })
        .collect();

    let mut binding_rounds = binding
        .as_ref()
        .map(|(b, rows)| BindingRounds::new(b, &weights, HostBindingTable::new(b, rows, &weights)));
    let (mut sumcheck_proof, component_poly_evals) =
        crate::shard_level::sumcheck_poly::reduce_sumcheck_to_evaluation_masked::<
            Val<SC>,
            Challenge<SC>,
            _,
            SC::Challenger,
        >(
            zerocheck_polys,
            challenger,
            post_claims,
            1,
            lambda,
            mask.zip(rho).map(|(g, rho)| (g.rounds(), rho, g.skip_at(r0))),
            binding_rounds.as_mut(),
        );
    sumcheck_proof
        .univariate_polys
        .insert(0, crate::shard_level::types::UnivariatePolynomial { coefficients: skip_msg });
    sumcheck_proof.claimed_sum =
        chip_sumcheck_claims.iter().fold(Challenge::<SC>::ZERO, |acc, &c| acc * lambda + c);
    if let Some((b, _)) = binding.as_ref() {
        sumcheck_proof.claimed_sum = sumcheck_proof.claimed_sum * lambda + b.claim;
    }
    sumcheck_proof.point_and_eval.0.extend(core::iter::repeat_n(r0, SKIP_BITS));
    let mut trace_at_z: std::collections::BTreeMap<String, Vec<Challenge<SC>>> =
        std::collections::BTreeMap::new();
    for (k, &chip_idx) in name_order.iter().enumerate() {
        let name = chips[chip_idx].name().to_string();
        trace_at_z.insert(name, component_poly_evals[k].clone());
    }
    (sumcheck_proof, trace_at_z, rho)
}

/// Max log_degree across a shard's main traces; equals the
/// shard-level zerocheck round count.
pub fn shard_max_log_degree<F: Field>(main_traces: &[RowMajorMatrix<F>]) -> usize {
    main_traces
        .iter()
        .map(|t| {
            let h = t.values.len() / t.width.max(1);
            let pad = h.max(1).next_power_of_two();
            pad.trailing_zeros() as usize
        })
        .max()
        .unwrap_or(0)
}

// Anchor BTreeMap dependency for future per-chip iteration.
fn _btreemap_anchor() -> BTreeMap<String, ()> {
    BTreeMap::new()
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Edge case: shard_max_log_degree with empty input returns 0.
    #[test]
    fn shard_max_log_degree_empty_returns_zero() {
        type F = p3_koala_bear::KoalaBear;
        use p3_matrix::dense::RowMajorMatrix;
        let traces: Vec<RowMajorMatrix<F>> = Vec::new();
        assert_eq!(shard_max_log_degree::<F>(&traces), 0);
    }

    /// Edge case: shard_max_log_degree with single 1-row trace
    /// returns 0 (log2(1) = 0).
    #[test]
    fn shard_max_log_degree_single_row_returns_zero() {
        type F = p3_koala_bear::KoalaBear;
        use p3_field::PrimeCharacteristicRing;
        use p3_matrix::dense::RowMajorMatrix;
        let trace = RowMajorMatrix::new(vec![F::ZERO], 1);
        assert_eq!(shard_max_log_degree::<F>(&[trace]), 0);
    }

    /// shard_max_log_degree finds the max across heterogeneous
    /// trace heights.
    #[test]
    fn shard_max_log_degree_finds_max() {
        type F = p3_koala_bear::KoalaBear;
        use p3_field::PrimeCharacteristicRing;
        use p3_matrix::dense::RowMajorMatrix;
        let t1 = RowMajorMatrix::new(vec![F::ZERO; 8], 2);
        let t2 = RowMajorMatrix::new(vec![F::ZERO; 16], 1);
        let t3 = RowMajorMatrix::new(vec![F::ZERO; 32], 4);
        let traces = vec![t1, t2, t3];
        assert_eq!(shard_max_log_degree::<F>(&traces), 4);
    }
}
