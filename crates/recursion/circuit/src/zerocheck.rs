//! In-circuit zerocheck verifier helpers.
//!
//! Hosts the small, self-contained helpers used by the WHIR-
//! pipeline shard verifier's zerocheck phase:
//!
//!   - [`full_geq`]: in-circuit "≥" indicator for one boolean point
//!     versus an extension-field point; it gives the padded-row mask
//!     that gates the zerocheck constraint outside the real-data
//!     window of each chip.
//!   - [`eq_eval`]: `eq(x, y) = Π_i (x_i y_i + (1−x_i)(1−y_i))` for two
//!     extension-field points of the same dimension; it ties the
//!     GKR-evaluation point to the sumcheck-reduced point.
//!
//! The full `verify_zerocheck` orchestrator composes these helpers
//! with [`crate::sumcheck::verify_sumcheck`], constraint folding, and
//! per-chip openings batching.

use std::marker::PhantomData;

use p3_air::{Air, BaseAir};
use p3_field::{Algebra, PrimeCharacteristicRing, TwoAdicField};
use zkm_pcs::folder::PairWindow;
use zkm_pcs::{air::MachineAir, ChipOpenedValues, MachineChip, OpeningShapeError};
use zkm_recursion_compiler::ir::{Builder, Ext, Felt, IrIter, SymbolicExt, SymbolicFelt};

use crate::challenger::FieldChallengerVariable;
use crate::chip_opened_values::JaggedShardOpenedValuesVariable;
use crate::constraint_folder::ShardConstraintFolder;
use crate::keccak_layers::KeccakClaimsVariable;
use crate::logup_proof::LogUpEvaluations;
use crate::partial_sumcheck::PartialSumcheckProof;
use crate::{CircuitConfig, KoalaBearFriParametersVariable};

/// In-circuit "≥" indicator for `eval_point` ≥ `threshold` in
/// lexicographic order, where `threshold` is a boolean point and
/// `eval_point` is an extension-field point.
///
/// Both points must have the same dimension.  Output is `1` if
/// `eval_point` lexicographically dominates `threshold`, `0`
/// otherwise (when both are boolean), and a soft interpolation
/// when `eval_point` is a non-boolean extension element.
///
/// Used by the zerocheck verifier to mask out the padded-row
/// region of each chip: constraints fire only for real rows
/// (indices below the chip's height), so the padded-row adjustment
/// gets multiplied by `geq(degree, sumcheck_point)` to zero it out
/// for in-range positions.
///
/// Iterates MSB-first — note this differs from the LSB-first
/// `partial_lagrange` convention used elsewhere in Ziren's WHIR
/// port.
pub fn full_geq<C: CircuitConfig>(
    threshold: &[SymbolicExt<C::F, C::EF>],
    eval_point: &[SymbolicExt<C::F, C::EF>],
) -> SymbolicExt<C::F, C::EF> {
    assert_eq!(
        threshold.len(),
        eval_point.len(),
        "full_geq: threshold and eval_point must have equal dimension"
    );
    threshold.iter().rev().zip(eval_point.iter().rev()).fold(SymbolicExt::ONE, |acc, (x, y)| {
        let one = SymbolicExt::ONE;
        ((one - *y) * (one - *x) + *y * *x) * acc + *y * (one - *x)
    })
}

/// Full Lagrange equality evaluation for two extension-field points.
/// Computes
///
/// ```text
///   eq(a, b) = Π_k ((1 - a_k)(1 - b_k) + a_k · b_k)
/// ```
///
/// — the indicator that a == b on the boolean hypercube, lifted to
/// the extension field via the standard multilinear extension.
///
/// Used by the zerocheck verifier to check that the GKR-emitted
/// evaluation point matches the sumcheck-reduced point.
pub fn eq_eval<C: CircuitConfig>(
    a: &[SymbolicExt<C::F, C::EF>],
    b: &[SymbolicExt<C::F, C::EF>],
) -> SymbolicExt<C::F, C::EF> {
    assert_eq!(a.len(), b.len(), "eq_eval: points must have equal dimension");
    let one = SymbolicExt::<C::F, C::EF>::ONE;
    a.iter().zip(b.iter()).fold(one, |acc, (ai, bi)| acc * ((one - *ai) * (one - *bi) + *ai * *bi))
}

/// Verify that a chip's opening has the expected per-batch widths.
///
/// Returns `Ok(())` if the preprocessed and main widths match the
/// chip's expected dimensions; otherwise returns an
/// [`OpeningShapeError`].  Called by the zerocheck verifier
/// before evaluating the chip's constraints to catch shape
/// mismatches early.
pub fn verify_opening_shape<C, SC, A>(
    chip: &MachineChip<SC, A>,
    opening: &ChipOpenedValues<Ext<C::F, C::EF>>,
) -> Result<(), OpeningShapeError>
where
    C: CircuitConfig<F = SC::Val>,
    SC: KoalaBearFriParametersVariable<C>,
    A: MachineAir<C::F>,
{
    if opening.preprocessed.local.len() != chip.preprocessed_width() {
        return Err(OpeningShapeError::PreprocessedWidthMismatch(
            chip.preprocessed_width(),
            opening.preprocessed.local.len(),
        ));
    }
    if opening.main.local.len() != chip.width() {
        return Err(OpeningShapeError::MainWidthMismatch(chip.width(), opening.main.local.len()));
    }
    Ok(())
}

/// Verify a chip's jagged-pipeline opening has the expected
/// per-batch widths.  Mirrors [`verify_opening_shape`] but
/// consumes the jagged-shape opening type.
pub fn verify_opening_shape_jagged<C, SC, A>(
    chip: &MachineChip<SC, A>,
    opening: &crate::chip_opened_values::JaggedChipOpenedValuesVariable<C>,
) -> Result<(), OpeningShapeError>
where
    C: CircuitConfig<F = SC::Val>,
    SC: KoalaBearFriParametersVariable<C>,
    A: MachineAir<C::F>,
{
    if opening.preprocessed.local.len() != chip.preprocessed_width() {
        return Err(OpeningShapeError::PreprocessedWidthMismatch(
            chip.preprocessed_width(),
            opening.preprocessed.local.len(),
        ));
    }
    if opening.main.local.len() != chip.width() {
        return Err(OpeningShapeError::MainWidthMismatch(chip.width(), opening.main.local.len()));
    }
    Ok(())
}

/// Zerocheck verifier wrapper that threads the trait bounds needed
/// for [`MachineChip::eval`] dispatch through a [`ShardConstraintFolder`].
///
/// Methods are gathered on this zero-sized struct so the
/// `where SymbolicExt: Algebra<EF>` + `for<'a> Air<...>` bounds
/// can be declared once at impl level rather than repeated at every
/// function signature, as in [`crate::stark::StarkVerifier`].
///
/// `SC` is generic for the same reason as in `StarkVerifier`:
/// keeping `MachineChip<SC, A>` opaque lets the compiler elaborate
/// `MachineChip<SC, A>::F = SC::Val = C::F` (via the
/// `C: CircuitConfig<F = SC::Val>` bound) so the `Chip::eval` impl's
/// `ZKMAirBuilder<F = chip.F>` requirement unifies with the folder's
/// `AirBuilder::F = C::F`.  Pinning `SC` to `KoalaBearPoseidon2`
/// up front sounds cleaner but trips a normalisation gap where the
/// compiler doesn't see `Chip<KoalaBear, A>::F` and `C::F` as the
/// same type even with `C::F = KoalaBear` declared.
pub struct ShardZerocheckVerifier<C, SC, A>(PhantomData<(C, SC, A)>);

impl<C, SC, A> ShardZerocheckVerifier<C, SC, A>
where
    C::F: TwoAdicField,
    SC: KoalaBearFriParametersVariable<C>,
    C: CircuitConfig<F = SC::Val>,
    A: MachineAir<C::F> + for<'b> Air<ShardConstraintFolder<'b, C>>,
    SymbolicExt<C::F, C::EF>: Algebra<C::EF>,
{
    /// Evaluate a chip's constraint polynomial at the sumcheck point
    /// implied by `opening` (the chip's preprocessed and main local
    /// values), returning the constraint accumulator as a single Ext
    /// value.
    ///
    /// `local_cumulative_sum` threads through to the
    /// `MultiTableAirBuilder` impl on the folder so
    /// chips that read them via that trait see consistent values
    /// (in the jagged pipeline these come from the LogUp-GKR
    /// sumcheck output, not a per-chip permutation column).
    /// Variant of [`Self::eval_constraints`] consuming a
    /// [`JaggedChipOpenedValuesVariable`] (with the cumulative
    /// sums and degree bundled into the opening).
    #[allow(clippy::too_many_arguments)]
    pub fn eval_constraints_jagged<'a>(
        builder: &mut Builder<C>,
        chip: &MachineChip<SC, A>,
        opening: &'a crate::chip_opened_values::JaggedChipOpenedValuesVariable<C>,
        alpha: Ext<C::F, C::EF>,
        public_values: &'a [Felt<C::F>],
    ) -> Ext<C::F, C::EF> {
        let preprocessed_row: Vec<SymbolicExt<C::F, C::EF>> =
            opening.preprocessed.local.iter().map(|e| (*e).into()).collect();
        let main_row: Vec<SymbolicExt<C::F, C::EF>> =
            opening.main.local.iter().map(|e| (*e).into()).collect();
        let preprocessed = PairWindow { local: &preprocessed_row, next: &preprocessed_row };
        let main = PairWindow { local: &main_row, next: &main_row };
        let zero_lcs = Self::zero_local_cumulative_sum(builder);
        let mut folder = ShardConstraintFolder::<C> {
            preprocessed,
            main,
            alpha,
            accumulator: SymbolicExt::ZERO,
            public_values,
            local_cumulative_sum: &zero_lcs,
            _marker: PhantomData,
        };
        chip.eval(&mut folder);
        builder.eval(folder.accumulator)
    }

    /// Zero `local_cumulative_sum` for the zerocheck constraint folder,
    /// matching the host (`eval_air_constraints_at_row`).
    fn zero_local_cumulative_sum(builder: &mut Builder<C>) -> Ext<C::F, C::EF> {
        builder.constant(C::EF::ZERO)
    }

    /// Variant of [`Self::compute_padded_row_adjustment`]
    /// consuming a [`JaggedChipOpenedValuesVariable`] (so the
    /// per-chip cumulative-sum references come from the opening
    /// rather than parallel slices).
    #[allow(clippy::too_many_arguments)]
    pub fn compute_padded_row_adjustment_jagged<'a>(
        builder: &mut Builder<C>,
        chip: &MachineChip<SC, A>,
        _opening: &'a crate::chip_opened_values::JaggedChipOpenedValuesVariable<C>,
        alpha: Ext<C::F, C::EF>,
        public_values: &'a [Felt<C::F>],
    ) -> Ext<C::F, C::EF> {
        let main_width = chip.width();
        let preproc_width = chip.preprocessed_width();
        let preproc_row: Vec<SymbolicExt<C::F, C::EF>> = vec![SymbolicExt::ZERO; preproc_width];
        let main_row: Vec<SymbolicExt<C::F, C::EF>> = vec![SymbolicExt::ZERO; main_width];
        let zero_lcs = Self::zero_local_cumulative_sum(builder);
        let mut folder = ShardConstraintFolder::<C> {
            preprocessed: PairWindow { local: &preproc_row, next: &preproc_row },
            main: PairWindow { local: &main_row, next: &main_row },
            alpha,
            accumulator: SymbolicExt::ZERO,
            public_values,
            local_cumulative_sum: &zero_lcs,
            _marker: PhantomData,
        };
        chip.eval(&mut folder);
        builder.eval(folder.accumulator)
    }

    /// Full zerocheck-phase verifier for a single shard.
    ///
    /// Replays the jagged zerocheck IOP on the in-circuit
    /// transcript: samples the per-chip constraint-folding scalar,
    /// the GKR-batch-open challenge, and the chip-RLC scalar; for
    /// each chip, batches the constraint accumulator with the
    /// padded-row mask and the chip's main+preprocessed openings;
    /// asserts the cross-chip RLC matches the prover's claimed
    /// evaluation; reduces the GKR-side modifier into the zerocheck
    /// `claimed_sum`; runs [`crate::sumcheck::verify_zerocheck_skip_sumcheck`]; and observes the
    /// per-chip openings into the transcript so the next phase
    /// (jagged PCS opening) sees a consistent challenger state.
    ///
    /// # Arguments
    ///
    ///   * `shard_chips` — ordered slice of chips active in this
    ///     shard, parallel to `opened_values.chips`.
    ///   * `opened_values` — per-chip preprocessed/main openings
    ///     at the sumcheck-reduced point.
    ///   * `chip_degrees` — per-chip "degree point" (big-endian
    ///     boolean coordinates of the chip's height); used by
    ///     [`full_geq`] to compute the padded-row mask.
    ///   * `cumulative_sums` — per-chip local cumulative-sum value
    ///     from the LogUp-GKR sumcheck output.
    ///   * `gkr_evaluations` — output of [`verify_logup_gkr`]:
    ///     the GKR-emitted evaluation point + per-chip column
    ///     evaluations the zerocheck reduction targets.
    ///   * `zerocheck_proof` — the zerocheck sumcheck proof
    ///     itself.
    ///   * `pcs_max_log_row_count` — the PCS verifier's
    ///     `max_log_row_count` parameter; the zerocheck reduced
    ///     point's dimension is asserted equal to this.
    ///   * `public_values` — shard public values (passed through
    ///     to per-chip constraint folders).
    ///   * `challenger` — in-circuit transcript.
    #[allow(clippy::too_many_arguments)]
    #[allow(clippy::type_complexity)]
    pub fn verify_zerocheck<'a, FC>(
        builder: &mut Builder<C>,
        shard_chips: &[&MachineChip<SC, A>],
        opened_values: &'a JaggedShardOpenedValuesVariable<C>,
        gkr_evaluations: &LogUpEvaluations<Ext<C::F, C::EF>>,
        zerocheck_proof: &PartialSumcheckProof<Ext<C::F, C::EF>>,
        pcs_max_log_row_count: usize,
        public_values: &'a [Felt<C::F>],
        challenger: &mut FC,
        keccak: Option<&(usize, KeccakClaimsVariable<C>)>,
    ) where
        FC: FieldChallengerVariable<C, C::Bit>,
    {
        let mask = Self::verify_zerocheck_masked(
            builder,
            shard_chips,
            opened_values,
            gkr_evaluations,
            zerocheck_proof,
            pcs_max_log_row_count,
            public_values,
            challenger,
            None,
            keccak,
        );
        assert!(mask.is_none(), "a plain zerocheck leaves no mask residue");
    }

    /// [`Self::verify_zerocheck`], and with `zk_real_heights` the masked
    /// zerocheck of a zk shard
    /// (`zkm_pcs::shard_level::verifier`, the `zk_real_heights` branches): the
    /// mask challenge `ρ` follows `λ`, a chip with main columns weighs its
    /// constraints over the blocks below its random rows and pads between
    /// its real and held heights, and the final value is not asserted.
    /// Returns `(ρ, residue)`, the claim the mask region must meet.  The real
    /// heights are constants of the program: the child's shape is fixed.
    ///
    /// `keccak`: the position of a plain shard's Keccak worker chip and its layers'
    /// claims, bound by one more entry of the λ-RLC.
    #[allow(clippy::too_many_arguments)]
    #[allow(clippy::type_complexity)]
    pub fn verify_zerocheck_masked<'a, FC>(
        builder: &mut Builder<C>,
        shard_chips: &[&MachineChip<SC, A>],
        opened_values: &'a JaggedShardOpenedValuesVariable<C>,
        gkr_evaluations: &LogUpEvaluations<Ext<C::F, C::EF>>,
        zerocheck_proof: &PartialSumcheckProof<Ext<C::F, C::EF>>,
        pcs_max_log_row_count: usize,
        public_values: &'a [Felt<C::F>],
        challenger: &mut FC,
        zk_real_heights: Option<&[usize]>,
        keccak: Option<&(usize, KeccakClaimsVariable<C>)>,
    ) -> Option<(Ext<C::F, C::EF>, Ext<C::F, C::EF>)>
    where
        FC: FieldChallengerVariable<C, C::Bit>,
    {
        assert_eq!(
            shard_chips.len(),
            opened_values.chips.len(),
            "verify_zerocheck: chip count mismatch (chips={}, openings={})",
            shard_chips.len(),
            opened_values.chips.len(),
        );

        let zero_ext: Ext<C::F, C::EF> = builder.eval(SymbolicExt::ZERO);
        let one_ext: Ext<C::F, C::EF> = builder.eval(SymbolicExt::ONE);

        let alpha = challenger.sample_ext(builder);
        let gkr_batch_open_ext = challenger.sample_ext(builder);
        let gkr_batch_open_challenge: SymbolicExt<C::F, C::EF> = gkr_batch_open_ext.into();
        let lambda = challenger.sample_ext(builder);
        let rho = zk_real_heights.map(|_| challenger.sample_ext(builder));

        use zkm_pcs::shard_level::univariate_skip::SKIP_BITS;
        let point_symbolic: Vec<SymbolicExt<C::F, C::EF>> =
            zerocheck_proof.point_and_eval.0.iter().map(|x| (*x).into()).collect();
        let n_point = point_symbolic.len();
        assert!(n_point > SKIP_BITS, "verify_zerocheck: point too short for the skip");
        let z_hi = &point_symbolic[..n_point - SKIP_BITS];
        crate::univariate_skip::assert_off_skip_domain(builder, point_symbolic[n_point - 1]);
        let skip_weights: Vec<SymbolicExt<C::F, C::EF>> =
            crate::univariate_skip::lagrange_weights::<C>(point_symbolic[n_point - 1])
                .into_iter()
                .map(|w| {
                    let e: Ext<C::F, C::EF> = builder.eval(w);
                    e.into()
                })
                .collect();
        let skip_suffix_sums: Vec<SymbolicExt<C::F, C::EF>> =
            crate::univariate_skip::weight_suffix_sums::<C>(&skip_weights)
                .into_iter()
                .map(|w| {
                    let e: Ext<C::F, C::EF> = builder.eval(w);
                    e.into()
                })
                .collect();
        let gkr_point: Vec<SymbolicExt<C::F, C::EF>> =
            gkr_evaluations.point.iter().map(|x| (*x).into()).collect();
        let gkr_hi_anchor: Vec<SymbolicExt<C::F, C::EF>> =
            gkr_point[SKIP_BITS..].iter().rev().copied().collect();
        let zerocheck_eq_val: Ext<C::F, C::EF> = builder.eval(
            crate::univariate_skip::eq_sharp::<C>(&gkr_point[..SKIP_BITS], &skip_weights)
                * eq_eval::<C>(&gkr_hi_anchor, z_hi),
        );
        assert!(
            zk_real_heights.is_none() || keccak.is_none(),
            "a zero-knowledge shard cannot hold the Keccak worker chip: its layer sumchecks are \
             not masked"
        );
        let binding = keccak.map(|(k, claims)| {
            claims.binding_terms(
                builder,
                challenger,
                &skip_weights,
                z_hi,
                &opened_values.chips[*k].main.local,
            )
        });

        if let (Some(rho), Some(heights)) = (rho, zk_real_heights) {
            use zkm_pcs::shard_level::univariate_skip::SKIP_SIZE;
            let one = SymbolicExt::<C::F, C::EF>::ONE;
            builder.assert_ext_ne(rho, C::F::ZERO);
            assert_random_rows_full_rank::<C>(builder, &gkr_point[..SKIP_BITS], &skip_weights);
            for (opening, &real) in opened_values.chips.iter().zip(heights) {
                if opening.main.local.is_empty() {
                    continue;
                }
                let block = real.div_ceil(SKIP_SIZE);
                let bits = z_hi.len();
                let scale =
                    gkr_hi_anchor.iter().zip(z_hi).enumerate().fold(one, |acc, (k, (&a, &z))| {
                        acc * if (block >> (bits - 1 - k)) & 1 == 1 {
                            a * z
                        } else {
                            (one - a) * (one - z)
                        }
                    });
                builder.assert_ext_ne(scale, C::F::ZERO);
            }
        }

        let max_elements = shard_chips
            .iter()
            .map(|chip| chip.width() + chip.preprocessed_width())
            .max()
            .unwrap_or(0);
        let gkr_batch_open_challenge_powers: Vec<SymbolicExt<C::F, C::EF>> =
            std::iter::successors(Some(SymbolicExt::ONE), |prev| {
                Some(*prev * gkr_batch_open_challenge)
            })
            .skip(1)
            .take(max_elements)
            .collect();

        let mut rlc_eval: Ext<C::F, C::EF> = zero_ext;

        let chip_contributions: Vec<Ext<C::F, C::EF>> = shard_chips
            .iter()
            .zip(opened_values.chips.iter())
            .enumerate()
            .ir_par_map_collect(builder, |builder, (i, (chip, opening))| {
                let degree = &opening.degree;

                verify_opening_shape_jagged::<C, SC, A>(chip, opening)
                    .expect("verify_zerocheck: chip opening shape mismatch");

                let dimension = zerocheck_proof.point_and_eval.0.len();
                assert_eq!(
                    dimension, pcs_max_log_row_count,
                    "verify_zerocheck: zerocheck point dimension {} != pcs max_log_row_count {}",
                    dimension, pcs_max_log_row_count,
                );

                let mut z_extended: Vec<SymbolicExt<C::F, C::EF>> =
                    Vec::with_capacity(z_hi.len() + 1);
                z_extended.push(SymbolicExt::ZERO);
                z_extended.extend_from_slice(z_hi);

                let degree_symbolic: Vec<SymbolicExt<C::F, C::EF>> =
                    degree.iter().map(|x| (*x).into()).collect();
                for (i, x) in degree_symbolic.iter().enumerate() {
                    builder.assert_ext_eq(*x * (*x - SymbolicExt::ONE), SymbolicExt::ZERO);
                    if i >= 1 {
                        builder.assert_ext_eq(
                            *x * *degree_symbolic.first().unwrap(),
                            SymbolicExt::ZERO,
                        );
                    }
                }

                assert_eq!(
                    degree_symbolic.len(),
                    dimension + 1,
                    "verify_zerocheck: chip degree must have N + 1 bits",
                );
                let geq_val = crate::univariate_skip::skip_geq::<C>(
                    &degree_symbolic,
                    &z_extended,
                    &skip_suffix_sums,
                );
                let padded_row_adjustment = Self::compute_padded_row_adjustment_jagged(
                    builder,
                    chip,
                    opening,
                    alpha,
                    public_values,
                );

                let constraint_eval_ext =
                    Self::eval_constraints_jagged(builder, chip, opening, alpha, public_values);
                let pra_sym: SymbolicExt<C::F, C::EF> = padded_row_adjustment.into();
                let ce_sym: SymbolicExt<C::F, C::EF> = constraint_eval_ext.into();
                let constraint_eval: SymbolicExt<C::F, C::EF> = ce_sym - pra_sym * geq_val;

                let openings_batch: SymbolicExt<C::F, C::EF> = opening
                    .main
                    .local
                    .iter()
                    .chain(opening.preprocessed.local.iter())
                    .copied()
                    .zip(
                        gkr_batch_open_challenge_powers
                            .iter()
                            .take(opening.main.local.len() + opening.preprocessed.local.len())
                            .copied(),
                    )
                    .map(|(opening, power)| {
                        let o_sym: SymbolicExt<C::F, C::EF> = opening.into();
                        o_sym * power
                    })
                    .sum();

                let eq_sym: SymbolicExt<C::F, C::EF> = zerocheck_eq_val.into();
                let contribution: Ext<C::F, C::EF> = match zk_real_heights
                    .filter(|_| !opening.main.local.is_empty())
                {
                    Some(heights) => {
                        use zkm_pcs::shard_level::univariate_skip::SKIP_SIZE;
                        let real = heights[i];
                        let weight =
                            crate::univariate_skip::eq_sharp::<C>(
                                &gkr_point[..SKIP_BITS],
                                &skip_weights,
                            ) * masked_eq_eval::<C>(&gkr_hi_anchor, z_hi, real.div_ceil(SKIP_SIZE));
                        let held = zkm_pcs::shard_level::zk::committed_height(real, 1)
                            .next_multiple_of(SKIP_SIZE);
                        let padding = crate::univariate_skip::skip_geq::<C>(
                            &height_bits::<C>(real, dimension + 1),
                            &z_extended,
                            &skip_suffix_sums,
                        ) - crate::univariate_skip::skip_geq::<C>(
                            &height_bits::<C>(held, dimension + 1),
                            &z_extended,
                            &skip_suffix_sums,
                        );
                        builder
                            .eval(eq_sym * openings_batch + weight * (ce_sym - pra_sym * padding))
                    }
                    None => builder.eval(eq_sym * (constraint_eval + openings_batch)),
                };
                contribution
            });

        for contribution in chip_contributions {
            let rlc_sym: SymbolicExt<C::F, C::EF> = rlc_eval.into();
            let lambda_sym: SymbolicExt<C::F, C::EF> = lambda.into();
            rlc_eval = builder.eval(rlc_sym * lambda_sym + contribution);
        }
        if let Some((_, value)) = binding {
            let rlc_sym: SymbolicExt<C::F, C::EF> = rlc_eval.into();
            let lambda_sym: SymbolicExt<C::F, C::EF> = lambda.into();
            rlc_eval = builder.eval(rlc_sym * lambda_sym + value);
        }

        let mask = match rho {
            Some(rho) => {
                let final_eval: SymbolicExt<C::F, C::EF> = zerocheck_proof.point_and_eval.1.into();
                let rlc_sym: SymbolicExt<C::F, C::EF> = rlc_eval.into();
                Some((rho, builder.eval(final_eval - rlc_sym)))
            }
            None => {
                builder.assert_ext_eq(rlc_eval, zerocheck_proof.point_and_eval.1);
                None
            }
        };

        let zerocheck_sum_modifications_from_gkr: Vec<SymbolicExt<C::F, C::EF>> = gkr_evaluations
            .chip_openings
            .values()
            .zip(opened_values.chips.iter())
            .map(|(chip_evaluation, _opening)| {
                let main_full = chip_evaluation.main_trace_evaluations_full.as_deref().expect(
                    "rev claim-collapse requires main_trace_evaluations_full \
                             (the shard prover always sets it)",
                );
                let prep_full =
                    chip_evaluation.preprocessed_trace_evaluations_full.as_deref().unwrap_or(&[]);
                main_full
                    .iter()
                    .copied()
                    .chain(prep_full.iter().copied())
                    .zip(gkr_batch_open_challenge_powers.iter().copied())
                    .map(|(o, power)| {
                        let o_sym: SymbolicExt<C::F, C::EF> = o.into();
                        o_sym * power
                    })
                    .sum::<SymbolicExt<C::F, C::EF>>()
            })
            .collect();

        let zero_sym: SymbolicExt<C::F, C::EF> = zero_ext.into();
        let lambda_sym: SymbolicExt<C::F, C::EF> = lambda.into();
        let zerocheck_sum_modification: SymbolicExt<C::F, C::EF> =
            zerocheck_sum_modifications_from_gkr
                .iter()
                .fold(zero_sym, |acc, modification| lambda_sym * acc + *modification);
        let zerocheck_sum_modification = match binding {
            Some((claim, _)) => zerocheck_sum_modification * lambda_sym + claim,
            None => zerocheck_sum_modification,
        };

        builder.assert_ext_eq(zerocheck_proof.claimed_sum, zerocheck_sum_modification);

        let _ = one_ext;

        crate::sumcheck::verify_zerocheck_skip_sumcheck::<C, FC>(
            builder,
            challenger,
            zerocheck_proof,
        );

        let len_felt: Felt<C::F> = builder.constant(C::F::from_canonical_usize(shard_chips.len()));
        challenger.observe(builder, len_felt);
        for opening in opened_values.chips.iter() {
            crate::logup_gkr::observe_length_prefixed_ext_slice::<C, FC>(
                builder,
                challenger,
                &opening.preprocessed.local,
            );
            crate::logup_gkr::observe_length_prefixed_ext_slice::<C, FC>(
                builder,
                challenger,
                &opening.main.local,
            );
        }
        mask
    }
}

/// The big-endian bits of a constant height.
fn height_bits<C: CircuitConfig>(height: usize, bit_len: usize) -> Vec<SymbolicExt<C::F, C::EF>> {
    (0..bit_len)
        .map(|i| {
            let shift = bit_len - 1 - i;
            if shift < usize::BITS as usize && (height >> shift) & 1 == 1 {
                SymbolicExt::ONE
            } else {
                SymbolicExt::ZERO
            }
        })
        .collect()
}

/// Asserts that the weights of a zk shard's random rows inside their skip
/// block have full rank (`zkm_pcs::shard_level::zk::random_rows_hide`): the
/// rows' `eq` weights at `anchor`, the last `SKIP_BITS` coordinates of the
/// LogUp-GKR point (least significant first), and their Lagrange weights
/// `skip_weights`, both in base-field coordinates.
///
/// The coordinates come from [`CircuitConfig::ext2felt`], which binds them to
/// the weight they decompose: a coordinate the prover could choose would give
/// it a matrix of full rank for any challenges.
fn assert_random_rows_full_rank<C: CircuitConfig>(
    builder: &mut Builder<C>,
    anchor: &[SymbolicExt<C::F, C::EF>],
    skip_weights: &[SymbolicExt<C::F, C::EF>],
) {
    use zkm_pcs::shard_level::zk::ZK_RANDOM_ROWS;
    use zkm_recursion_core::D;

    let one = SymbolicExt::<C::F, C::EF>::ONE;
    let mut weights: Vec<Vec<SymbolicFelt<C::F>>> =
        (0..2 * D).map(|_| Vec::with_capacity(ZK_RANDOM_ROWS)).collect();
    for (row, skip_weight) in skip_weights.iter().enumerate().take(ZK_RANDOM_ROWS) {
        let anchor_weight = anchor
            .iter()
            .enumerate()
            .fold(one, |acc, (i, &x)| acc * if (row >> i) & 1 == 1 { x } else { one - x });
        for (opening, weight) in [anchor_weight, *skip_weight].into_iter().enumerate() {
            let weight: Ext<C::F, C::EF> = builder.eval(weight);
            for (c, coordinate) in C::ext2felt(builder, weight).into_iter().enumerate() {
                weights[opening * D + c].push(coordinate.into());
            }
        }
    }
    let rank: SymbolicFelt<C::F> = determinant(&weights, SymbolicFelt::ZERO, |entry| {
        let entry: Felt<C::F> = builder.eval(entry);
        entry.into()
    });
    builder.assert_felt_ne(rank, C::F::ZERO);
}

/// The determinant of the square matrix `a`, without a division (Bird's
/// algorithm): with `μ(X)` the strict upper triangle of `X` over the diagonal
/// `μ(X)_ii = −Σ_{k>i} X_kk` and `F(X) = μ(X)·a`,
/// `det a = (−1)^{n−1}·F^{n−1}(a)_{00}`.  `settle` is applied to every entry
/// of a product, so that a symbolic entry stays one variable.
///
/// The zk zerocheck uses it for the rank of the random rows' weights
/// (`zkm_pcs::shard_level::zk::random_rows_hide`).  The random rows share
/// one skip block, so a chip's weights are those inside the block, the same
/// for every chip, times two per-chip scalars: the rank is full exactly when
/// this determinant and both scalars are not zero.
pub fn determinant<T>(a: &[Vec<T>], zero: T, mut settle: impl FnMut(T) -> T) -> T
where
    T: Clone + core::ops::Add<Output = T> + core::ops::Sub<Output = T> + core::ops::Mul<Output = T>,
{
    let n = a.len();
    assert!(n > 0 && a.iter().all(|row| row.len() == n), "determinant: a square matrix");
    let mut x = a.to_vec();
    for _ in 1..n {
        let mut mu = vec![vec![zero.clone(); n]; n];
        let mut tail = zero.clone();
        for i in (0..n).rev() {
            mu[i][i] = tail.clone();
            tail = tail - x[i][i].clone();
            for j in i + 1..n {
                mu[i][j] = x[i][j].clone();
            }
        }
        x =
            (0..n)
                .map(|i| {
                    (0..n)
                        .map(|j| {
                            settle((i..n).fold(zero.clone(), |acc, k| {
                                acc + mu[i][k].clone() * a[k][j].clone()
                            }))
                        })
                        .collect()
                })
                .collect();
    }
    let corner = x[0][0].clone();
    if n.is_multiple_of(2) {
        zero - corner
    } else {
        corner
    }
}

/// `Σ_{b < rows} eq(anchor, b)·eq(z, b)` over the big-endian rows `b` of the
/// cube, for a constant `rows` (`zkm_pcs::shard_level::zk::masked_eq_eval`).
pub fn masked_eq_eval<C: CircuitConfig>(
    anchor: &[SymbolicExt<C::F, C::EF>],
    z: &[SymbolicExt<C::F, C::EF>],
    rows: usize,
) -> SymbolicExt<C::F, C::EF> {
    let m = anchor.len();
    assert_eq!(z.len(), m, "masked_eq_eval: anchor and point disagree on dimension");
    assert!(rows <= 1usize << m, "masked_eq_eval: {rows} rows do not fit 2^{m}");
    let one = SymbolicExt::<C::F, C::EF>::ONE;
    let lo = |k: usize| (one - anchor[k]) * (one - z[k]);
    let hi = |k: usize| anchor[k] * z[k];
    let mut suffix = vec![one; m + 1];
    for k in (0..m).rev() {
        suffix[k] = suffix[k + 1] * (lo(k) + hi(k));
    }
    if rows == 1usize << m {
        return suffix[0];
    }
    let mut acc = SymbolicExt::<C::F, C::EF>::ZERO;
    let mut prefix = one;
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

#[cfg(test)]
mod tests {
    use super::*;
    use p3_field::PrimeCharacteristicRing;
    use zkm_pcs::{InnerChallenge, InnerVal};
    use zkm_recursion_compiler::circuit::AsmBuilder;
    use zkm_recursion_compiler::config::InnerConfig;
    use zkm_recursion_compiler::ir::Ext;

    type C = InnerConfig;
    type F = InnerVal;
    type EF = InnerChallenge;

    /// The determinant of a product is the product of the determinants, and
    /// a matrix with a repeated row has none.
    #[test]
    fn determinant_is_multiplicative_and_zero_on_a_repeated_row() {
        use p3_field::PrimeCharacteristicRing;
        let matrix = |seed: u32, n: usize| -> Vec<Vec<InnerVal>> {
            (0..n)
                .map(|i| {
                    (0..n)
                        .map(|j| {
                            let k = u64::from(seed) * 1_000_003 + (i * n + j) as u64;
                            let mut z = k.wrapping_add(0x9e37_79b9_7f4a_7c15);
                            z = (z ^ (z >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
                            z = (z ^ (z >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
                            InnerVal::from_u32(((z ^ (z >> 31)) >> 33) as u32)
                        })
                        .collect()
                })
                .collect()
        };
        let det = |m: &[Vec<InnerVal>]| determinant(m, InnerVal::ZERO, |e| e);
        for n in [1usize, 2, 3, 10] {
            let (a, b) = (matrix(3, n), matrix(1000, n));
            let product: Vec<Vec<InnerVal>> = (0..n)
                .map(|i| {
                    (0..n).map(|j| (0..n).map(|k| a[i][k] * b[k][j]).sum::<InnerVal>()).collect()
                })
                .collect();
            assert_ne!(det(&a), InnerVal::ZERO);
            assert_eq!(det(&product), det(&a) * det(&b), "size {n}");
        }
        let mut repeated = matrix(7, 10);
        repeated[9] = repeated[4].clone();
        assert_eq!(det(&repeated), InnerVal::ZERO);
        assert_eq!(
            det(&[
                vec![InnerVal::from_u32(2), InnerVal::from_u32(7)],
                vec![InnerVal::from_u32(3), InnerVal::from_u32(5)]
            ]),
            -InnerVal::from_u32(11)
        );
    }

    /// The rank check of a zk shard's random rows reads the coordinates of
    /// the weights it is given. Random challenges pass it with the
    /// decompositions of their weights. An anchor of zeros gives every
    /// coordinate but one the weight zero on every row, and no choice of the
    /// hinted coordinates, here those of the identity matrix, makes the
    /// shrink program accept it.
    #[test]
    fn a_singular_random_row_matrix_is_rejected_whatever_its_coordinates() {
        use p3_field::BasedVectorSpace;
        use zkm_pcs::koala_bear_poseidon2::KoalaBearPoseidon2;
        use zkm_pcs::shard_level::univariate_skip::{lagrange_weights, SKIP_BITS, SKIP_SIZE};
        use zkm_pcs::shard_level::zk::ZK_RANDOM_ROWS;
        use zkm_recursion_compiler::circuit::{AsmCompiler, CircuitV2Builder};
        use zkm_recursion_core::instruction::HintInstr;
        use zkm_recursion_core::machine::RecursionAir;
        use zkm_recursion_core::{
            air::Block, Instruction, RawProgram, RecursionProgram, Runtime, D,
        };

        let mut builder = Builder::<C>::new(zkm_primitives::types::RecursionProgramType::Shrink);
        let symbolic = |exts: Vec<Ext<F, EF>>| -> Vec<SymbolicExt<F, EF>> {
            exts.into_iter().map(Into::into).collect()
        };
        let anchor = symbolic(builder.hint_exts_v2(SKIP_BITS));
        let skip_weights = symbolic(builder.hint_exts_v2(SKIP_SIZE));
        assert_random_rows_full_rank::<C>(&mut builder, &anchor, &skip_weights);
        let program =
            std::sync::Arc::new(AsmCompiler::<C>::default().compile(builder.into_operations()));

        // The same instructions with the coordinates taken from the witness
        // stream: a run leaves a record of `program` with coordinates of our
        // choice.
        let free_coordinates = std::sync::Arc::new(RecursionProgram::new(
            RawProgram::from_linear(
                program
                    .iter_instructions()
                    .map(|instruction| match instruction {
                        Instruction::HintExt2Felts(instr) => Instruction::Hint(HintInstr {
                            output_addrs_mults: instr.output_addrs_mults.to_vec(),
                        }),
                        other => other.clone(),
                    })
                    .collect(),
            ),
            program.total_memory,
            Vec::new(),
            None,
        ));

        // `coordinates[row][opening]`, in the order the program takes them.
        let verifies = |anchor: &[EF], skip: &[EF], coordinates: &[[[F; D]; 2]]| -> bool {
            let config = KoalaBearPoseidon2::default();
            let mut runtime =
                Runtime::<F, EF, _>::new(free_coordinates.clone(), config.perm.clone());
            runtime.witness_stream = anchor
                .iter()
                .chain(skip)
                .map(|x| Block::from(x.as_basis_coefficients_slice()))
                .chain(coordinates.iter().flatten().flatten().map(|&x| Block::from(x)))
                .collect();
            if runtime.run().is_err() {
                return false;
            }
            let mut record = runtime.record;
            record.program = program.clone();
            let machine = RecursionAir::<_, 3>::shrink_machine(config);
            let (pk, vk) = machine.setup(&program);
            zkm_pcs::test_harness::run_test_machine(vec![record], machine, pk, vk).is_ok()
        };

        let element = |seed: u32| {
            EF::from_basis_coefficients_fn(|i| F::from_u32(seed * 1_000_003 + 7919 * i as u32 + 1))
        };
        let skip = lagrange_weights::<F, EF>(element(17));
        let decomposed = |anchor: &[EF]| -> Vec<[[F; D]; 2]> {
            (0..ZK_RANDOM_ROWS)
                .map(|row| {
                    let eq = anchor.iter().enumerate().fold(EF::ONE, |acc, (i, &x)| {
                        acc * if (row >> i) & 1 == 1 { x } else { EF::ONE - x }
                    });
                    [eq, skip[row]].map(|w| w.as_basis_coefficients_slice().try_into().unwrap())
                })
                .collect()
        };
        let random: Vec<EF> = (0..SKIP_BITS as u32).map(|i| element(i + 1)).collect();
        assert!(verifies(&random, &skip, &decomposed(&random)));

        let zeros = [EF::ZERO; SKIP_BITS];
        assert!(!verifies(&zeros, &skip, &decomposed(&zeros)));
        let identity: Vec<[[F; D]; 2]> = (0..ZK_RANDOM_ROWS)
            .map(|row| {
                core::array::from_fn(|opening| {
                    core::array::from_fn(|c| F::from_bool(opening * D + c == row))
                })
            })
            .collect();
        assert!(!verifies(&zeros, &skip, &identity), "a singular matrix was accepted");
    }

    /// Construction smoke test: full_geq builds a symbolic
    /// expression from two same-length point vectors without
    /// panicking.
    #[test]
    fn full_geq_constructs() {
        let mut builder = AsmBuilder::<F, EF>::default();
        let threshold: Vec<SymbolicExt<F, EF>> = (0..3)
            .map(|_| {
                let e: Ext<F, EF> = builder.constant(EF::ZERO);
                e.into()
            })
            .collect();
        let eval_point: Vec<SymbolicExt<F, EF>> = (0..3)
            .map(|_| {
                let e: Ext<F, EF> = builder.constant(EF::ONE);
                e.into()
            })
            .collect();
        let _result = full_geq::<C>(&threshold, &eval_point);
    }

    /// Construction smoke test: eq_eval builds a symbolic
    /// expression for two same-length point vectors.
    #[test]
    fn eq_eval_constructs() {
        let mut builder = AsmBuilder::<F, EF>::default();
        let a: Vec<SymbolicExt<F, EF>> = (0..4)
            .map(|_| {
                let e: Ext<F, EF> = builder.constant(EF::ZERO);
                e.into()
            })
            .collect();
        let b: Vec<SymbolicExt<F, EF>> = (0..4)
            .map(|_| {
                let e: Ext<F, EF> = builder.constant(EF::ONE);
                e.into()
            })
            .collect();
        let _result = eq_eval::<C>(&a, &b);
    }

    // in-circuit *_full → claimed_sum CLAIM-BINDING tests
    //
    // These EXECUTED-CIRCUIT tests (`run_test_recursion`) drive the EXACT
    // section-(6)/(7) claim-binding arithmetic that `verify_zerocheck` computes
    // under the rev (collapsed) convention — the per-chip seed
    //   modification = Σ (main_full ++ prep_full) · β^(1..)        [no embed]
    // the cross-chip fold `acc = λ·acc + modification`, and the binding assert
    //   builder.assert_ext_eq(claimed_sum, zerocheck_sum_modification)   [§(7)]
    // — and assert it against a supplied `claimed_sum`.  This is the in-circuit
    // analog of the host's "GKR sum-modification identity" check.
    //
    // There is no LogUp reconstruction check in this harness.  The reconstruction lives in `verify_logup_gkr`, a SEPARATE
    // phase; here we exercise ONLY the zerocheck claim-binding.  So a forged
    // `*_full` that trips `run_full_claim_binding` proves the binding rejects
    // INDEPENDENTLY of the reconstruction — exactly the property this
    // claim-binding adds (forging `*_full` must trip an INDEPENDENT in-circuit
    // claim-binding assert, not just the reconstruction).

    /// Off-circuit replica of the rev-path per-chip seed (no embed): the
    /// honest `claimed_sum` a single-chip shard would carry.  Mirrors the
    /// in-circuit section (6) rev branch + the section-(3) β-power convention
    /// (β powers start at β¹ — `successors(ONE).skip(1)`).
    fn host_full_claim_single_chip(main_full: &[EF], prep_full: &[EF], beta: EF) -> EF {
        let n = main_full.len() + prep_full.len();
        let mut powers: Vec<EF> = Vec::with_capacity(n);
        let mut acc = EF::ONE;
        for _ in 0..n {
            acc *= beta;
            powers.push(acc);
        }
        main_full
            .iter()
            .copied()
            .chain(prep_full.iter().copied())
            .zip(powers.iter().copied())
            .fold(EF::ZERO, |a, (o, p)| a + o * p)
    }

    /// Build + EXECUTE the in-circuit rev-path claim-binding for ONE chip:
    /// rebuild `modification = Σ (main_full ++ prep_full) · β^(1..)` exactly as
    /// the section-(6) rev branch does, then assert it equals the supplied
    /// `claimed_sum` — the section-(7) binding `assert_ext_eq`.  Runs the DSL so
    /// the assert fires at runtime.  No reconstruction is present.
    fn run_full_claim_binding(
        main_full_vals: &[EF],
        prep_full_vals: &[EF],
        beta_val: EF,
        claimed_sum_val: EF,
    ) {
        use crate::utils::tests::run_test_recursion;
        use zkm_recursion_compiler::ir::Builder;
        let mut builder = Builder::<C>::default();

        let main_full: Vec<Ext<F, EF>> =
            main_full_vals.iter().map(|&v| builder.constant(v)).collect();
        let prep_full: Vec<Ext<F, EF>> =
            prep_full_vals.iter().map(|&v| builder.constant(v)).collect();
        let beta_ext: Ext<F, EF> = builder.constant(beta_val);
        let claimed_sum: Ext<F, EF> = builder.constant(claimed_sum_val);

        let beta_sym: SymbolicExt<F, EF> = beta_ext.into();
        let n = main_full.len() + prep_full.len();
        let powers: Vec<SymbolicExt<F, EF>> =
            std::iter::successors(Some(SymbolicExt::ONE), |prev| Some(*prev * beta_sym))
                .skip(1)
                .take(n)
                .collect();

        let modification: SymbolicExt<F, EF> = main_full
            .iter()
            .chain(prep_full.iter())
            .copied()
            .zip(powers.iter().copied())
            .map(|(o, power)| {
                let o_sym: SymbolicExt<F, EF> = o.into();
                o_sym * power
            })
            .sum();

        let zerocheck_sum_modification: Ext<F, EF> = builder.eval(modification);
        builder.assert_ext_eq(claimed_sum, zerocheck_sum_modification);

        run_test_recursion(builder.into_operations(), std::iter::empty());
    }

    /// POSITIVE: honest `*_full` → the rebuilt `modification` equals the
    /// `claimed_sum` computed from the SAME honest `*_full` → the section-(7)
    /// binding `assert_ext_eq` is a no-op → the circuit runs clean.
    #[test]
    fn full_claim_binding_accepts_honest_full() {
        let main_full =
            vec![EF::from(F::from_u32(5)), EF::from(F::from_u32(7)), EF::from(F::from_u32(9))];
        let prep_full = vec![EF::from(F::from_u32(3))];
        let beta = EF::from(F::from_u32(11));
        let claimed_sum = host_full_claim_single_chip(&main_full, &prep_full, beta);
        run_full_claim_binding(&main_full, &prep_full, beta, claimed_sum);
    }

    /// NEGATIVE (the `*_full` → commitment binding, INDEPENDENT of the LogUp
    /// reconstruction): keep the HONEST `claimed_sum` (seeded from the honest
    /// `*_full`, the value pinned to `opened_values@z*` via the telescoping
    /// claimed_sum + eq-bridge), but FORGE `main_trace_evaluations_full`.  The
    /// rebuilt section-(6) `modification` now diverges from the honest
    /// `claimed_sum` → the section-(7) binding `assert_ext_eq` TRIPS.
    ///
    /// This harness contains NO reconstruction (that is a separate phase,
    /// `verify_logup_gkr`), so the trip is purely the claim-binding — proving a
    /// forged `*_full` is rejected by the zerocheck binding ON ITS OWN.  This is
    /// the recursion analog of the host's sum-modification identity; combined
    /// with the reconstruction (`verify_logup_gkr`, which a forged degree trips and
    /// which forces a compensating `*_full` change), NO `*_full` satisfies both
    /// → the joint adaptive forgery is impossible.
    #[test]
    #[should_panic]
    fn full_claim_binding_rejects_forged_full() {
        let honest_main_full =
            vec![EF::from(F::from_u32(5)), EF::from(F::from_u32(7)), EF::from(F::from_u32(9))];
        let prep_full = vec![EF::from(F::from_u32(3))];
        let beta = EF::from(F::from_u32(11));
        let claimed_sum = host_full_claim_single_chip(&honest_main_full, &prep_full, beta);
        let forged_main_full =
            vec![EF::from(F::from_u32(6)), EF::from(F::from_u32(7)), EF::from(F::from_u32(9))];
        run_full_claim_binding(&forged_main_full, &prep_full, beta, claimed_sum);
    }

    /// NEGATIVE (the preprocessed `*_full` side): same binding, forging the
    /// `preprocessed_trace_evaluations_full` entry instead of the main one —
    /// confirms BOTH the main and preprocessed full-point openings are inputs to
    /// the section-(7) claim-binding assert.
    #[test]
    #[should_panic]
    fn full_claim_binding_rejects_forged_prep_full() {
        let main_full =
            vec![EF::from(F::from_u32(5)), EF::from(F::from_u32(7)), EF::from(F::from_u32(9))];
        let honest_prep_full = vec![EF::from(F::from_u32(3))];
        let beta = EF::from(F::from_u32(11));
        let claimed_sum = host_full_claim_single_chip(&main_full, &honest_prep_full, beta);
        let forged_prep_full = vec![EF::from(F::from_u32(4))];
        run_full_claim_binding(&main_full, &forged_prep_full, beta, claimed_sum);
    }
}

#[cfg(test)]
mod padded_row_tests {
    use super::*;
    use zkm_pcs::folder::PairWindow;
    use zkm_pcs::koala_bear_poseidon2::KoalaBearPoseidon2;
    use zkm_recursion_compiler::config::InnerConfig;
    use zkm_recursion_core::machine::RecursionAir;

    type F = p3_koala_bear::KoalaBear;
    type EF = zkm_pcs::InnerChallenge;

    /// Emitted-instruction count for one `chip.eval` over an all-zero row,
    /// with the row held either as runtime values or as compile-time zeros.
    fn count<A>(
        builder: &mut Builder<InnerConfig>,
        chip: &zkm_pcs::Chip<F, A>,
        alpha: Ext<F, EF>,
        pv: &[Felt<F>],
        lcs: &Ext<F, EF>,
        runtime_row: bool,
    ) -> usize
    where
        A: zkm_pcs::air::MachineAir<F>
            + for<'b> p3_air::Air<crate::constraint_folder::ShardConstraintFolder<'b, InnerConfig>>,
    {
        let (main_row, prep_row) = if runtime_row {
            let z: SymbolicExt<F, EF> = builder.eval::<Ext<F, EF>, _>(SymbolicExt::ZERO).into();
            (vec![z; chip.width()], vec![z; chip.preprocessed_width()])
        } else {
            (
                vec![SymbolicExt::ZERO; chip.width()],
                vec![SymbolicExt::ZERO; chip.preprocessed_width()],
            )
        };
        let before = builder.get_mut_operations().vec.len();
        let mut folder = crate::constraint_folder::ShardConstraintFolder::<InnerConfig> {
            preprocessed: PairWindow { local: &prep_row, next: &prep_row },
            main: PairWindow { local: &main_row, next: &main_row },
            alpha,
            accumulator: SymbolicExt::ZERO,
            public_values: pv,
            local_cumulative_sum: lcs,
            _marker: std::marker::PhantomData,
        };
        chip.eval(&mut folder);
        let _: Ext<F, EF> = builder.eval(folder.accumulator);
        builder.get_mut_operations().vec.len() - before
    }

    /// `verify_zerocheck` evaluates every chip's constraint polynomial TWICE:
    /// once at the opened values, and once on an all-zero row for the
    /// adjustment `full_geq` gates onto the padded rows.  That second row is
    /// known to be zero while the program is being built, so it has to fold
    /// away rather than emit the polynomial a second time -- which it only
    /// does while the folder's `Var` stays symbolic and `assert_zero` elides
    /// its build-time identities.  Make either concrete again and the padded
    /// pass silently costs a full constraint evaluation per chip.
    ///
    /// A runtime row must still emit what it always did; that half is the
    /// guarantee the real opening path is untouched.
    #[test]
    fn padded_row_adjustment_folds_away_on_a_constant_row() {
        let mut builder = Builder::<InnerConfig>::default();
        let alpha: Ext<F, EF> = builder.constant(EF::default());
        let lcs: Ext<F, EF> = builder.constant(EF::default());
        let pv: Vec<Felt<F>> =
            (0..zkm_pcs::PROOF_MAX_NUM_PVS).map(|_| builder.constant(F::default())).collect();

        let recursion = RecursionAir::<F, 3>::compress_machine(KoalaBearPoseidon2::default());
        let (mut rec_runtime, mut rec_const) = (0usize, 0usize);
        for chip in recursion.chips().iter() {
            rec_runtime += count(&mut builder, chip, alpha, &pv, &lcs, true);
            rec_const += count(&mut builder, chip, alpha, &pv, &lcs, false);
        }

        let core = zkm_core_machine::mips::MipsAir::<F>::machine(KoalaBearPoseidon2::default());
        let (mut core_runtime, mut core_const) = (0usize, 0usize);
        for chip in core.chips().iter() {
            core_runtime += count(&mut builder, chip, alpha, &pv, &lcs, true);
            core_const += count(&mut builder, chip, alpha, &pv, &lcs, false);
        }

        assert!(
            rec_const * 4 < rec_runtime,
            "recursion: a constant row must be far cheaper ({rec_const} vs {rec_runtime})"
        );
        assert!(
            core_const * 10 < core_runtime,
            "core: a constant row must be far cheaper ({core_const} vs {core_runtime})"
        );
    }
}
