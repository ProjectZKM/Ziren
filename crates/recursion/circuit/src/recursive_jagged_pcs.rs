//! In-circuit jagged-PCS verifier orchestrator.
//!
//! The jagged PCS layers a per-chip-evaluation reduction on top of
//! the stacked-WHIR PCS.  This module hosts the top-level
//! orchestrator that composes the four subroutines of the jagged
//! verifier:
//!
//!   1. **Sample `z_col`** — the challenges the jagged sumcheck
//!      reduces over (one per log-column-count bit).
//!   2. **Reduce per-chip claims** — flatten the per-chip
//!      evaluation-claim matrix into a single 1D Mle, assert its
//!      evaluation at `z_col` equals the sumcheck proof's claimed
//!      sum.
//!   3. **Verify sumcheck** — call
//!      [`crate::sumcheck::verify_sumcheck`] on the jagged sumcheck
//!      proof.
//!   4. **Jagged-eval sub-protocol** — the caller-supplied
//!      `jagged_evaluator_fn` closure runs the jagged-poly evaluation
//!      sub-protocol (isolated here so this module doesn't depend
//!      on the ~200 LOC jagged-eval machinery).
//!   5. **Check prefix-sum consistency** — accumulate the per-chip
//!      row counts and assert each prefix matches the jagged-eval
//!      output's `prefix_sum_felts`.
//!   6. **Verify the dense-trace opening** — the final identity
//!      `jagged_eval * expected_eval == sumcheck.eval` ties the
//!      jagged-poly evaluation back to the committed trace.
//!   7. **Forward to stacked PCS** — call
//!      [`crate::recursive_stacked_pcs::RecursiveStackedPcsVerifier::verify_untrusted_evaluation`]
//!      to close the soundness chain.
//!
//! No chip-info hash mix-in is recomputed here: the main commitment
//! is bound in the shard-level prologue, and `commitments` /
//! `original_commitments` carry the digest only for the per-round
//! Merkle-binding checks.
//!
//! The jagged-eval sub-protocol is abstracted behind the
//! `jagged_evaluator_fn` closure parameter, decoupling the
//! orchestrator from the full `RecursiveJaggedEvalSumcheckConfig`.
//! Construction smoke tests cover the type composition.

use p3_field::PrimeCharacteristicRing;
use zkm_recursion_compiler::ir::{Builder, Ext, Felt, IrIter, SymbolicExt};

use crate::challenger::FieldChallengerVariable;
use crate::jagged_circuit::{JaggedPcsProofVariable, JaggedSumcheckEvalProof};
use crate::logup_gkr::evaluate_mle_ext;
use crate::recursive_stacked_pcs::{RecursiveMultilinearPcsVerifier, RecursiveStackedPcsVerifier};
use crate::CircuitConfig;

/// The bound on the cells the rounds of one proof commit, padding and the
/// preprocessed round included: below it, with columns of at most `2^22` rows,
/// a running sum of column heights stays below the field order.
pub const MAX_COMMITTED_CELLS: usize = 3 << 29;

/// In-circuit jagged-PCS verifier.
///
/// Generic over the underlying multilinear PCS verifier `P` — in
/// production, [`crate::whir_circuit::RecursiveStackedWhirVerifier`].
/// Holds the stacked-PCS wrapper + `max_log_row_count` bound used
/// to size per-chip height-bit representations.
#[derive(Clone)]
pub struct RecursiveJaggedPcsVerifier<P> {
    /// Stacked-PCS verifier wrapping the underlying multilinear
    /// PCS.  Drives the inner WHIR opening once the jagged
    /// reduction finishes.
    pub stacked_pcs_verifier: RecursiveStackedPcsVerifier<P>,
    /// Maximum log row count across shards verified by this
    /// verifier — bounds the per-chip row-count bit-decomposition
    /// length.
    pub max_log_row_count: usize,
}

impl<P> RecursiveJaggedPcsVerifier<P> {
    pub const fn new(
        stacked_pcs_verifier: RecursiveStackedPcsVerifier<P>,
        max_log_row_count: usize,
    ) -> Self {
        Self { stacked_pcs_verifier, max_log_row_count }
    }
}

impl<P> RecursiveJaggedPcsVerifier<P> {
    /// Verify trusted jagged-PCS evaluations.
    ///
    /// "Trusted" here means `evaluation_claims` were observed into
    /// the transcript by the caller before invoking this method —
    /// the shard verifier's phase 3 (zerocheck) does that as part
    /// of closing the per-chip RLC assertion, so the phase-4 call
    /// site satisfies the contract.
    ///
    /// # Arguments
    ///
    ///   * `commitments` — per-round modified commitment digests
    ///     (the chip-info-hash-mixed variants; the raw commits live
    ///     on `proof.original_commitments`).
    ///   * `point` — the evaluation point from the zerocheck
    ///     reduction (`zerocheck_proof.point_and_eval.0`).
    ///   * `evaluation_claims` — per-round per-chip evaluation
    ///     claims; flattened to column-claims inside this method.
    ///   * `proof` — the jagged-PCS opening proof (sumcheck +
    ///     jagged-eval + stacked-PCS).
    ///   * `insertion_points` — column-index insertion positions
    ///     for the artificial zero-column padding the prover adds
    ///     to hit the stacked-PCS stripe-size alignment.  Computed
    ///     by [`RecursiveMachineJaggedPcsVerifier`] from its
    ///     per-round column-count table.
    ///   * `challenger` — the in-circuit transcript.
    ///   * `jagged_evaluator_fn` — closure that runs the jagged-
    ///     eval sub-protocol.  Returns `(jagged_eval, prefix_sum_felts)`
    ///     where `jagged_eval` is the extension-field evaluation of
    ///     the jagged polynomial at the sumcheck point and
    ///     `prefix_sum_felts` is the per-column prefix-sum witness
    ///     the verifier checks against the proof's `row_counts`.
    ///
    /// Returns the `prefix_sum_felts` so the caller can observe
    /// them into the transcript if the next phase depends on
    /// prefix-sum consistency.
    ///
    /// Every round's columns and padding must fill exactly the area the
    /// round commits, so a column sits at the same cells of its commitment in
    /// every proof that opens it. A shard's global round is opened by the
    /// shard proof, after the preprocessed round, and by its global proof, as
    /// the only round; without this a prover could move the padding of an
    /// earlier round and have the two proofs read different cells.
    ///
    /// # Reference
    ///
    /// Mirrors `RecursiveJaggedPcsVerifier::verify_trusted_evaluations` (crates/recursion/circuit/src/jagged/verifier.rs).
    #[allow(clippy::too_many_arguments)]
    pub fn verify_trusted_evaluations<C, FC, JE>(
        &self,
        builder: &mut Builder<C>,
        commitments: &[P::Commitment],
        point: &[Ext<C::F, C::EF>],
        evaluation_claims: &[Vec<Ext<C::F, C::EF>>],
        proof: &JaggedPcsProofVariable<P::Proof, P::Commitment, C::F, C::EF>,
        insertion_points: &[usize],
        challenger: &mut FC,
        jagged_evaluator_fn: JE,
    ) -> Vec<Felt<C::F>>
    where
        C: CircuitConfig,
        FC: FieldChallengerVariable<C, C::Bit>,
        P: RecursiveMultilinearPcsVerifier<C, FC>,
        P::Commitment: Copy,
        JE: FnOnce(
            &mut Builder<C>,
            &crate::jagged_circuit::JaggedDimensionMetadata<Felt<C::F>>,
            &[Ext<C::F, C::EF>],
            &[Ext<C::F, C::EF>],
            &[Ext<C::F, C::EF>],
            &JaggedSumcheckEvalProof<Ext<C::F, C::EF>>,
            &mut FC,
        ) -> (Ext<C::F, C::EF>, Vec<Felt<C::F>>),
    {
        let (jagged_eval, prefix_sum_felts, rho) = self.reduce_evaluations::<C, FC, JE>(
            builder,
            commitments,
            point,
            evaluation_claims,
            proof,
            insertion_points,
            challenger,
            jagged_evaluator_fn,
            false,
            None,
        );
        assert!(rho.is_none(), "a plain reduction samples no mask challenge");
        let JaggedPcsProofVariable {
            pcs_proof,
            sumcheck_proof,
            original_commitments,
            expected_eval,
            ..
        } = proof;
        let jagged_eval_sym: SymbolicExt<C::F, C::EF> = jagged_eval.into();
        let expected_eval_sym_for_lhs: SymbolicExt<C::F, C::EF> = (*expected_eval).into();
        let lhs: Ext<C::F, C::EF> = builder.eval(jagged_eval_sym * expected_eval_sym_for_lhs);
        builder.assert_ext_eq(lhs, sumcheck_proof.point_and_eval.1);

        let evaluation_point = sumcheck_proof.point_and_eval.0.clone();
        let expected_eval_sym: SymbolicExt<C::F, C::EF> = (*expected_eval).into();
        builder.cycle_tracker_v2_exit();
        builder.cycle_tracker_v2_enter("whir_open".to_string());
        self.stacked_pcs_verifier.verify_untrusted_evaluation::<C, FC>(
            builder,
            original_commitments,
            &evaluation_point,
            pcs_proof,
            expected_eval_sym,
            challenger,
        );
        builder.cycle_tracker_v2_exit();

        prefix_sum_felts
    }

    /// The jagged reduction up to its closing identity: the column sumcheck,
    /// the jagged evaluation and the prefix-sum checks.  Returns the jagged
    /// evaluation `w(z*)`, the prefix sums, and with `masked` the mask
    /// challenge, sampled after the column point as the native verifier of a
    /// zk shard samples it.  `round_stripes` gives each round's stripe count
    /// where the proof's batch evaluations do not (a zk opening).
    #[allow(clippy::too_many_arguments)]
    pub fn reduce_evaluations<C, FC, JE>(
        &self,
        builder: &mut Builder<C>,
        commitments: &[P::Commitment],
        point: &[Ext<C::F, C::EF>],
        evaluation_claims: &[Vec<Ext<C::F, C::EF>>],
        proof: &JaggedPcsProofVariable<P::Proof, P::Commitment, C::F, C::EF>,
        insertion_points: &[usize],
        challenger: &mut FC,
        jagged_evaluator_fn: JE,
        masked: bool,
        round_stripes: Option<&[usize]>,
    ) -> (Ext<C::F, C::EF>, Vec<Felt<C::F>>, Option<Ext<C::F, C::EF>>)
    where
        C: CircuitConfig,
        FC: FieldChallengerVariable<C, C::Bit>,
        P: RecursiveMultilinearPcsVerifier<C, FC>,
        P::Commitment: Copy,
        JE: FnOnce(
            &mut Builder<C>,
            &crate::jagged_circuit::JaggedDimensionMetadata<Felt<C::F>>,
            &[Ext<C::F, C::EF>],
            &[Ext<C::F, C::EF>],
            &[Ext<C::F, C::EF>],
            &JaggedSumcheckEvalProof<Ext<C::F, C::EF>>,
            &mut FC,
        ) -> (Ext<C::F, C::EF>, Vec<Felt<C::F>>),
    {
        let _ = commitments;
        let JaggedPcsProofVariable {
            pcs_proof,
            sumcheck_proof,
            jagged_eval_proof,
            params,
            column_counts,
            row_counts,
            padding_row_heights,
            ..
        } = proof;

        let num_cols = params.col_prefix_sums.len() - 1;
        let num_col_variables = num_cols.next_power_of_two().trailing_zeros() as usize;
        let z_col: Vec<Ext<C::F, C::EF>> =
            (0..num_col_variables).map(|_| challenger.sample_ext(builder)).collect();
        let rho = masked.then(|| challenger.sample_ext(builder));
        if let Some(rho) = rho {
            builder.assert_ext_ne(rho, C::F::ZERO);
        }

        let z_row: &[Ext<C::F, C::EF>] = point;

        let mut column_claims: Vec<Ext<C::F, C::EF>> =
            evaluation_claims.iter().flat_map(|round| round.iter().copied()).collect();

        let zero_ext: Ext<C::F, C::EF> = builder.eval(SymbolicExt::ZERO);
        for (round_idx, insertion_point) in insertion_points.iter().enumerate().rev() {
            let pad_cols = padding_row_heights.get(round_idx).map(|p| p.len()).unwrap_or(0);
            for _ in 0..pad_cols {
                column_claims.insert(*insertion_point, zero_ext);
            }
        }

        let padded_len = column_claims.len().next_power_of_two();
        column_claims.resize(padded_len, zero_ext);

        let sumcheck_claim = evaluate_mle_ext::<C>(builder, &column_claims, &z_col);
        builder.assert_ext_eq(sumcheck_claim, sumcheck_proof.claimed_sum);

        crate::sumcheck::verify_sumcheck_with_order::<C, FC>(
            builder,
            challenger,
            sumcheck_proof,
            crate::sumcheck::PointOrder::Sample,
        );

        let sumcheck_point = &sumcheck_proof.point_and_eval.0;
        builder.cycle_tracker_v2_enter("jagged_eval_sumcheck".to_string());
        let (jagged_eval, prefix_sum_felts) = jagged_evaluator_fn(
            builder,
            params,
            z_row,
            &z_col,
            sumcheck_point.as_slice(),
            jagged_eval_proof,
            challenger,
        );

        let cube_log = z_row.len();
        builder.cycle_tracker_v2_exit();
        builder.cycle_tracker_v2_enter("row_count_le_cube".to_string());
        row_counts
            .iter()
            .chain(padding_row_heights.iter())
            .flat_map(|round| round.iter().copied())
            .ir_par_map_collect::<Vec<_>, _, _>(builder, |builder, row_count| {
                Self::assert_row_count_le_cube::<C>(builder, row_count, cube_log);
            });
        for heights in padding_row_heights.iter() {
            Self::assert_even_padding_split::<C>(builder, heights);
        }

        {
            use p3_field::PrimeCharacteristicRing;
            let cps = &params.col_prefix_sums;
            if cps.len() >= 2 {
                let two_felt: Felt<C::F> = builder.constant(C::F::ONE + C::F::ONE);
                let recompose = |b: &mut Builder<C>, bits: &[Felt<C::F>]| -> Felt<C::F> {
                    let mut acc: Felt<C::F> = b.constant(C::F::ZERO);
                    for bit in bits.iter() {
                        acc = b.eval(*bit + two_felt * acc);
                    }
                    acc
                };
                let last_ps = recompose(builder, cps[cps.len() - 1].as_slice());
                let prev_ps = recompose(builder, cps[cps.len() - 2].as_slice());
                let main_padding_col_height: Felt<C::F> = builder.eval(last_ps - prev_ps);
                let bits = C::num2bits(builder, main_padding_col_height, cube_log + 1);
                let low: Felt<C::F> = C::bits2num(builder, bits.iter().take(cube_log).copied());
                let high_part: Felt<C::F> = builder.eval(main_padding_col_height - low);
                let prod: Felt<C::F> = builder.eval(high_part * low);
                builder.assert_felt_eq(prod, C::F::ZERO);
            }
        }

        assert_eq!(
            round_stripes.map_or(pcs_proof.batch_evaluations.len(), |stripes| stripes.len()),
            row_counts.len(),
            "jagged-pcs: one committed round for each round of columns",
        );
        let log_stacking_height = self.stacked_pcs_verifier.log_stacking_height as usize;
        let mut repeated_row_counts: Vec<Felt<C::F>> = Vec::new();
        let mut round_ends: Vec<(usize, usize)> = Vec::with_capacity(row_counts.len());
        let mut committed_area = 0usize;
        for (round_idx, (round_rows, round_cols)) in
            row_counts.iter().zip(column_counts.iter()).enumerate()
        {
            for (row, col) in round_rows.iter().zip(round_cols.iter()) {
                repeated_row_counts.extend(std::iter::repeat_n(*row, *col));
            }
            if let Some(pads) = padding_row_heights.get(round_idx) {
                repeated_row_counts.extend(pads.iter().copied());
            }
            let stripes = match round_stripes {
                Some(stripes) => stripes[round_idx],
                None => pcs_proof.batch_evaluations[round_idx].len(),
            };
            committed_area += stripes << log_stacking_height;
            round_ends.push((repeated_row_counts.len(), committed_area));
        }
        Self::bind_prefix_sums::<C>(
            builder,
            &repeated_row_counts,
            &prefix_sum_felts,
            &params.col_prefix_sums,
            &round_ends,
            cube_log,
        );

        (jagged_eval, prefix_sum_felts, rho)
    }

    /// Asserts that the column starts are the running sums of the column
    /// heights, and that every round's columns fill the area it commits, as
    /// integers.
    ///
    /// * `heights` holds the height of every column, each asserted at most
    ///   `2^cube_log` by the caller.
    /// * `starts` holds the start of every column and `start_bits` its
    ///   big-endian bits, followed by the bits of the total. The bits are
    ///   boolean, and where there are more than 30 of them they are the
    ///   canonical decomposition of the start.
    /// * `round_ends` holds, for each round, the number of columns up to its
    ///   end and the cells committed up to there, constants of the program.
    ///
    /// The sums below are taken in the field, so they fix the area only up to
    /// a multiple of the field order `p = 2^31 - 2^24 + 1`. They are integer
    /// equations once no step `start + height` reaches `p`:
    ///
    /// * with at most 30 bits a start is below `2^30`, and a step ends below
    ///   `2^30 + 2^cube_log < p`;
    /// * with more, `2^31` and up are zero in every start and the bits of
    ///   `2^30` and `2^29` are asserted not both set, so a start is below
    ///   `3 * 2^29` and a step ends below `3 * 2^29 + 2^cube_log < p`.
    ///
    /// The first start is zero, so by induction every start is the integer sum
    /// of the heights before it. Every round ends at a constant, so a column
    /// has the same place in its round in every proof that opens the round: a
    /// shard proof opens its global round after the preprocessed round, and
    /// the global proof without it. A round's cells are part of a total that the
    /// program fixes, so the bound takes nothing from a proof whose rounds
    /// commit fewer than `3 * 2^29` cells ([`MAX_COMMITTED_CELLS`]). Every
    /// supported shape does, and building the program asserts it. The total
    /// can pass `2^30`: the native verifier bounds the trace rounds without
    /// their padding, and not the preprocessed round.
    fn bind_prefix_sums<C>(
        builder: &mut Builder<C>,
        heights: &[Felt<C::F>],
        starts: &[Felt<C::F>],
        start_bits: &[Vec<Felt<C::F>>],
        round_ends: &[(usize, usize)],
        cube_log: usize,
    ) where
        C: CircuitConfig,
    {
        use p3_field::PrimeField32;
        use zkm_recursion_compiler::ir::SymbolicFelt;

        assert!(
            MAX_COMMITTED_CELLS + (1usize << cube_log)
                < p3_koala_bear::KoalaBear::ORDER_U32 as usize,
            "jagged-pcs: a column of 2^{cube_log} rows can pass the field order"
        );
        let committed_area = round_ends.last().map_or(0, |(_, area)| *area);
        assert!(
            committed_area < MAX_COMMITTED_CELLS,
            "jagged-pcs: the rounds commit {committed_area} cells, the bound is {MAX_COMMITTED_CELLS}"
        );
        assert_eq!(heights.len(), starts.len(), "jagged-pcs: one start for each column");
        assert_eq!(start_bits.len(), starts.len() + 1, "jagged-pcs: the starts and the total");

        for bits in start_bits {
            if let [above @ .., bit_30, bit_29] = &bits[..bits.len().saturating_sub(29)] {
                for bit in above {
                    builder.assert_felt_eq(*bit, C::F::ZERO);
                }
                builder.assert_felt_eq(*bit_30 * *bit_29, C::F::ZERO);
            }
        }

        let mut round_ends = round_ends.iter().copied().peekable();
        let mut acc: Felt<C::F> = builder.constant(C::F::ZERO);
        for (column, (height, start)) in heights.iter().zip(starts.iter()).enumerate() {
            builder.assert_felt_eq(acc, *start);
            acc = builder.eval(acc + *height);
            while let Some((_, area)) = round_ends.next_if(|(end, _)| *end == column + 1) {
                builder.assert_felt_eq(acc, C::F::from_usize(area));
            }
        }
        assert!(round_ends.next().is_none(), "jagged-pcs: a round ends past the prefix sums");

        let two: Felt<C::F> = builder.constant(C::F::ONE + C::F::ONE);
        let total = start_bits.last().expect("jagged-pcs: the total has bits");
        let mut final_area = SymbolicFelt::<C::F>::ZERO;
        for bit in total.iter() {
            final_area = *bit + two * final_area;
        }
        builder.assert_felt_eq(acc, final_area);
    }

    /// In-circuit height-binding guard: assert `row_count <= 2^cube_log`.
    ///
    /// `cube_log = point.len()` is the number of variables in the opened
    /// cube (z_row).  This is the in-circuit analog of the host's
    /// `assert!(height <= domain)` in `evaluate_trace_columns_at_point`
    /// (crates/pcs/src/shard_level/logup_gkr_prover.rs) — it prevents a
    /// height-agnostic prover from witnessing a `row_count` larger than the
    /// cube the trace MLE is actually opened over.
    ///
    /// Soundness of the decomposition: [`CircuitConfig::num2bits`] emits the
    /// bits as a hint and (for every production config) re-binds them by
    /// asserting each bit boolean and the weighted sum equals `row_count`, so
    /// the prover cannot supply a lying decomposition.  Requesting
    /// `cube_log + 1` bits proves `row_count < 2^{cube_log+1}`; the
    /// `(row_count - low)·low == 0` product then forbids the open interval
    /// `(2^cube_log, 2^{cube_log+1})`, leaving exactly `row_count ∈
    /// [0, 2^cube_log]` (inclusive — the tallest chip fills the cube).
    ///
    /// Config-generic: `row_count` and `low` are `Felt<C::F>`, so the closing
    /// `assert_felt_eq` works for both the inner (KoalaBear) and outer
    /// (BN254) recursion configs.
    fn assert_row_count_le_cube<C>(builder: &mut Builder<C>, row_count: Felt<C::F>, cube_log: usize)
    where
        C: CircuitConfig,
    {
        use p3_field::PrimeCharacteristicRing;
        let bits = C::num2bits(builder, row_count, cube_log + 1);
        let low: Felt<C::F> = C::bits2num(builder, bits.iter().take(cube_log).copied());
        let high_part: Felt<C::F> = builder.eval(row_count - low);
        let prod: Felt<C::F> = builder.eval(high_part * low);
        builder.assert_felt_eq(prod, C::F::ZERO);
    }

    /// Asserts that a round's padding column heights are the even split of
    /// their sum: each height is the next one or one row more, and so is the
    /// first against the last.
    ///
    /// Every height is at most the row cube and the sum is fixed by the
    /// round's area, so one split is left, the prover's
    /// (`zkm_pcs::jagged::AreaPin::split_padding`): `sum % k` columns of
    /// `sum / k + 1` rows, then columns of `sum / k` rows.
    fn assert_even_padding_split<C>(builder: &mut Builder<C>, heights: &[Felt<C::F>])
    where
        C: CircuitConfig,
    {
        use p3_field::PrimeCharacteristicRing;
        let one: Felt<C::F> = builder.constant(C::F::ONE);
        let closing = match heights {
            [first, _, .., last] => Some((*first, *last)),
            _ => None,
        };
        let pairs = heights.windows(2).map(|pair| (pair[0], pair[1])).chain(closing);
        for (above, below) in pairs {
            let step: Felt<C::F> = builder.eval(above - below);
            let step_less_one: Felt<C::F> = builder.eval(step - one);
            let prod: Felt<C::F> = builder.eval(step * step_less_one);
            builder.assert_felt_eq(prod, C::F::ZERO);
        }
    }
}

/// Convenience wrapper that derives `insertion_points` from a
/// per-round column-count table before delegating to the base
/// [`RecursiveJaggedPcsVerifier::verify_trusted_evaluations`].
pub struct RecursiveMachineJaggedPcsVerifier<'a, P> {
    pub jagged_pcs_verifier: &'a RecursiveJaggedPcsVerifier<P>,
    pub column_counts_by_round: Vec<Vec<usize>>,
}

impl<'a, P> RecursiveMachineJaggedPcsVerifier<'a, P> {
    pub fn new(
        jagged_pcs_verifier: &'a RecursiveJaggedPcsVerifier<P>,
        column_counts_by_round: Vec<Vec<usize>>,
    ) -> Self {
        Self { jagged_pcs_verifier, column_counts_by_round }
    }

    #[allow(clippy::too_many_arguments)]
    pub fn verify_trusted_evaluations<C, FC, JE>(
        &self,
        builder: &mut Builder<C>,
        commitments: &[P::Commitment],
        point: &[Ext<C::F, C::EF>],
        evaluation_claims: &[Vec<Ext<C::F, C::EF>>],
        proof: &JaggedPcsProofVariable<P::Proof, P::Commitment, C::F, C::EF>,
        challenger: &mut FC,
        jagged_evaluator_fn: JE,
    ) -> Vec<Felt<C::F>>
    where
        C: CircuitConfig,
        FC: FieldChallengerVariable<C, C::Bit>,
        P: RecursiveMultilinearPcsVerifier<C, FC>,
        P::Commitment: Copy,
        JE: FnOnce(
            &mut Builder<C>,
            &crate::jagged_circuit::JaggedDimensionMetadata<Felt<C::F>>,
            &[Ext<C::F, C::EF>],
            &[Ext<C::F, C::EF>],
            &[Ext<C::F, C::EF>],
            &JaggedSumcheckEvalProof<Ext<C::F, C::EF>>,
            &mut FC,
        ) -> (Ext<C::F, C::EF>, Vec<Felt<C::F>>),
    {
        let insertion_points: Vec<usize> = self
            .column_counts_by_round
            .iter()
            .scan(0usize, |state, round_cols| {
                *state += round_cols.iter().sum::<usize>();
                Some(*state)
            })
            .collect();

        self.jagged_pcs_verifier.verify_trusted_evaluations::<C, FC, JE>(
            builder,
            commitments,
            point,
            evaluation_claims,
            proof,
            &insertion_points,
            challenger,
            jagged_evaluator_fn,
        )
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    use zkm_recursion_compiler::config::InnerConfig;

    // HEIGHT-BINDING GUARD executed-circuit tests
    //
    // These compile + RUN the DSL through the recursion runtime
    // (`run_test_recursion`), so the in-circuit `assert_felt_eq` in
    // `assert_row_count_le_cube` actually fires.  An over-claimed height
    // makes the runtime panic (the asserted product is non-zero), which the
    // negative test captures via `#[should_panic]`; honest heights run clean.

    use p3_field::PrimeCharacteristicRing;
    use zkm_pcs::InnerVal;
    use zkm_recursion_compiler::ir::{Builder, Felt};

    /// Run the height guard against a single `row_count` over a cube of
    /// `2^cube_log` rows, executing the resulting circuit end-to-end.
    fn run_guard(row_count: u64, cube_log: usize) {
        use crate::utils::tests::run_test_recursion;
        let mut builder = Builder::<InnerConfig>::default();
        let rc: Felt<InnerVal> = builder.constant(InnerVal::from_u64(row_count));
        RecursiveJaggedPcsVerifier::<()>::assert_row_count_le_cube::<InnerConfig>(
            &mut builder,
            rc,
            cube_log,
        );
        run_test_recursion(builder.into_operations(), std::iter::empty());
    }

    /// POSITIVE: honest heights `<= 2^cube_log` (including 0, a sub-cube
    /// power of two, and the full cube `== 2^cube_log`) all verify.
    #[test]
    fn height_guard_accepts_valid_row_counts() {
        let cube_log = 4;
        run_guard(0, cube_log);
        run_guard(1, cube_log);
        run_guard(8, cube_log);
        run_guard(16, cube_log);
    }

    /// NEGATIVE: an over-claimed height just past the cube
    /// (`row_count = 2^cube_log + 1 = 17 > 16`) is REJECTED — the runtime
    /// trips the `(row_count - low)*low == 0` assert.
    #[test]
    #[should_panic]
    fn height_guard_rejects_overclaimed_row_count_just_above_cube() {
        run_guard(17, 4);
    }

    /// NEGATIVE: a grossly over-claimed height (`row_count = 2*2^cube_log =
    /// 32 > 16`) is also REJECTED.
    #[test]
    #[should_panic]
    fn height_guard_rejects_overclaimed_row_count_double_cube() {
        run_guard(32, 4);
    }

    // MAIN-PADDING-COLUMN BIT-BOUND tests
    //
    // Forgery-rejection at the recursion-circuit level.  The soundness role
    // of the main (padding) column height bound is carried by the
    // bit-bound: decode the padding column height =
    // `recompose(col_prefix_sums.last()) −
    // recompose(col_prefix_sums[last-1])`, bit-decompose to `L+1` bits, and
    // assert the high bit forces the low bits to zero ⇒ height ∈ [0, 2^L].
    //
    // This is the bind that catches an AREA-PRESERVING height forgery: a
    // prover that inflates the last real column's height past the opened cube
    // `2^L` (while shrinking another column to keep `total_values` constant —
    // so the step-(7) prefix-sum / area consistency check still passes) trips
    // this bit-bound.  These tests run the EXACT in-circuit logic end-to-end
    // through the recursion runtime; `#[should_panic]` captures the rejection,
    // proving the constraint is real (not vacuous).

    /// Run the main-padding-column bit-bound against a single witnessed
    /// padding-column `height` over a cube of `2^max_log` rows — mirrors the
    /// exact step-(6.6) logic in `verify_trusted_evaluations`, executing the
    /// resulting circuit end-to-end.
    fn run_padding_bit_bound(height: u64, max_log: usize) {
        use crate::utils::tests::run_test_recursion;
        use crate::CircuitConfig;
        let mut builder = Builder::<InnerConfig>::default();
        let h: Felt<InnerVal> = builder.constant(InnerVal::from_u64(height));
        let bits = <InnerConfig as CircuitConfig>::num2bits(&mut builder, h, max_log + 1);
        let low: Felt<InnerVal> = <InnerConfig as CircuitConfig>::bits2num(
            &mut builder,
            bits.iter().take(max_log).copied(),
        );
        let high_part: Felt<InnerVal> = builder.eval(h - low);
        let prod: Felt<InnerVal> = builder.eval(high_part * low);
        builder.assert_felt_eq(prod, InnerVal::ZERO);
        run_test_recursion(builder.into_operations(), std::iter::empty());
    }

    /// POSITIVE: honest padding-column heights `<= 2^max_log` (including 0, a
    /// sub-cube power of two, and the full cube `== 2^max_log`) all verify —
    /// the bit-bound is a no-op on honest proofs.
    #[test]
    fn padding_bit_bound_accepts_valid_heights() {
        let max_log = 4;
        run_padding_bit_bound(0, max_log);
        run_padding_bit_bound(8, max_log);
        run_padding_bit_bound(16, max_log);
    }

    /// NEGATIVE: an AREA-PRESERVING over-claim that inflates the main
    /// padding column past the cube (`height = 2^max_log + 1 = 17 > 16`, the
    /// open interval the bit-bound forbids) is REJECTED — the runtime trips the
    /// `(height - low)*low == 0` assert.  Total area can be kept constant by a
    /// compensating shrink elsewhere, so the step-(7) area check would pass;
    /// THIS bit-bound is the catch.
    #[test]
    #[should_panic]
    fn padding_bit_bound_rejects_area_preserving_overclaim_just_above_cube() {
        run_padding_bit_bound(17, 4);
    }

    /// The rows of the tallest core column, and the order of the field: 508
    /// columns of that height and one row.
    const CUBE_LOG: usize = 22;
    const ORDER_COLUMNS: usize = 508;

    /// Runs the prefix-sum binding on the columns of `rounds`, each round the
    /// heights of its columns and the area it commits. The starts are the
    /// running sums in the field, decomposed to `num_bits` bits as the lift of
    /// a proof does.
    fn run_prefix_sums(rounds: &[(Vec<usize>, usize)], num_bits: usize) {
        use crate::utils::tests::run_test_recursion;
        use crate::CircuitConfig;
        let mut builder = Builder::<InnerConfig>::default();
        let (mut heights, mut round_ends, mut area) = (Vec::new(), Vec::new(), 0);
        for (round, round_area) in rounds {
            heights.extend(round.iter().map(|h| InnerVal::from_usize(*h)));
            area += round_area;
            round_ends.push((heights.len(), area));
        }
        let mut sums = vec![InnerVal::ZERO];
        for height in &heights {
            sums.push(*sums.last().unwrap() + *height);
        }
        let heights: Vec<Felt<InnerVal>> =
            heights.into_iter().map(|h| builder.constant(h)).collect();
        let starts: Vec<Felt<InnerVal>> = sums.into_iter().map(|s| builder.constant(s)).collect();
        let bits: Vec<Vec<Felt<InnerVal>>> = starts
            .iter()
            .map(|start| {
                let mut bits = InnerConfig::num2bits(&mut builder, *start, num_bits);
                bits.reverse();
                bits
            })
            .collect();
        RecursiveJaggedPcsVerifier::<()>::bind_prefix_sums::<InnerConfig>(
            &mut builder,
            &heights,
            &starts[..heights.len()],
            &bits,
            &round_ends,
            CUBE_LOG,
        );
        run_test_recursion(builder.into_operations(), std::iter::empty());
    }

    /// `columns` columns of `2^CUBE_LOG` rows and the cells they hold.
    fn full_columns(columns: usize) -> (Vec<usize>, usize) {
        (vec![1 << CUBE_LOG; columns], columns << CUBE_LOG)
    }

    /// Columns that fill the areas pass: below `2^29` cells, where a start has
    /// 30 bits, and up to the bound, where it has 31.
    #[test]
    fn prefix_sums_accept_columns_that_fill_the_rounds() {
        run_prefix_sums(&[full_columns(4), (vec![5, 0, (1 << 21) - 5], 1 << 21)], 30);
        run_prefix_sums(&[full_columns(100), full_columns(200), full_columns(83)], 31);
    }

    /// A round whose columns hold one field order more cells than it commits
    /// satisfies the sums in the field; it is rejected.
    #[test]
    #[should_panic]
    fn prefix_sums_reject_one_field_order_more() {
        let (mut heights, area) = full_columns(ORDER_COLUMNS + 129);
        heights.push(1);
        run_prefix_sums(&[(heights, area + 1 - field_order())], 31);
    }

    /// The same in a round between two others, so that the last start and the
    /// total are small.
    #[test]
    #[should_panic]
    fn prefix_sums_reject_one_field_order_more_in_a_middle_round() {
        let (mut heights, area) = full_columns(ORDER_COLUMNS + 4);
        heights.push(1);
        let middle = (heights, area + 1 - field_order());
        run_prefix_sums(&[full_columns(100), middle, full_columns(29)], 31);
    }

    fn field_order() -> usize {
        <InnerVal as p3_field::PrimeField32>::ORDER_U32 as usize
    }

    /// Run the padding split assertion on `heights`.
    fn run_padding_split(heights: &[usize]) {
        use crate::utils::tests::run_test_recursion;
        let mut builder = Builder::<InnerConfig>::default();
        let felts: Vec<Felt<InnerVal>> =
            heights.iter().map(|h| builder.constant(InnerVal::from_usize(*h))).collect();
        RecursiveJaggedPcsVerifier::<()>::assert_even_padding_split::<InnerConfig>(
            &mut builder,
            &felts,
        );
        run_test_recursion(builder.into_operations(), std::iter::empty());
    }

    /// The prover's split of a gap passes, whatever the gap and column count.
    #[test]
    fn padding_split_accepts_the_prover_split() {
        let cube = 1usize << 20;
        for (pad, columns) in [
            (0, 1),
            (5, 1),
            (0, 4),
            (3, 4),
            (4, 4),
            (4 * cube - 1, 4),
            (32 * cube, 32),
            (1000, 128),
        ] {
            run_padding_split(&zkm_pcs::jagged::AreaPin::split_padding(pad, columns, cube));
        }
    }

    /// The prover's split with one row moved from the first column to the
    /// second keeps the sum and every height under the cube; it is rejected.
    #[test]
    #[should_panic]
    fn padding_split_rejects_a_row_moved_between_columns() {
        let mut heights = zkm_pcs::jagged::AreaPin::split_padding(1000, 8, 1 << 20);
        heights[0] -= 1;
        heights[1] += 1;
        run_padding_split(&heights);
    }

    /// Two rows more in the first column than in the last, in steps of one,
    /// pass every neighbour check; the first-against-last check rejects them.
    #[test]
    #[should_panic]
    fn padding_split_rejects_two_steps_down() {
        run_padding_split(&[7, 6, 5]);
    }

    /// NEGATIVE: a doubled over-claim (`height = 2*2^max_log = 32 >
    /// 16`) — the boundary case where the high bit is exactly set with nonzero
    /// low bits absent — note `32 == 2^{max_log+1}` would overflow num2bits;
    /// `24 = 16 + 8` is inside `(2^L, 2^{L+1})` with low bits set, the sharp
    /// rejection case.
    #[test]
    #[should_panic]
    fn padding_bit_bound_rejects_overclaim_mid_interval() {
        run_padding_bit_bound(24, 4);
    }
}
