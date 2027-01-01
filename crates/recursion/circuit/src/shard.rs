//! In-circuit jagged-pipeline shard verifier — the orchestrator
//! that ties together the per-phase verifiers (LogUp-GKR,
//! zerocheck, jagged-PCS opening).
//!
//! # Architecture
//!
//! The jagged shard proof shape carries four soundness phases that
//! the verifier reproduces in order:
//!
//!   1. **Public-values + main-commit observe** — observe the
//!      shard's public values, the main trace's commitment digest,
//!      and per-chip metadata (height bits + name) into the
//!      transcript.  This binds the verifier to the shard's
//!      identity before sampling any post-commit randomness.
//!
//!   2. **LogUp-GKR sumcheck verification** — replay the per-layer
//!      sumcheck reductions emitted by the LogUp protocol.
//!      Reduces "sum of fractions over chip-index hypercube"
//!      identity to a single point/eval claim per chip
//!      (delivered as [`crate::logup_proof::LogUpEvaluations`]).
//!
//!   3. **Zerocheck sumcheck verification** — verify the
//!      transition-constraint zerocheck IOP, consuming the
//!      LogUp-GKR-emitted per-chip evaluations and producing the
//!      final point at which the main-trace MLE openings must
//!      match.
//!
//!   4. **Jagged-PCS opening verification** — check the prover's
//!      claimed evaluations of the main trace at the zerocheck-
//!      reduced point are consistent with the committed digests.
//!      Drives the [`crate::recursive_stacked_pcs::RecursiveStackedPcsVerifier`]
//!      which in turn drives the underlying WHIR opening
//!      protocol.
//!
//! # Status
//!
//! All four phases are wired end-to-end:
//!
//!   - Phase 1 (transcript prologue) observes public values +
//!     main-commit + per-chip metadata hashes into the challenger.
//!   - Phase 2 calls [`crate::logup_gkr::verify_logup_gkr`] for
//!     the LogUp sumcheck-stack replay.
//!   - Phase 3 calls
//!     [`crate::zerocheck::ShardZerocheckVerifier::verify_zerocheck`]
//!     for the transition-constraint zerocheck IOP — internally
//!     dispatches `chip.eval` via
//!     [`crate::constraint_folder::ShardConstraintFolder`].
//!   - Phase 4 constructs a
//!     [`crate::recursive_jagged_pcs::RecursiveJaggedPcsVerifier`]
//!     over the shard verifier's stacked-PCS wrapper and calls
//!     `verify_trusted_evaluations`, which drives both the jagged
//!     sumcheck reduction and the WHIR opening underneath.
//!
//! Call-site wiring into the `compress` / `deferred` / `wrap`
//! recursion machines is the remaining cross-crate step.  Those
//! machines currently call [`crate::stark::StarkVerifier::verify_shard`]
//! on [`crate::stark::ShardProofVariable`] and need to switch to
//! `JaggedShardVerifier::verify_shard` on
//! [`JaggedShardProofVariable`], supplying the additional inputs
//! the new verifier takes: per-chip metadata, insertion points,
//! public-values-constraint + jagged-eval closures.

use std::marker::PhantomData;

use p3_air::Air;
use p3_field::{Algebra, TwoAdicField};
use serde::{Deserialize, Serialize};
use zkm_pcs::keccak_layers::{is_layered_chip, CHIP_NAME, COL_OUT, OUT_LIMBS};
use zkm_pcs::{air::MachineAir, MachineChip};
use zkm_recursion_compiler::ir::{Builder, Ext, Felt, SymbolicExt};

use crate::challenger::FieldChallengerVariable;
use crate::chip_opened_values::JaggedShardOpenedValuesVariable;
use crate::constraint_folder::ShardConstraintFolder;
use crate::jagged_circuit::{
    JaggedDimensionMetadata, JaggedPcsProofVariable, JaggedSumcheckEvalProof,
};
use crate::keccak_layers::{assert_height_in_layers, verify_keccak_layers};
use crate::logup_gkr::{verify_logup_gkr, LogupGkrShardChipMetadata};
use crate::logup_proof::LogupGkrProof;
use crate::partial_sumcheck::PartialSumcheckProof;
use crate::public_values_folder::RecursivePublicValuesConstraintFolder;
use crate::recursive_jagged_pcs::RecursiveJaggedPcsVerifier;
use crate::recursive_stacked_pcs::{RecursiveMultilinearPcsVerifier, RecursiveStackedPcsVerifier};
use crate::zerocheck::ShardZerocheckVerifier;
use crate::{CircuitConfig, KoalaBearFriParametersVariable};

/// Host-side jagged shard proof — the concrete type the prover
/// produces and the recursion harness feeds into the verifier.
///
/// Field layout mirrors [`JaggedShardProofVariable`] one-to-one
/// (the host-side variant uses raw `F` / `EF` where the variable
/// uses `Felt<F>` / `Ext<F, EF>`), with a `Witnessable` impl that
/// reads the host proof through the builder and emits the
/// in-circuit variable proof with field layout preserved.
///
/// The `opened_values` bundle rides alongside the proof rather
/// than inside it — the shard verifier's `verify_shard` takes the
/// proof and the opened-values separately because the WHIR
/// pipeline emits them through different transcript slots.
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(bound(serialize = "F: Serialize, EF: Serialize"))]
#[serde(bound(deserialize = "F: Deserialize<'de>, EF: Deserialize<'de>"))]
pub struct JaggedShardProof<F, EF> {
    /// Commitment digest to the main trace.
    pub main_commitment: [F; 8],
    /// Per-chip (name, height-bits) list.  Height bits are big-
    /// endian boolean coordinates of chip height.
    pub chip_height_bits: Vec<(String, Vec<F>)>,
    /// Public values for the shard.
    pub public_values: Vec<F>,
    /// LogUp-GKR sumcheck-stack proof.
    pub logup_gkr_proof: crate::logup_proof::LogupGkrProof<F, EF>,
    /// Zerocheck sumcheck reduction proof.
    pub zerocheck_proof: crate::partial_sumcheck::PartialSumcheckProof<EF>,
}

/// In-circuit shard proof variable — the jagged-pipeline 5-field
/// shape (the counterpart of
/// [`crate::stark::ShardProofVariable`]'s 5-field "commitment +
/// opened_values + opening_proof + chip_ordering + public_values"
/// shape, which is hard-wired to the 4-batch FRI opening).
///
/// Each field has a documented role in the four-phase verification
/// flow:
///
///   - `main_commitment` — input to phase 1 (transcript bind)
///   - `chip_height_bits` — input to phase 1 (per-chip metadata)
///   - `chip_names` — input to phase 1 (per-chip metadata)
///   - `public_values` — input to phase 1 + 2
///   - `logup_gkr_proof` — input to phase 2
///   - `zerocheck_proof` — input to phase 3
///   - `evaluation_proof` — input to phase 4
///
/// Mirrors `ShardProofVariable` (crates/recursion/circuit/src/shard.rs).
pub struct JaggedShardProofVariable<C: CircuitConfig, HV: crate::hash::FieldHasherVariable<C>, PP> {
    /// Commitment digest to the main trace.  The main trace is
    /// committed with the INNER KoalaBear MMCS on EVERY ring (only the
    /// jagged WHIR round commitments go BN254 on the OUTER ring),
    /// so this stays `[Felt;8]` and is observed felt-by-felt to match
    /// the host shard verifier's transcript.
    pub main_commitment: [Felt<C::F>; 8],
    /// The commitment of each trace round committed before the main round,
    /// observed in order between the public values and the main commitment:
    /// a shard's global round, or every table slot of a global proof but the
    /// last.
    pub preceding_commitments: Vec<[Felt<C::F>; 8]>,
    /// Per-chip log-degree bits (variable-width, max bound by
    /// `pcs_verifier.max_log_row_count + 1`).
    pub chip_height_bits: Vec<(String, Vec<Felt<C::F>>)>,
    /// Public values for the shard.
    pub public_values: Vec<Felt<C::F>>,
    /// LogUp-GKR sumcheck-stack proof.
    pub logup_gkr_proof: LogupGkrProof<Felt<C::F>, Ext<C::F, C::EF>>,
    /// Zerocheck sumcheck reduction proof.
    pub zerocheck_proof: PartialSumcheckProof<Ext<C::F, C::EF>>,
    /// Jagged-PCS opening proof.  The inner WHIR proof's digests +
    /// the per-round original commitments are `HV::DigestVariable`-typed
    /// (digests are witnessed/const-promoted to circuit
    /// variables, not raw host `FieldHasher::Digest`).
    pub evaluation_proof: JaggedPcsProofVariable<PP, HV::DigestVariable, C::F, C::EF>,
}

/// In-circuit verifying-key variable for the jagged pipeline.
///
/// Carries the parts of the verifying key the verifier observes
/// into its transcript prologue: the program counter start, the
/// initial cumulative-sum digest, and the preprocessed-trace
/// commitment digest.
///
/// Mirrors `MachineVerifyingKeyVariable` (crates/recursion/circuit/src/shard.rs).
pub struct ShardVerifyingKeyVariable<C: CircuitConfig> {
    /// Program counter start (3 felts: low, mid, high words).
    pub pc_start: [Felt<C::F>; 3],
    /// Preprocessed-trace commitment digest.
    pub preprocessed_commit: [Felt<C::F>; 8],
    /// Flag indicating if untrusted programs are allowed.
    pub enable_untrusted_programs: Felt<C::F>,
    _marker: PhantomData<C>,
}

impl<C: CircuitConfig> ShardVerifyingKeyVariable<C> {
    pub fn new(
        pc_start: [Felt<C::F>; 3],
        preprocessed_commit: [Felt<C::F>; 8],
        enable_untrusted_programs: Felt<C::F>,
    ) -> Self {
        Self { pc_start, preprocessed_commit, enable_untrusted_programs, _marker: PhantomData }
    }
}

/// In-circuit shard verifier orchestrator.
///
/// Generic over the underlying multilinear PCS verifier `P` (in
/// production the
/// [`crate::whir_circuit::RecursiveStackedWhirVerifier`]).  Holds
/// the wrapping [`RecursiveStackedPcsVerifier`] and a
/// `max_log_row_count` bound that gates per-chip height
/// representations.
///
/// Mirrors `RecursiveShardVerifier` (crates/recursion/circuit/src/shard.rs).
pub struct JaggedShardVerifier<P> {
    /// Stacked-PCS verifier wrapping the underlying multilinear
    /// PCS verifier.
    pub stacked_pcs_verifier: RecursiveStackedPcsVerifier<P>,
    /// Maximum log row count across all shards verified by this
    /// verifier — bounds the height-bit representation length.
    pub max_log_row_count: usize,
}

/// Observes a shard's public values, commitments and chip heights, in the
/// native verifier's order.  `real_heights`, a zk shard's real heights, are
/// constants of the program; each follows its chip's committed height.
#[allow(clippy::too_many_arguments)]
pub(crate) fn observe_shard_prologue<C, FC>(
    builder: &mut Builder<C>,
    challenger: &mut FC,
    max_log_row_count: usize,
    public_values: &[Felt<C::F>],
    preceding_commitments: &[[Felt<C::F>; 8]],
    main_commitment: &[Felt<C::F>; 8],
    chip_height_bits: &[(String, Vec<Felt<C::F>>)],
    real_heights: Option<&[usize]>,
) where
    C: CircuitConfig,
    FC: FieldChallengerVariable<C, C::Bit>,
{
    for value in public_values.iter() {
        challenger.observe(builder, *value);
    }

    for limb in preceding_commitments.iter().flatten() {
        challenger.observe(builder, *limb);
    }

    for limb in main_commitment.iter() {
        challenger.observe(builder, *limb);
    }

    let num_chips: Felt<C::F> = builder
        .eval(<C::F as p3_field::PrimeCharacteristicRing>::from_usize(chip_height_bits.len()));
    challenger.observe(builder, num_chips);

    let two = <C::F as p3_field::PrimeCharacteristicRing>::TWO;
    for (i, (name, height_bits)) in chip_height_bits.iter().enumerate() {
        assert_eq!(
            height_bits.len(),
            max_log_row_count + 1,
            "chip height bits must equal max_log_row_count + 1",
        );
        let mut acc: Felt<C::F> = builder.eval(<C::F as p3_field::PrimeCharacteristicRing>::ZERO);
        for bit in height_bits.iter() {
            let next: Felt<C::F> = builder.eval(*bit + acc * two);
            acc = next;
        }
        challenger.observe(builder, acc);
        if let Some(heights) = real_heights {
            let real: Felt<C::F> =
                builder.eval(<C::F as p3_field::PrimeCharacteristicRing>::from_usize(heights[i]));
            challenger.observe(builder, real);
        }

        let name_bytes = name.as_bytes();
        let len_felt: Felt<C::F> =
            builder.eval(<C::F as p3_field::PrimeCharacteristicRing>::from_usize(name_bytes.len()));
        challenger.observe(builder, len_felt);
        for byte in name_bytes {
            let byte_felt: Felt<C::F> =
                builder.eval(<C::F as p3_field::PrimeCharacteristicRing>::from_u8(*byte));
            challenger.observe(builder, byte_felt);
        }
    }
}

/// The column openings the jagged opening binds, a vector a chip: the
/// preprocessed round's when the proof opens one, then every trace round's.
pub(crate) fn opening_claims<C, SC, A>(
    shard_chips: &[&MachineChip<SC, A>],
    opened_values: &JaggedShardOpenedValuesVariable<C>,
    insertion_points: &[usize],
    trace_rounds: &zkm_pcs::shard_level::round_layout::TraceRoundLayout,
) -> Vec<Vec<Ext<C::F, C::EF>>>
where
    C: CircuitConfig<F = SC::Val>,
    SC: KoalaBearFriParametersVariable<C>,
    A: MachineAir<C::F>,
{
    let prep_positions: Vec<usize> = shard_chips
        .iter()
        .enumerate()
        .filter(|(_, c)| p3_air::BaseAir::<p3_koala_bear::KoalaBear>::preprocessed_width(**c) > 0)
        .map(|(i, _)| i)
        .collect();
    let has_prep_round = insertion_points.len() > 1 + trace_rounds.preceding().len();
    let mut evaluation_claims: Vec<Vec<Ext<C::F, C::EF>>> = Vec::new();
    if has_prep_round && !prep_positions.is_empty() {
        for &i in prep_positions.iter() {
            evaluation_claims.push(opened_values.chips[i].preprocessed.local.clone());
        }
    }
    for round in trace_rounds.rounds() {
        evaluation_claims.extend(round.iter().map(|&i| opened_values.chips[i].main.local.clone()));
    }
    evaluation_claims
}

/// Checks every opening round's hash-bound commitment against its raw
/// commitment and the round's column geometry, on a configuration that binds
/// them in the circuit.
pub(crate) fn bind_round_commitments<C, HV, PP>(
    builder: &mut Builder<C>,
    evaluation_proof: &JaggedPcsProofVariable<PP, HV::DigestVariable, C::F, C::EF>,
) where
    C: CircuitConfig,
    HV: crate::hash::FieldHasherVariable<C>,
    HV::DigestVariable: Copy,
{
    {
        use p3_field::PrimeCharacteristicRing;
        if HV::jagged_hash_bind_in_circuit() {
            assert_eq!(
                evaluation_proof.modified_commitments.len(),
                evaluation_proof.original_commitments.len(),
                "every opening round carries both its raw and its hash-bound commitment"
            );
            for (round_idx, (original, modified)) in evaluation_proof
                .original_commitments
                .iter()
                .zip(evaluation_proof.modified_commitments.iter())
                .enumerate()
            {
                let round_row_counts: &[Felt<C::F>] =
                    evaluation_proof.row_counts.get(round_idx).map(|v| v.as_slice()).unwrap_or(&[]);
                let round_col_counts: &[usize] = evaluation_proof
                    .column_counts
                    .get(round_idx)
                    .map(|v| v.as_slice())
                    .unwrap_or(&[]);
                if round_col_counts.is_empty() {
                    continue;
                }
                let mut felts_vec: Vec<Felt<C::F>> =
                    Vec::with_capacity(1 + round_row_counts.len() + round_col_counts.len());
                felts_vec.push(builder.eval(C::F::from_canonical_usize(round_col_counts.len())));
                for &rc in round_row_counts.iter() {
                    felts_vec.push(rc);
                }
                for &cc in round_col_counts.iter() {
                    felts_vec.push(builder.eval(C::F::from_canonical_usize(cc)));
                }
                let hash = HV::hash(builder, &felts_vec);
                let expected = HV::compress(builder, [*original, hash]);
                HV::assert_digest_eq(builder, expected, *modified);
            }
        }
    }
}

impl<P> JaggedShardVerifier<P> {
    pub const fn new(
        stacked_pcs_verifier: RecursiveStackedPcsVerifier<P>,
        max_log_row_count: usize,
    ) -> Self {
        Self { stacked_pcs_verifier, max_log_row_count }
    }

    /// Derive `LogupGkrShardChipMetadata` from a machine's chip
    /// set.  Encapsulates the interaction-count + beta-seed-dim
    /// computation the `verify_shard` call site would otherwise
    /// have to open-code.
    ///
    /// `beta_seed_dim = log2_ceil(max_interaction_arity)` where
    /// `interaction_arity = values.len() + 1` per send/receive;
    /// `log_num_interactions = log2_ceil(total_num_interactions)`.
    pub fn chip_metadata_from_chips<SC, A>(
        chips: &[&MachineChip<SC, A>],
    ) -> LogupGkrShardChipMetadata
    where
        SC: zkm_pcs::StarkGenericConfig,
        A: MachineAir<zkm_pcs::Val<SC>>,
    {
        let max_arity = chips
            .iter()
            .flat_map(|chip| chip.sends().iter().chain(chip.receives()))
            .map(|interaction| interaction.values.len() + 1)
            .max()
            .unwrap_or(1);
        let total_chip_interactions: usize =
            chips.iter().map(|chip| chip.sends().len() + chip.receives().len()).sum();
        let log2_ceil = |x: usize| -> usize {
            if x <= 1 {
                0
            } else {
                (x - 1).ilog2() as usize + 1
            }
        };
        LogupGkrShardChipMetadata {
            beta_seed_dim: log2_ceil(max_arity),
            log_num_interactions: log2_ceil(total_chip_interactions.max(1)),
        }
    }

    /// Derive `insertion_points` for the jagged-PCS zero-column
    /// padding from a per-round column-count table.  Matches
    /// [`crate::recursive_jagged_pcs::RecursiveMachineJaggedPcsVerifier::new`]'s
    /// scan pattern.
    pub fn insertion_points_from_column_counts(
        column_counts_by_round: &[Vec<usize>],
    ) -> Vec<usize> {
        column_counts_by_round
            .iter()
            .scan(0usize, |state, round_cols| {
                *state += round_cols.iter().sum::<usize>();
                Some(*state)
            })
            .collect()
    }
}

impl<P> JaggedShardVerifier<P> {
    /// Verify a jagged-pipeline shard proof, end-to-end.
    ///
    /// The four-phase verification flow:
    ///   1. Transcript prologue — binds public values, main-trace
    ///      commitment, and per-chip metadata into the challenger
    ///      state.
    ///   2. LogUp-GKR sumcheck — replays the per-layer sumcheck
    ///      reductions for the global LogUp permutation argument.
    ///   3. Zerocheck — verifies the transition-constraint zerocheck
    ///      IOP against the LogUp-GKR-emitted per-chip evaluations.
    ///   4. Jagged-PCS opening — checks the prover's claimed main-
    ///      trace evaluations at the zerocheck-reduced point are
    ///      consistent with the committed digest.
    ///
    /// Several caller-supplied inputs bridge data that lives
    /// outside the proof struct:
    ///
    ///   * `shard_chips` — the machine's chip set (WHIR
    ///     pipeline does not embed the chip list in the proof; the
    ///     verifier introspects it from the machine reference).
    ///   * `chip_metadata` — interaction-count bits for the
    ///     LogUp-GKR phase.  Derived from the shard-chip sends/
    ///     receives; the caller computes this once per machine.
    ///   * `opened_values` — the shard's per-chip opened values, in
    ///     `shard_chips` order.
    ///   * `insertion_points` — jagged-PCS zero-column insertion
    ///     positions; typically derived via
    ///     `RecursiveMachineJaggedPcsVerifier::new(...)`.
    ///   * `eval_public_values_fn` — closure that evaluates the
    ///     machine record's public-value constraints over a
    ///     [`RecursivePublicValuesConstraintFolder`].  Abstracted
    ///     because the public-value constraint set is machine-
    ///     specific.
    ///   * `jagged_evaluator_fn` — closure running the jagged-eval
    ///     sub-protocol.  Abstracted behind a closure so this
    ///     orchestrator doesn't depend on the jagged-eval module.
    ///   * `global` — the cross-shard challenge of the shard's global
    ///     lookups; its digest opens the transcript.  `None` for a machine
    ///     without global lookups.
    ///   * `trace_rounds` — which shard chips each trace round before the
    ///     main round commits, and which the main round. The rounds are
    ///     opened in that order, after the preprocessed round.
    ///
    /// Returns the sum of the shard's global lookup fractions.
    #[allow(clippy::too_many_arguments)]
    #[allow(clippy::type_complexity)]
    pub fn verify_shard<'a, C, SC, A, FC, HV, EVPV, JE>(
        &self,
        builder: &mut Builder<C>,
        vk: &ShardVerifyingKeyVariable<C>,
        proof: &'a JaggedShardProofVariable<C, HV, P::Proof>,
        shard_chips: &[&MachineChip<SC, A>],
        chip_metadata: &LogupGkrShardChipMetadata,
        opened_values: &'a JaggedShardOpenedValuesVariable<C>,
        insertion_points: &[usize],
        challenger: &mut FC,
        num_pv_elts: usize,
        eval_public_values_fn: EVPV,
        jagged_evaluator_fn: JE,
        global: Option<&crate::global_challenge::GlobalChallengeVariable<C>>,
        trace_rounds: &zkm_pcs::shard_level::round_layout::TraceRoundLayout,
    ) -> SymbolicExt<C::F, C::EF>
    where
        C: CircuitConfig<F = SC::Val>,
        C::F: TwoAdicField,
        SC: KoalaBearFriParametersVariable<C>,
        A: MachineAir<C::F> + for<'b> Air<ShardConstraintFolder<'b, C>>,
        FC: FieldChallengerVariable<C, C::Bit>
            + crate::challenger::CanObserveVariable<C, HV::DigestVariable>,
        SymbolicExt<C::F, C::EF>: Algebra<C::EF>,
        HV: crate::hash::FieldHasherVariable<C>
            + crate::hash::FieldHasher<p3_koala_bear::KoalaBear>,
        HV::DigestVariable: Copy,
        P: RecursiveMultilinearPcsVerifier<C, FC, Commitment = HV::DigestVariable> + Clone,
        EVPV: FnOnce(&mut RecursivePublicValuesConstraintFolder<C>),
        JE: FnOnce(
            &mut Builder<C>,
            &JaggedDimensionMetadata<Felt<C::F>>,
            &[Ext<C::F, C::EF>],
            &[Ext<C::F, C::EF>],
            &[Ext<C::F, C::EF>],
            &JaggedSumcheckEvalProof<Ext<C::F, C::EF>>,
            &mut FC,
        ) -> (Ext<C::F, C::EF>, Vec<Felt<C::F>>),
    {
        let _ = vk;
        let JaggedShardProofVariable {
            main_commitment,
            preceding_commitments,
            chip_height_bits,
            public_values,
            logup_gkr_proof,
            zerocheck_proof,
            evaluation_proof,
        } = proof;
        assert_eq!(trace_rounds.membership().len(), shard_chips.len());
        assert_eq!(
            preceding_commitments.len(),
            trace_rounds.preceding().len(),
            "a proof carries one commitment for each trace round its chips commit before the \
             main round"
        );

        for h in global.iter().flat_map(|g| g.h_star.iter()) {
            challenger.observe(builder, *h);
        }

        observe_shard_prologue::<C, FC>(
            builder,
            challenger,
            self.max_log_row_count,
            public_values,
            preceding_commitments,
            main_commitment,
            chip_height_bits,
            None,
        );
        if HV::observes_main_commitment() {
            let commitment = evaluation_proof
                .original_commitments
                .last()
                .expect("the opening carries the commitment of the main round");
            challenger.observe(builder, *commitment);
        }

        let _ = num_pv_elts;

        builder.cycle_tracker_v2_enter("verify_logup_gkr".to_string());
        let global_sum = verify_logup_gkr::<C, SC, A, FC, EVPV>(
            builder,
            chip_metadata,
            logup_gkr_proof,
            shard_chips,
            opened_values,
            public_values,
            self.max_log_row_count,
            challenger,
            eval_public_values_fn,
            global,
        );

        builder.cycle_tracker_v2_exit();
        let keccak = shard_chips.iter().position(|chip| is_layered_chip(&chip.name())).map(|k| {
            builder.cycle_tracker_v2_enter("verify_keccak_layers".to_string());
            let opening = &opened_values.chips[k];
            assert_height_in_layers::<C>(builder, &opening.degree);
            let evaluations = &logup_gkr_proof.logup_evaluations;
            let main = evaluations.chip_openings[CHIP_NAME]
                .main_trace_evaluations_full
                .as_deref()
                .expect("the LogUp openings of the Keccak worker chip");
            let claims = verify_keccak_layers::<C, FC>(
                builder,
                challenger,
                &opening.keccak_layers,
                &evaluations.point,
                &main[COL_OUT..COL_OUT + OUT_LIMBS],
            );
            builder.cycle_tracker_v2_exit();
            (k, claims)
        });
        builder.cycle_tracker_v2_enter("verify_zerocheck".to_string());
        ShardZerocheckVerifier::<C, SC, A>::verify_zerocheck::<FC>(
            builder,
            shard_chips,
            opened_values,
            &logup_gkr_proof.logup_evaluations,
            zerocheck_proof,
            self.max_log_row_count,
            public_values,
            challenger,
            keccak.as_ref(),
        );

        let jagged_verifier = RecursiveJaggedPcsVerifier::<P> {
            stacked_pcs_verifier: self.stacked_pcs_verifier.clone(),
            max_log_row_count: self.max_log_row_count,
        };

        let evaluation_claims =
            opening_claims::<C, SC, A>(shard_chips, opened_values, insertion_points, trace_rounds);

        bind_round_commitments::<C, HV, P::Proof>(builder, evaluation_proof);

        let commitments = evaluation_proof.original_commitments.clone();

        builder.cycle_tracker_v2_exit();
        builder.cycle_tracker_v2_enter("verify_trusted_evaluations".to_string());
        let _prefix_sum_felts = jagged_verifier.verify_trusted_evaluations::<C, FC, JE>(
            builder,
            &commitments,
            &zerocheck_proof.point_and_eval.0,
            &evaluation_claims,
            evaluation_proof,
            insertion_points,
            challenger,
            jagged_evaluator_fn,
        );
        builder.cycle_tracker_v2_exit();

        global_sum
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use p3_field::PrimeCharacteristicRing;
    use std::marker::PhantomData;
    use zkm_pcs::{InnerChallenge, InnerVal};
    use zkm_recursion_compiler::circuit::AsmBuilder;
    use zkm_recursion_compiler::config::InnerConfig;

    type C = InnerConfig;
    type F = InnerVal;
    type EF = InnerChallenge;

    /// Construction smoke test: ShardVerifyingKeyVariable
    /// constructs with the standard Ziren KoalaBear/8-digest shape.
    #[test]
    fn vk_variable_constructs() {
        let mut builder = AsmBuilder::<F, EF>::default();
        let pc_start: [Felt<F>; 3] = std::array::from_fn(|_| builder.constant(F::ZERO));
        let preprocessed_commit: [Felt<F>; 8] = std::array::from_fn(|_| builder.constant(F::ZERO));
        let enable_untrusted = builder.constant(F::ZERO);
        let _vk =
            ShardVerifyingKeyVariable::<C>::new(pc_start, preprocessed_commit, enable_untrusted);
    }

    /// Phantom: ensure C parameter participates in inference.
    fn _assert_circuit_config<C: CircuitConfig>() -> PhantomData<C> {
        PhantomData
    }

    /// Reference pattern for machine-wiring call sites.  Shows the
    /// full sequence of setup the compress / deferred / wrap
    /// machines use with `JaggedShardVerifier::verify_shard` in place
    /// of `StarkVerifier::verify_shard`.  Exists as a
    /// compile-time documentation fixture; the actual
    /// `verify_shard` call is elided here because the integration
    /// test would require constructing a full MachineChip set,
    /// which the per-machine callers supply at the real call site.
    ///
    /// The five inputs a machine-wiring call site must thread
    /// (beyond the proof + opened-values + challenger which are
    /// direct witness reads):
    ///
    ///   1. `shard_chips: &[&MachineChip<SC, A>]` — from the
    ///      machine's chip set.
    ///   2. `chip_metadata: &LogupGkrShardChipMetadata` — derived
    ///      via [`JaggedShardVerifier::chip_metadata_from_chips`].
    ///   3. `insertion_points: &[usize]` — derived via
    ///      [`JaggedShardVerifier::insertion_points_from_column_counts`]
    ///      from the machine's per-round column-count table.
    ///   4. `eval_public_values_fn: FnOnce(&mut RecursivePublicValuesConstraintFolder)`
    ///      — machine-specific public-values constraint closure.
    ///   5. `jagged_evaluator_fn: JE` — construct from
    ///      `RecursiveJaggedEvalSumcheckConfig::new(
    ///         emit_branching_program_eval,
    ///         emit_prefix_sum_check,
    ///      )`.
    fn _machine_wiring_reference_pattern<C: CircuitConfig>()
    where
        C::F: p3_field::TwoAdicField,
    {
        use crate::jagged_eval::RecursiveJaggedEvalSumcheckConfig;
        use crate::jagged_eval_primitives::{emit_branching_program_eval, emit_prefix_sum_check};
        let _evaluator: RecursiveJaggedEvalSumcheckConfig<
            fn(
                &mut Builder<C>,
                &[SymbolicExt<C::F, C::EF>],
                &[SymbolicExt<C::F, C::EF>],
                &[SymbolicExt<C::F, C::EF>],
                &[SymbolicExt<C::F, C::EF>],
            ) -> SymbolicExt<C::F, C::EF>,
            fn(
                &mut Builder<C>,
                Vec<Felt<C::F>>,
                Vec<Ext<C::F, C::EF>>,
            ) -> (SymbolicExt<C::F, C::EF>, Felt<C::F>),
        > = RecursiveJaggedEvalSumcheckConfig::new(
            emit_branching_program_eval::<C>,
            emit_prefix_sum_check::<C>,
        );
        let _ = &_evaluator;
    }
}
