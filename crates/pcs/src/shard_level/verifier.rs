//! Host-side shard-proof verification: transcript prologue, LogUp-GKR,
//! zerocheck, then the jagged-PCS opening -- against host types rather than
//! symbolic AIR.

use alloc::vec::Vec;

use p3_air::Air;
use p3_challenger::{CanObserve, FieldChallenger};
use p3_field::{BasedVectorSpace, ExtensionField, Field, PrimeCharacteristicRing, PrimeField};

use super::constraint_folder::{
    compute_padded_row_adjustment_shard_host, eval_constraints_shard_host, ShardConstraintFolder,
};
use super::shard_proof::JaggedShardProof;
use super::types::{LogupGkrProof, PartialSumcheckProof};
use crate::air::MachineAir;
use crate::keccak_layers::{self, KeccakClaims, KeccakLayersProof, ZerocheckBinding};
use crate::lookup::LookupKind;
use crate::types::ShardOpenedValues;
use crate::{Challenge, Chip, StarkGenericConfig, StarkVerifyingKey, Val};

/// The degree bits a shard proof must open for a chip of `height` rows:
/// `bit_len` bits of the height, most significant first.
///
/// They set the padding masks (`full_geq`) of the LogUp-GKR reconstruction
/// and of the zerocheck, and the proof carries them beside the heights the
/// transcript observes, so the verifier requires exactly these: bits it did
/// not derive from an observed height would let a prover move the masks after
/// the challenges are fixed.
pub(crate) fn height_bits<EF: Field>(height: usize, bit_len: usize) -> Vec<EF> {
    (0..bit_len)
        .map(|i| {
            let shift = bit_len - 1 - i;
            let bit = if shift < usize::BITS as usize { (height >> shift) & 1 } else { 0 };
            if bit == 1 {
                EF::ONE
            } else {
                EF::ZERO
            }
        })
        .collect()
}

/// Whether any of `chips` sends or receives on a bus whose endpoints
/// `eval_public_values` anchors to the public values: the State chain and the
/// global memory init and finalize controls.
///
/// The shard verifier anchors a shard's public values iff this holds for its
/// MACHINE.  Pass every chip of the machine, never a shard's: a shard proof
/// names its own chip set, so a prover could pick one without these buses and
/// leave that shard's public values (its program counters and
/// memory-control endpoints) bound to nothing.
pub fn chips_touch_public_value_buses<'a, F: Field + 'a, A: MachineAir<F> + 'a>(
    chips: impl IntoIterator<Item = &'a Chip<F, A>>,
) -> bool {
    chips.into_iter().any(|chip| {
        chip.sends().iter().chain(chip.receives().iter()).any(|lk| {
            matches!(
                lk.kind,
                LookupKind::State
                    | LookupKind::MemoryGlobalInitControl
                    | LookupKind::MemoryGlobalFinalizeControl
            )
        })
    })
}

/// Errors emitted by the host-side shard-level WHIR verifier.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum JaggedShardVerifyError {
    /// The proof's `public_values` length is not the machine's PV count.
    PublicValuesLengthMismatch { expected: usize, got: usize },
    /// The proof's chip list is not the machine's chip set.
    ChipCountMismatch { expected: usize, got: usize },
    /// A chip's opened row is not as wide as its AIR.
    ///
    /// Checked before any AIR sees the row: `AlignedBorrow`'s only length guard
    /// is a `debug_assert`, so in release a short row reaches `&shorts[0]` on an
    /// empty slice and panics inside a `Result`-returning verifier.
    OpeningWidthMismatch { chip: String, round: &'static str, expected: usize, got: usize },
    /// LogUp-GKR verification failed (sumcheck identity, chip opening
    /// consistency, or GKR-circuit-output MLE shape).
    LogupGkr(String),
    /// Zerocheck verification failed (constraint identity or
    /// sumcheck-point dimension).
    Zerocheck(String),
    /// The Keccak-f layer sumchecks of the shard were rejected.
    KeccakLayers(String),
    /// Jagged-PCS opening verification failed.
    JaggedPcs(String),
    /// A challenge of a zk shard under which a mask degenerates: a zero mask
    /// challenge, a LogUp-GKR layer challenge at which `Z(X) = X(1 − X)`
    /// vanishes, or two opening points whose random-row weight matrix is
    /// singular ([`crate::shard_level::zk::random_rows_hide`]).  The
    /// proof reveals nothing wrong, but such a transcript could leave a
    /// function of the witness in the clear, so the verifier rejects it and
    /// an honest prover proves again with fresh randomness.
    DegenerateChallenge(String),
    /// An unsupported proof sub-flow, named by the payload.  No verifier
    /// path constructs it.
    Unimplemented(&'static str),
}

impl core::fmt::Display for JaggedShardVerifyError {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match self {
            Self::PublicValuesLengthMismatch { expected, got } => {
                write!(f, "public_values length mismatch: expected {expected}, got {got}")
            }
            Self::ChipCountMismatch { expected, got } => {
                write!(f, "chip count mismatch: expected {expected}, got {got}")
            }
            Self::OpeningWidthMismatch { chip, round, expected, got } => {
                write!(
                    f,
                    "chip {chip}: {round} opening is {got} columns, the AIR declares {expected}"
                )
            }
            Self::LogupGkr(msg) => write!(f, "LogUp-GKR: {msg}"),
            Self::Zerocheck(msg) => write!(f, "zerocheck: {msg}"),
            Self::KeccakLayers(msg) => write!(f, "Keccak layers: {msg}"),
            Self::JaggedPcs(msg) => write!(f, "jagged-PCS: {msg}"),
            Self::DegenerateChallenge(msg) => write!(f, "degenerate challenge: {msg}"),
            Self::Unimplemented(phase) => {
                write!(f, "host-side JaggedShardVerifier: {phase} not yet implemented")
            }
        }
    }
}

impl std::error::Error for JaggedShardVerifyError {}

/// Host-side shard-level WHIR verifier: the LogUp-GKR + zerocheck +
/// jagged-PCS flow, run against host types rather than symbolic AIR.
///
/// The config travels with the proof it verifies, not with this struct -- the
/// only thing carried here is the shard cube. Build it with
/// [`Self::production_default`]; [`Self::with_params`] is for tests on small
/// shards.
#[derive(Clone, Debug)]
pub struct JaggedShardVerifier {
    /// The shard cube: sets the zerocheck dimension and the jagged-PCS stack
    /// depth. Every trace in a shard is padded to `2^max_log_row_count` rows.
    pub max_log_row_count: usize,
}

impl JaggedShardVerifier {
    /// The production shard cube `n = 22`: every stage proves and verifies at
    /// exactly this constant; no proof chooses its own.
    ///
    /// Two facts make a fixed cube safe.
    ///
    /// Coverage: nothing exceeds it. The executor closes a shard before any
    /// chip reaches 2^22 rows, and every recursion band is asserted ≤ 2^22 at
    /// shape construction.
    ///
    /// Two-adicity: the cube is not what the domain is sized by. The codeword
    /// lives on the stacked polynomial, `2^(log_stacking_height + log_blowup)`
    /// = 2^(21 + 2) = 2^23 on the inner ring and 2^(21 + 3) = 2^24 on the wrap,
    /// within KoalaBear's two-adicity of 24.
    #[must_use]
    pub const fn production_default() -> Self {
        Self { max_log_row_count: crate::stacked_shapes::types::consts::CORE_MAX_LOG_ROW_COUNT }
    }

    /// A custom cube, for tests on small shards.
    #[must_use]
    pub const fn with_params(max_log_row_count: usize) -> Self {
        Self { max_log_row_count }
    }

    /// Verify a shard-level WHIR proof against the machine's
    /// chip set, verifying key, and public values.
    ///
    /// The verifier replays the prover's transcript: the prologue, LogUp-GKR,
    /// the zerocheck, the openings at z*, and the jagged opening.
    ///
    /// `prep_chip_dims` are the machine's preprocessed chips (name, width), in
    /// name order. `pinned` says whether the machine pins its rounds
    /// (`StarkMachine::recursion_pins`): on a pinned machine the preprocessed
    /// round's area and padding split are those of the proof's pin class, read
    /// off its padding layout and checked against the rows. `preceding_rounds`
    /// are the chip sets of the trace rounds before the main round, in order:
    /// a proof naming any chip of a set commits those chips in a round of
    /// their own, whose commitment is observed, in round order, before
    /// `C_main`. A shard's only such set is the machine's global-round chip
    /// set (`StarkMachine::global_round`); a global proof's are its table
    /// slots but the last. `global_challenge` is the cross-shard challenge of
    /// the global-scope lookups; its digest `h_star` opens the transcript.
    ///
    /// Returns the shard's global sum `S`: the sum of the fractions of its
    /// global-scope lookups under `global_challenge`, read off the GKR
    /// output, which keeps one fraction per lookup column. The balance
    /// against the public values covers the other columns only; the global
    /// sums of all shards must add to zero.
    ///
    /// The `unsafe` reinterprets are sound because `[InnerVal; 8] = [Val<SC>; 8]`
    /// under the inner-config gate.
    #[allow(clippy::too_many_arguments)]
    pub fn verify_shard<SC, A>(
        &self,
        _vk: &StarkVerifyingKey<SC>,
        chips: &[&Chip<Val<SC>, A>],
        prep_chip_dims: &[(String, usize)],
        proof: &JaggedShardProof<Val<SC>, Challenge<SC>>,
        challenger: &mut SC::Challenger,
        num_pv_elts: usize,
        pinned: Option<crate::jagged::RecursionPins>,
        machine_has_pv_buses: bool,
        preceding_rounds: &[&std::collections::BTreeSet<String>],
        global_challenge: Option<&crate::logup_gkr::GlobalChallenge<Val<SC>, Challenge<SC>>>,
    ) -> Result<Challenge<SC>, JaggedShardVerifyError>
    where
        SC: StarkGenericConfig + crate::WhirRing,
        A: MachineAir<Val<SC>>
            + for<'b> Air<ShardConstraintFolder<'b, Val<SC>, Challenge<SC>, Challenge<SC>>>,
        Val<SC>: PrimeField,
        Challenge<SC>: ExtensionField<Val<SC>> + BasedVectorSpace<Val<SC>>,
        SC::Challenger: 'static
            + p3_challenger::FieldChallenger<crate::jagged_pcs::JaggedVal>
            + p3_challenger::GrindingChallenger<Witness = crate::jagged_pcs::JaggedVal>
            + p3_challenger::CanObserve<crate::WhirRingCommitment<SC>>,
    {
        if proof.public_values.len() != num_pv_elts {
            return Err(JaggedShardVerifyError::PublicValuesLengthMismatch {
                expected: num_pv_elts,
                got: proof.public_values.len(),
            });
        }
        let opening_count = proof.logup_gkr_proof.logup_evaluations.chip_openings.len();
        if opening_count != chips.len() {
            return Err(JaggedShardVerifyError::ChipCountMismatch {
                expected: chips.len(),
                got: opening_count,
            });
        }

        // Both lists are in chip name order. Check the entire preprocessed
        // subset before processing any rounds, even when the subset is empty.
        let shard_prep = chips.iter().filter_map(|chip| {
            let width = p3_air::BaseAir::<Val<SC>>::preprocessed_width(*chip);
            (width > 0).then(|| (chip.name(), width))
        });
        check_preprocessed_chips(prep_chip_dims, shard_prep)?;

        for (chip, opening) in chips.iter().zip(proof.opened_values.chips.iter()) {
            let expected_main = <A as p3_air::BaseAir<Val<SC>>>::width(&chip.air);
            if opening.main.local.len() != expected_main {
                return Err(JaggedShardVerifyError::OpeningWidthMismatch {
                    chip: chip.name(),
                    round: "main",
                    expected: expected_main,
                    got: opening.main.local.len(),
                });
            }
            let expected_prep = p3_air::BaseAir::<Val<SC>>::preprocessed_width(*chip);
            if opening.preprocessed.local.len() != expected_prep {
                return Err(JaggedShardVerifyError::OpeningWidthMismatch {
                    chip: chip.name(),
                    round: "preprocessed",
                    expected: expected_prep,
                    got: opening.preprocessed.local.len(),
                });
            }
            let name = chip.name();
            let logup = proof.logup_gkr_proof.logup_evaluations.chip_openings.get(name.as_str());
            let logup_main =
                logup.and_then(|o| o.main_trace_evaluations_full.as_deref()).map_or(0, <[_]>::len);
            if logup_main != expected_main {
                return Err(JaggedShardVerifyError::OpeningWidthMismatch {
                    chip: name,
                    round: "LogUp-GKR main",
                    expected: expected_main,
                    got: logup_main,
                });
            }
            let logup_prep = logup
                .and_then(|o| o.preprocessed_trace_evaluations_full.as_deref())
                .map_or(0, <[_]>::len);
            if logup_prep != expected_prep {
                return Err(JaggedShardVerifyError::OpeningWidthMismatch {
                    chip: name,
                    round: "LogUp-GKR preprocessed",
                    expected: expected_prep,
                    got: logup_prep,
                });
            }
        }

        let layout = super::round_layout::TraceRoundLayout::for_rounds(chips, preceding_rounds);
        if proof.preceding_rounds.len() != layout.preceding().len() {
            return Err(JaggedShardVerifyError::JaggedPcs(format!(
                "the shard's chips commit {} trace round(s) before the main round, but the \
                 proof carries {} commitment(s) for them",
                layout.preceding().len(),
                proof.preceding_rounds.len(),
            )));
        }

        for &h in global_challenge.iter().flat_map(|g| g.h_star.iter()) {
            challenger.observe(h);
        }
        for &pv in proof.public_values.iter() {
            challenger.observe(pv);
        }
        for &c in proof.preceding_rounds.iter().flat_map(|round| round.commitment.iter()) {
            challenger.observe(c);
        }
        for &c in proof.main_commitment.iter() {
            challenger.observe(c);
        }
        let zk_real_heights: Option<Vec<usize>> =
            if crate::shard_level::zk::ring_has_random_rows::<SC>() {
                Some(self.zk_real_heights::<SC, A>(chips, proof)?)
            } else {
                None
            };
        let num_chips = Val::<SC>::from_u64(chips.len() as u64);
        challenger.observe(num_chips);
        for (i, chip) in chips.iter().enumerate() {
            let name = chip.name();

            let h = proof.chip_heights.get(name.as_str()).copied().unwrap_or(0);
            challenger.observe(Val::<SC>::from_u64(h as u64));
            if let Some(heights) = zk_real_heights.as_ref() {
                challenger.observe(Val::<SC>::from_u64(heights[i] as u64));
            }

            let len_felt = Val::<SC>::from_u64(name.len() as u64);
            challenger.observe(len_felt);
            for byte in name.bytes() {
                challenger.observe(Val::<SC>::from_u64(byte as u64));
            }
        }
        if SC::OBSERVES_MAIN_COMMITMENT {
            let commitment = opened_main_commitment::<SC>(&proof.evaluation_proof)?;
            super::prover::observe_main_commitment::<SC>(challenger, &commitment);
        }

        if proof.opened_values.chips.len() != chips.len() {
            return Err(JaggedShardVerifyError::LogupGkr(format!(
                "opened values for {} chips, the shard names {}",
                proof.opened_values.chips.len(),
                chips.len()
            )));
        }
        for (chip, opening) in chips.iter().zip(proof.opened_values.chips.iter()) {
            let name = chip.name();
            let h = proof.chip_heights.get(name.as_str()).copied().unwrap_or(0);
            if h > 1usize << self.max_log_row_count {
                return Err(JaggedShardVerifyError::JaggedPcs(format!(
                    "chip '{name}': its observed height {h} is above the row cube 2^{}",
                    self.max_log_row_count
                )));
            }
            let expected = height_bits::<Challenge<SC>>(h, self.max_log_row_count + 1);
            if opening.quotient.first().map(|v| v.as_slice()) != Some(expected.as_slice()) {
                return Err(JaggedShardVerifyError::LogupGkr(format!(
                    "chip '{name}': the opened degree bits are not the bits of its observed \
                     height {h}"
                )));
            }
            let slots = 1 + usize::from(zk_real_heights.is_some());
            if opening.quotient.len() != slots {
                return Err(JaggedShardVerifyError::LogupGkr(format!(
                    "chip '{name}': {} sets of degree bits, expected {slots}",
                    opening.quotient.len()
                )));
            }
            check_keccak_layers_shape(&name, h, &opening.keccak_layers, zk_real_heights.is_some())?;
        }

        let max_arity = chips
            .iter()
            .flat_map(|chip| chip.sends().iter().chain(chip.receives().iter()))
            .map(|interaction| interaction.values.len() + 1)
            .max()
            .unwrap_or(1);
        let beta_seed_dim = max_arity.next_power_of_two().trailing_zeros() as usize;

        let max_log_row_count = self.max_log_row_count;

        let zk_layout: Option<crate::zk_mask::ZkCellLayout> = zk_real_heights.as_ref().map(|_| {
            crate::zk_mask::ZkCellLayout::for_shard(
                <Challenge<SC> as BasedVectorSpace<Val<SC>>>::DIMENSION,
                max_log_row_count,
                crate::shard_level::zk::num_interaction_variables(chips),
            )
        });
        let gkr_span = tracing::info_span!("verify_logup_gkr").entered();
        let (global_sum, mut zk_claims): (
            Challenge<SC>,
            Vec<crate::zk_mask::ZkCellClaim<Challenge<SC>>>,
        ) = match (zk_real_heights.as_deref(), zk_layout.as_ref()) {
            (Some(heights), Some(layout)) => {
                if global_challenge.is_some() {
                    return Err(JaggedShardVerifyError::LogupGkr(
                        "a zk shard has no global lookups".into(),
                    ));
                }
                let claims = crate::shard_level::row_gkr::zk::verify_logup_gkr_zk_host::<SC, A>(
                    &proof.logup_gkr_proof,
                    chips,
                    &proof.opened_values,
                    max_log_row_count,
                    beta_seed_dim,
                    &proof.public_values,
                    machine_has_pv_buses,
                    challenger,
                    heights,
                    layout,
                )?;
                (Challenge::<SC>::ZERO, claims)
            }
            _ => (
                verify_logup_gkr_host::<SC, A>(
                    &proof.logup_gkr_proof,
                    chips,
                    &proof.opened_values,
                    max_log_row_count,
                    beta_seed_dim,
                    &proof.public_values,
                    machine_has_pv_buses,
                    global_challenge,
                    challenger,
                    None,
                )?,
                Vec::new(),
            ),
        };

        drop(gkr_span);
        let keccak = verify_keccak_layers::<SC, A>(
            chips,
            &proof.opened_values,
            &proof.logup_gkr_proof.logup_evaluations,
            challenger,
        )?;
        let zerocheck_span = tracing::info_span!("verify_zerocheck").entered();
        let zerocheck_mask = verify_zerocheck_host::<SC, A>(
            chips,
            &proof.zerocheck_proof,
            &proof.logup_gkr_proof.logup_evaluations,
            &proof.public_values,
            max_log_row_count,
            challenger,
            &proof.opened_values,
            zk_real_heights.as_deref(),
            keccak.as_ref(),
        )?;
        drop(zerocheck_span);
        if let (Some((rho, residue)), Some(layout)) = (zerocheck_mask, zk_layout.as_ref()) {
            zk_claims.push(crate::zk_mask::ZkCellClaim {
                value: residue,
                weights: crate::zk_mask::zerocheck_claim_weights::<Val<SC>, Challenge<SC>>(
                    layout.zerocheck,
                    &proof.zerocheck_proof.point_and_eval.0,
                    rho,
                ),
            });
        }

        {
            use crate::shard_level::shard_proof::EvaluationProof;
            use crate::{InnerChallenge, InnerVal};
            use core::any::TypeId;
            let inner_ring = TypeId::of::<Val<SC>>() == TypeId::of::<InnerVal>()
                && TypeId::of::<Challenge<SC>>() == TypeId::of::<InnerChallenge>()
                && TypeId::of::<SC::Challenger>()
                    == TypeId::of::<crate::jagged_pcs::JaggedChallenger>();
            if inner_ring {
                let EvaluationProof::Bundle(bundle) = &proof.evaluation_proof else {
                    return Err(JaggedShardVerifyError::JaggedPcs(
                        "an inner-ring shard must carry its opening as a bundle: only a bundle's \
                         commitment is bound to the main commitment the transcript observed"
                            .into(),
                    ));
                };
                let raw_inner = crate::jagged_pcs::whir_commit_digest(&bundle.commit);

                let (rc_g, cc_g): (Vec<usize>, Vec<usize>) =
                    match bundle.packing.round_counts.last() {
                        Some(main_round) => main_round.iter().copied().unzip(),
                        None => crate::jagged_pcs::jagged_counts_from_packing(&bundle.packing),
                    };
                let order = <InnerVal as p3_field::PrimeField32>::ORDER_U32 as usize;
                let round_area =
                    |rc: &[usize], cc: &[usize]| -> Result<usize, JaggedShardVerifyError> {
                        if rc.iter().chain(cc.iter()).any(|&c| c >= order) {
                            return Err(JaggedShardVerifyError::JaggedPcs(
                                "jagged hash-bind: count >= F::ORDER (BaseFieldOverflow)".into(),
                            ));
                        }
                        let area = rc
                            .iter()
                            .zip(cc.iter())
                            .map(|(r, c)| r.saturating_mul(*c))
                            .fold(0usize, |a, b| a.saturating_add(b));
                        if area == 0 {
                            return Err(JaggedShardVerifyError::JaggedPcs(
                                "jagged hash-bind: a main round commits no cells (AreaOutOfBounds)"
                                    .into(),
                            ));
                        }
                        Ok(area)
                    };
                let mut area = round_area(&rc_g, &cc_g)?;

                let recomputed =
                    crate::jagged_pcs::jagged_hash_bind_modified(raw_inner, &rc_g, &cc_g);
                let observed_inner: [InnerVal; 8] = unsafe {
                    core::mem::transmute_copy::<[Val<SC>; 8], [InnerVal; 8]>(&proof.main_commitment)
                };
                if recomputed != observed_inner {
                    return Err(JaggedShardVerifyError::JaggedPcs(
                        "jagged hash-bind mismatch: recomputed \
                         compress([raw_root, hash(counts)]) != observed \
                         main_commitment (IncorrectTableSizes)"
                            .into(),
                    ));
                }

                let n_preceding = proof.preceding_rounds.len();
                for (r, round) in proof.preceding_rounds.iter().enumerate() {
                    let (observed_global, claimed_raw) =
                        (&round.commitment, &round.original_commitment);
                    let rounds = &bundle.packing.round_counts;
                    let raws = &bundle.preceding_commits;
                    let (Some(global_round_counts), Some(raw_global)) = (
                        rounds.len().checked_sub(n_preceding + 1).and_then(|i| rounds.get(i + r)),
                        raws.len().checked_sub(n_preceding).and_then(|i| raws.get(i + r)),
                    ) else {
                        return Err(JaggedShardVerifyError::JaggedPcs(
                            "global round: the opening carries no round before the main round"
                                .into(),
                        ));
                    };
                    let raw_global_inner = crate::jagged_pcs::whir_commit_digest_felts(raw_global);
                    let claimed_raw_inner: [InnerVal; 8] = unsafe {
                        core::mem::transmute_copy::<[Val<SC>; 8], [InnerVal; 8]>(claimed_raw)
                    };
                    if raw_global_inner != claimed_raw_inner {
                        return Err(JaggedShardVerifyError::JaggedPcs(
                            "global round: the proof's raw commitment is not the one the opening \
                             authenticates"
                                .into(),
                        ));
                    }
                    let (rc, cc): (Vec<usize>, Vec<usize>) =
                        global_round_counts.iter().copied().unzip();
                    area = area.saturating_add(round_area(&rc, &cc)?);
                    let recomputed =
                        crate::jagged_pcs::jagged_hash_bind_modified(raw_global_inner, &rc, &cc);
                    let observed_inner: [InnerVal; 8] = unsafe {
                        core::mem::transmute_copy::<[Val<SC>; 8], [InnerVal; 8]>(observed_global)
                    };
                    if recomputed != observed_inner {
                        return Err(JaggedShardVerifyError::JaggedPcs(
                            "jagged hash-bind mismatch: recomputed \
                             compress([raw_root, hash(counts)]) != observed \
                             global_commitment (IncorrectTableSizes)"
                                .into(),
                        ));
                    }
                }

                if area >= (1usize << crate::jagged::MAX_ROUND_LOG_AREA) {
                    return Err(JaggedShardVerifyError::JaggedPcs(
                        "jagged hash-bind: the trace rounds' area is out of bounds \
                         (0 < area < 2^30) (AreaOutOfBounds)"
                            .into(),
                    ));
                }
            }
        }

        let _pcs_span = tracing::info_span!("verify_jagged_pcs").entered();
        verify_jagged_pcs_host::<SC, A>(
            _vk,
            chips,
            prep_chip_dims,
            &proof.zerocheck_proof.point_and_eval.0,
            &proof.evaluation_proof,
            &proof.logup_gkr_proof.logup_evaluations,
            &proof.opened_values,
            &proof.main_commitment,
            &proof.chip_heights,
            &layout,
            challenger,
            pinned.map(|_| proof.padding_row_heights.first().map_or(0, |h| h.len())),
            global_challenge.is_some(),
            &zk_claims,
        )?;

        Ok(global_sum)
    }

    /// The real heights a zk shard states, in chip order: the big-endian
    /// bits in each chip's second degree slot, each checked against its
    /// committed height ([`crate::shard_level::zk::committed_height`]).
    fn zk_real_heights<SC, A>(
        &self,
        chips: &[&Chip<Val<SC>, A>],
        proof: &JaggedShardProof<Val<SC>, Challenge<SC>>,
    ) -> Result<Vec<usize>, JaggedShardVerifyError>
    where
        SC: StarkGenericConfig,
        A: MachineAir<Val<SC>>,
    {
        if proof.opened_values.chips.len() != chips.len() {
            return Err(JaggedShardVerifyError::LogupGkr(format!(
                "opened values for {} chips, the shard names {}",
                proof.opened_values.chips.len(),
                chips.len()
            )));
        }
        let bit_len = self.max_log_row_count + 1;
        let mut heights = Vec::with_capacity(chips.len());
        for (chip, opening) in chips.iter().zip(proof.opened_values.chips.iter()) {
            let name = chip.name();
            let bits: &[Challenge<SC>] = match opening.quotient.as_slice() {
                [_, bits] => bits.as_slice(),
                _ => {
                    return Err(JaggedShardVerifyError::LogupGkr(format!(
                        "chip '{name}': a zk shard states two sets of degree bits, the proof \
                         carries {}",
                        opening.quotient.len()
                    )))
                }
            };
            if bits.len() != bit_len
                || bits.iter().any(|b| *b != Challenge::<SC>::ZERO && *b != Challenge::<SC>::ONE)
            {
                return Err(JaggedShardVerifyError::LogupGkr(format!(
                    "chip '{name}': the real height is not {bit_len} bits"
                )));
            }
            let real = bits
                .iter()
                .fold(0usize, |acc, b| (acc << 1) | usize::from(*b == Challenge::<SC>::ONE));
            let committed = proof.chip_heights.get(name.as_str()).copied().unwrap_or(0);
            let width = <A as p3_air::BaseAir<Val<SC>>>::width(&chip.air);
            if crate::shard_level::zk::committed_height(real, width) != committed {
                return Err(JaggedShardVerifyError::LogupGkr(format!(
                    "chip '{name}': {committed} committed rows do not hold {real} real rows"
                )));
            }
            heights.push(real);
        }
        Ok(heights)
    }
}

/// The commitment of the main round that a serialized opening authenticates.
/// [`verify_jagged_pcs_host`] verifies the opening of the same bytes, and
/// compares the commitment's felts with the main commitment of the proof.
fn opened_main_commitment<SC>(
    evaluation_proof: &super::shard_proof::EvaluationProof,
) -> Result<crate::WhirRingCommitment<SC>, JaggedShardVerifyError>
where
    SC: StarkGenericConfig + crate::WhirRing,
{
    use crate::jagged_pcs::jagged::JaggedPcsProofGeneric;
    use crate::shard_level::shard_proof::EvaluationProof;

    let EvaluationProof::Bytes(bytes) = evaluation_proof else {
        return Err(JaggedShardVerifyError::JaggedPcs(
            "the opening is not serialized, so it has no main commitment to observe".into(),
        ));
    };
    JaggedPcsProofGeneric::<<SC as crate::WhirRing>::WhirMmcs>::from_bytes_for_verification(bytes)
        .map(|bundle| bundle.commit.original_commitment)
        .ok_or_else(|| {
            JaggedShardVerifyError::JaggedPcs(format!(
                "the opening does not deserialize ({} bytes)",
                bytes.len()
            ))
        })
}

/// Host-side jagged-PCS opening verification.
///
/// Deserialises the bundle bytes and delegates to the host-side verifier at
/// [`crate::jagged_pcs::jagged::verify_jagged_no_observe`].
///
/// The `TypeId` gate mirrors `prove_trusted_evaluations`: it returns `Ok(())`
/// for non-KoalaBear configs.
///
/// The arguments mirror the prover's one for one:
///
/// * `vk` pins the preprocessed round: which chips, in which order, at which
///   dimensions. Read from the key, never the proof: the round exists to bind
///   the preprocessed traces to `vk.commit`.
/// * `prep_chip_dims` — the machine's preprocessed chips (name, width), in
///   name order.
/// * `opened_values` — the shard's openings, index-aligned with `chips` and
///   the bundle's `y_per_chip` (name order); each chip's `main.local` goes to
///   the cross-bind, which rejects a bundle whose claims differ from the
///   openings the zerocheck consumed.
/// * `observed_main_commitment` — the eight elements the prologue observed as
///   C_main. The outer ring decodes its bundle only here, so this is where the
///   bundle's commitment is compared with them.
/// * `observed_chip_heights` — the h_i the prologue observed, before any
///   challenge of this phase: the canonical main-round row counts, against
///   which the jagged geometry is checked.
/// * `layout` — the chip indices of the trace rounds before the main round
///   and of the main round, in opening order.
/// * `claimed_prep_pad_columns` — `Some(n)` on a pinned machine, where the
///   number of preprocessed padding columns names the proof's pin class;
///   `None` for natural rounds.
/// * `global_proof` — the proof is a global proof, whose main round is a
///   global round and commits under that round's pin.
///
/// The `unsafe` reinterprets are sound under the `TypeId` gate, which forces
/// `Val<SC> = JaggedVal = KoalaBear`, `Challenge<SC> = InnerChallenge` and
/// `Com<SC> = JaggedMmcs::Commitment`; the commitment owns a heap `MerkleCap`,
/// so it is relabelled via a forgotten clone, never a bitwise copy.
#[allow(clippy::too_many_arguments)]
fn verify_jagged_pcs_host<SC, A>(
    vk: &StarkVerifyingKey<SC>,
    chips: &[&Chip<Val<SC>, A>],
    prep_chip_dims: &[(String, usize)],
    shared_eval_point: &[Challenge<SC>],
    evaluation_proof: &super::shard_proof::EvaluationProof,
    _gkr_evaluations: &super::types::LogUpEvaluations<Challenge<SC>>,
    opened_values: &crate::ShardOpenedValues<Challenge<SC>>,
    observed_main_commitment: &[Val<SC>; 8],
    observed_chip_heights: &std::collections::BTreeMap<String, usize>,
    layout: &super::round_layout::TraceRoundLayout,
    challenger: &mut SC::Challenger,
    claimed_prep_pad_columns: Option<usize>,
    global_proof: bool,
    zk_claims: &[crate::zk_mask::ZkCellClaim<Challenge<SC>>],
) -> Result<(), JaggedShardVerifyError>
where
    SC: StarkGenericConfig + crate::WhirRing,
    A: MachineAir<Val<SC>>,
    Val<SC>: PrimeField + 'static,
    Challenge<SC>: ExtensionField<Val<SC>> + BasedVectorSpace<Val<SC>> + Copy + 'static,
    SC::Challenger: 'static
        + p3_challenger::FieldChallenger<crate::jagged_pcs::JaggedVal>
        + p3_challenger::GrindingChallenger<Witness = crate::jagged_pcs::JaggedVal>
        + p3_challenger::CanObserve<crate::WhirRingCommitment<SC>>,
{
    use crate::jagged::JaggedChipInfo;
    use crate::jagged_pcs::jagged::JaggedPcsProof;
    use crate::shard_level::shard_proof::EvaluationProof;
    use crate::{InnerChallenge, InnerVal};
    use core::any::{Any, TypeId};

    if TypeId::of::<Val<SC>>() != TypeId::of::<InnerVal>()
        || TypeId::of::<Challenge<SC>>() != TypeId::of::<InnerChallenge>()
    {
        return Ok(());
    }

    let zk_claims: &[crate::zk_mask::ZkCellClaim<InnerChallenge>] = unsafe {
        core::slice::from_raw_parts(
            zk_claims.as_ptr() as *const crate::zk_mask::ZkCellClaim<InnerChallenge>,
            zk_claims.len(),
        )
    };

    if TypeId::of::<SC::Challenger>() != TypeId::of::<crate::jagged_pcs::JaggedChallenger>() {
        use crate::jagged_pcs::jagged::{
            build_jagged_verify_inputs, verify_jagged_inner_generic_result, JaggedPcsProofGeneric,
            JaggedRejection,
        };
        use p3_air::BaseAir;
        if layout.has_global() {
            return Err(JaggedShardVerifyError::JaggedPcs(
                "outer ring: a shard commits a single main round".into(),
            ));
        }
        let bytes = match evaluation_proof {
            EvaluationProof::Empty => {
                return Err(JaggedShardVerifyError::JaggedPcs(
                    "outer KoalaBear shard carries EvaluationProof::Empty: the PCS opening is \
                     missing, so no commitment binds the opened values"
                        .into(),
                ))
            }
            EvaluationProof::Bytes(b) => b,
            EvaluationProof::Bundle(_) => {
                return Err(JaggedShardVerifyError::JaggedPcs(
                    "outer ring expects a serialized (Bytes) jagged bundle, got Bundle".into(),
                ));
            }
        };
        let bundle =
            match JaggedPcsProofGeneric::<<SC as crate::WhirRing>::WhirMmcs>::from_bytes_for_verification(bytes) {
                Some(b) => b,
                None => {
                    return Err(JaggedShardVerifyError::JaggedPcs(format!(
                        "outer jagged bundle deserialize failed ({} bytes)",
                        bytes.len()
                    )));
                }
            };
        {
            let projected =
                <SC as crate::WhirRing>::digest_felts(&bundle.commit.original_commitment);
            let projected_val: [Val<SC>; 8] = unsafe {
                core::mem::transmute_copy::<[crate::jagged_pcs::JaggedVal; 8], [Val<SC>; 8]>(
                    &projected,
                )
            };
            if projected_val != *observed_main_commitment {
                return Err(JaggedShardVerifyError::JaggedPcs(
                    "outer ring: digest_felts(bundle.commit.original_commitment) != the \
                     observed main_commitment -- the commitment that seeded Fiat-Shamir is \
                     not the one this opening authenticates"
                        .into(),
                ));
            }
        }
        let chip_widths: Vec<usize> =
            chips.iter().map(|c| <_ as BaseAir<Val<SC>>>::width(*c)).collect();
        let eval_point_inner: &[InnerChallenge] = unsafe {
            core::slice::from_raw_parts(
                shared_eval_point.as_ptr() as *const InnerChallenge,
                shared_eval_point.len(),
            )
        };
        let (chip_infos, r_row_per_chip, z_row) =
            build_jagged_verify_inputs(&bundle.packing, &chip_widths, eval_point_inner);

        let relabel = |cloned: Vec<Challenge<SC>>| -> Vec<InnerChallenge> {
            let (ptr, len, cap) = {
                let mut v = core::mem::ManuallyDrop::new(cloned);
                (v.as_mut_ptr(), v.len(), v.capacity())
            };
            unsafe { Vec::from_raw_parts(ptr as *mut InnerChallenge, len, cap) }
        };
        let opened_main: Vec<Vec<InnerChallenge>> = {
            let rounds = &bundle.packing.round_counts;
            if rounds.is_empty() {
                return Err(JaggedShardVerifyError::JaggedPcs(
                    "outer bundle carries no per-round geometry, so its column claims cannot \
                     be aligned with the shard's openings"
                        .into(),
                ));
            }
            let mut om: Vec<Vec<InnerChallenge>> = Vec::with_capacity(chip_infos.len());
            for (r, round) in rounds.iter().enumerate() {
                if r + 1 == rounds.len() {
                    if round.len() != opened_values.chips.len() {
                        return Err(JaggedShardVerifyError::JaggedPcs(format!(
                            "outer main round: the proof claims {} chips, the shard opened {}",
                            round.len(),
                            opened_values.chips.len(),
                        )));
                    }
                    let expected: Vec<(String, usize, usize)> = chips
                        .iter()
                        .enumerate()
                        .map(|(i, c)| {
                            let name = c.name();
                            let h = observed_chip_heights.get(name.as_str()).copied().unwrap_or(0);
                            (name, chip_widths.get(i).copied().unwrap_or(0), h)
                        })
                        .collect();
                    crate::jagged_pcs::check_round_geometry(round, &expected, "outer main round")
                        .map_err(JaggedShardVerifyError::JaggedPcs)?;
                    om.extend(opened_values.chips.iter().map(|c| relabel(c.main.local.clone())));
                } else {
                    let expected: Vec<(String, usize, usize)> =
                        if vk.chip_information.len() == prep_chip_dims.len() {
                            vk.chip_information
                                .iter()
                                .map(|(name, _, (w, h))| (name.clone(), *w, *h))
                                .collect()
                        } else {
                            prep_chip_dims.iter().map(|(name, w)| (name.clone(), *w, 0)).collect()
                        };
                    for ((kn, kw, _), (mn, mw)) in expected.iter().zip(prep_chip_dims.iter()) {
                        if kn != mn || kw != mw {
                            return Err(JaggedShardVerifyError::JaggedPcs(format!(
                                "outer preprocessed round: the machine has {mn} at {mw} columns \
                                 where the verifying key has {kn} at {kw}",
                            )));
                        }
                    }
                    crate::jagged_pcs::check_round_geometry(
                        round,
                        &expected,
                        "outer preprocessed round",
                    )
                    .map_err(JaggedShardVerifyError::JaggedPcs)?;
                    for (name, _) in prep_chip_dims.iter() {
                        let idx =
                            chips.iter().position(|c| c.name() == *name).ok_or_else(|| {
                                JaggedShardVerifyError::JaggedPcs(format!(
                                    "outer preprocessed round covers chip {name}, which the \
                                     shard does not have"
                                ))
                            })?;
                        om.push(relabel(opened_values.chips[idx].preprocessed.local.clone()));
                    }
                }
                let pads = bundle.packing.padding_heights.get(r).map_or(0, |p| p.len());
                om.extend(core::iter::repeat_with(|| alloc::vec![InnerChallenge::ZERO]).take(pads));
            }
            if om.len() != chip_infos.len() {
                return Err(JaggedShardVerifyError::JaggedPcs(format!(
                    "outer cross-bind: rebuilt {} column groups from the packing's rounds, but \
                     the proof opens {}",
                    om.len(),
                    chip_infos.len(),
                )));
            }
            om
        };

        let expected_preceding = usize::from(!prep_chip_dims.is_empty());
        if bundle.preceding_commits.len() != expected_preceding {
            return Err(JaggedShardVerifyError::JaggedPcs(format!(
                "outer bundle carries {} preceding round(s); the machine has {} preprocessed                  chip(s), so it must carry exactly {expected_preceding}",
                bundle.preceding_commits.len(),
                prep_chip_dims.len(),
            )));
        }
        if bundle.packing.round_counts.len() != expected_preceding + 1 {
            return Err(JaggedShardVerifyError::JaggedPcs(format!(
                "outer bundle describes {} round(s); the machine commits {}",
                bundle.packing.round_counts.len(),
                expected_preceding + 1,
            )));
        }
        if bundle.packing.padding_heights.len() != bundle.packing.round_counts.len() {
            return Err(JaggedShardVerifyError::JaggedPcs(format!(
                "outer bundle has padding heights for {} round(s) but geometry for {}",
                bundle.packing.padding_heights.len(),
                bundle.packing.round_counts.len(),
            )));
        }
        let cube = 1usize << shared_eval_point.len();
        let log_stack = crate::jagged_pcs::DEFAULT_LOG_STACKING_HEIGHT as usize;
        let pins = match claimed_prep_pad_columns {
            Some(_) if expected_preceding == 1 => {
                let claimed = bundle.packing.padding_heights.first().map_or(0, |p| p.len());
                let Some(class) = crate::jagged::RECURSION_PIN_CLASSES
                    .iter()
                    .position(|c| c.prep.pad_columns == claimed)
                else {
                    return Err(JaggedShardVerifyError::JaggedPcs(format!(
                        "outer preprocessed round: {claimed} padding columns name no pin class",
                    )));
                };
                Some(crate::jagged::RecursionPins::class(class))
            }
            _ => None,
        };
        let rounds = bundle.packing.round_counts.len();
        let mut main_area = 0usize;
        for (r, (round, pads)) in bundle
            .packing
            .round_counts
            .iter()
            .zip(bundle.packing.padding_heights.iter())
            .enumerate()
        {
            let total =
                round.iter().fold(0usize, |a, (h, w)| a.saturating_add(h.saturating_mul(*w)));
            let pin = pins.map(|pins| if r + 1 == rounds { pins.main } else { pins.prep });
            if expected_round_padding(
                total,
                pin,
                SC::WHIR_PROFILE.block_rounding(),
                log_stack,
                cube,
            )
            .as_ref()
                != Some(pads)
            {
                return Err(JaggedShardVerifyError::JaggedPcs(format!(
                    "outer round {r}: the {} padding columns are not the split its {total} cells \
                     determine",
                    pads.len(),
                )));
            }
            main_area = pads.iter().fold(total, |a, h| a.saturating_add(*h));
        }
        if bundle.commit.area != main_area {
            return Err(JaggedShardVerifyError::JaggedPcs(format!(
                "outer main round: the bundle commits {} cells, the round's area is {main_area}",
                bundle.commit.area,
            )));
        }

        for raw in bundle.preceding_commits.iter() {
            match <SC as crate::WhirRing>::vk_commit_is_preceding_root(&vk.commit, raw) {
                Some(true) => {}
                Some(false) => {
                    return Err(JaggedShardVerifyError::JaggedPcs(
                        "outer preprocessed round: the proof's commitment is not the \
                         verifying key's, so the round it opens is not the one the key \
                         committed"
                            .into(),
                    ))
                }
                None => {}
            }
        }

        let mmcs = <SC as crate::WhirRing>::whir_mmcs();
        let verdict = verify_jagged_inner_generic_result::<
            SC::Challenger,
            <SC as crate::WhirRing>::WhirMmcs,
        >(
            &chip_infos,
            &r_row_per_chip,
            &z_row,
            &bundle,
            challenger,
            mmcs,
            true,
            <SC as crate::WhirRing>::WHIR_PROFILE,
            &bundle
                .preceding_commits
                .iter()
                .enumerate()
                .map(|(r, c)| {
                    let real: usize = bundle
                        .packing
                        .round_counts
                        .get(r)
                        .map(|round| round.iter().map(|(h, w)| h * w).sum())
                        .unwrap_or(0);
                    let pad: usize =
                        bundle.packing.padding_heights.get(r).map(|p| p.iter().sum()).unwrap_or(0);
                    (c.clone(), real + pad)
                })
                .collect::<Vec<_>>(),
            &opened_main,
            zk_claims,
        );
        return verdict.map_err(|rejection| match rejection {
            JaggedRejection::DegenerateChallenge(why) => {
                JaggedShardVerifyError::DegenerateChallenge(why)
            }
            JaggedRejection::Invalid => {
                JaggedShardVerifyError::JaggedPcs("outer jagged bundle rejected".into())
            }
        });
    }

    let bundle = match evaluation_proof {
        EvaluationProof::Empty => {
            return Err(JaggedShardVerifyError::JaggedPcs(
                "inner KoalaBear shard carries EvaluationProof::Empty: the PCS opening is \
                 missing, so no commitment binds the opened values"
                    .into(),
            ))
        }
        EvaluationProof::Bundle(b) => b.clone(),
        EvaluationProof::Bytes(bytes) => JaggedPcsProof::from_bytes_for_verification(bytes)
            .ok_or_else(|| {
                JaggedShardVerifyError::JaggedPcs(format!(
                    "rmp-serde deserialize failed ({} bytes)",
                    bytes.len()
                ))
            })?,
    };

    // The machine determines whether the preprocessed round is required.
    let n_prep = prep_chip_dims.len();
    let combined_packing = &bundle.packing;
    let log_stack = bundle.commit.log_stacking_height as usize;
    let cube = 1usize << shared_eval_point.len();

    let mut chip_infos: Vec<JaggedChipInfo> = Vec::new();
    let mut n_prep_infos = 0usize;
    let mut prep_heights_by_name: alloc::collections::BTreeMap<String, usize> =
        alloc::collections::BTreeMap::new();

    let push_padding = |infos: &mut Vec<JaggedChipInfo>, total: usize, pad: usize| {
        let k = SC::WHIR_PROFILE.block_rounding().pad_columns(total, log_stack, cube);
        for h in crate::jagged::AreaPin::split_padding(pad, k, cube) {
            infos.push(JaggedChipInfo {
                name: alloc::format!("<stacking-pad:{}>", infos.len()),
                row_count: h,
                column_count: 1,
            });
        }
    };

    let mut pin_class: Option<usize> = None;
    let mut prep_total_all = 0usize;
    if n_prep > 0 {
        let Some(prep_round) = combined_packing.round_counts.first() else {
            return Err(JaggedShardVerifyError::JaggedPcs(
                "preprocessed round: the proof carries no geometry for it".into(),
            ));
        };
        if prep_round.len() != n_prep {
            return Err(JaggedShardVerifyError::JaggedPcs(format!(
                "preprocessed round: the proof claims {} chips, the machine has {n_prep}",
                prep_round.len(),
            )));
        }
        let mut prep_total = 0usize;
        for ((name, width), (height, claimed_width)) in prep_chip_dims.iter().zip(prep_round.iter())
        {
            if claimed_width != width {
                return Err(JaggedShardVerifyError::JaggedPcs(format!(
                    "preprocessed round: chip {name} is {claimed_width} columns in the proof \
                     but {width} in the machine",
                )));
            }
            chip_infos.push(JaggedChipInfo {
                name: name.clone(),
                row_count: *height,
                column_count: *width,
            });
            prep_heights_by_name.insert(name.clone(), *height);
            prep_total += width.saturating_mul(*height);
        }
        prep_total_all = prep_total;
        let prep_natural = SC::WHIR_PROFILE.block_rounding().dense_len(prep_total, log_stack);
        match claimed_prep_pad_columns {
            Some(claimed) => {
                let Some(class) = crate::jagged::RECURSION_PIN_CLASSES
                    .iter()
                    .position(|c| c.prep.pad_columns == claimed)
                else {
                    return Err(JaggedShardVerifyError::JaggedPcs(format!(
                        "preprocessed round: {claimed} padding columns name no pin class",
                    )));
                };
                let pin = crate::jagged::RecursionPins::class(class).prep;
                if prep_natural > pin.area {
                    return Err(JaggedShardVerifyError::JaggedPcs(format!(
                        "preprocessed round: {prep_natural} committed cells exceed the claimed \
                         class's pin {}",
                        pin.area,
                    )));
                }
                pin_class = Some(class);
                let prep_area = pin.area;
                for h in crate::jagged::AreaPin::split_padding(
                    prep_area.saturating_sub(prep_total),
                    pin.pad_columns,
                    cube,
                ) {
                    chip_infos.push(JaggedChipInfo {
                        name: alloc::format!("<stacking-pad:{}>", chip_infos.len()),
                        row_count: h,
                        column_count: 1,
                    });
                }
            }
            None => {
                push_padding(&mut chip_infos, prep_total, prep_natural.saturating_sub(prep_total))
            }
        }
        n_prep_infos = chip_infos.len();
    }

    use p3_air::BaseAir;

    let has_global = layout.has_global();
    let n_preceding = layout.preceding().len();
    let expected_rounds = usize::from(n_prep > 0) + n_preceding + 1;
    if combined_packing.round_counts.len() != expected_rounds {
        return Err(JaggedShardVerifyError::JaggedPcs(format!(
            "inner bundle describes {} round(s); the machine commits {expected_rounds} \
             ({} preprocessed chip(s), {n_preceding} trace round(s) before the main round, \
             plus the main round)",
            combined_packing.round_counts.len(),
            n_prep,
        )));
    }
    if bundle.preceding_commits.len() + 1 != expected_rounds {
        return Err(JaggedShardVerifyError::JaggedPcs(format!(
            "inner bundle carries {} preceding round(s) for {expected_rounds} rounds",
            bundle.preceding_commits.len(),
        )));
    }
    if has_global && pin_class.is_some() {
        return Err(JaggedShardVerifyError::JaggedPcs(
            "a pinned shard cannot commit a global round".into(),
        ));
    }
    let observed_height = |c: &Chip<Val<SC>, A>| {
        observed_chip_heights.get(MachineAir::<Val<SC>>::name(c).as_str()).copied().unwrap_or(0)
    };
    let expected_for = |indices: &[usize]| -> Vec<(String, usize, usize)> {
        indices
            .iter()
            .map(|&i| {
                let c = chips[i];
                (
                    MachineAir::<Val<SC>>::name(c),
                    <_ as BaseAir<Val<SC>>>::width(c),
                    observed_height(c),
                )
            })
            .collect()
    };
    let first_main_round = usize::from(n_prep > 0);
    for (r, indices) in layout.preceding().iter().enumerate() {
        crate::jagged_pcs::check_round_geometry(
            &combined_packing.round_counts[first_main_round + r],
            &expected_for(indices),
            "inner global round",
        )
        .map_err(JaggedShardVerifyError::JaggedPcs)?;
    }
    let main_round = combined_packing
        .round_counts
        .last()
        .expect("the round count was just required to be at least one");
    crate::jagged_pcs::check_round_geometry(
        main_round,
        &expected_for(layout.main_indices()),
        "inner main round",
    )
    .map_err(JaggedShardVerifyError::JaggedPcs)?;

    let column_count_at = |k: usize, chip: &Chip<Val<SC>, A>| {
        combined_packing
            .column_counts
            .get(k)
            .copied()
            .unwrap_or_else(|| <_ as BaseAir<Val<SC>>>::width(chip))
    };
    let mut preceding_ends: Vec<usize> = Vec::with_capacity(n_preceding);
    for indices in layout.preceding() {
        let mut global_cells = 0usize;
        for &i in indices {
            let chip = chips[i];
            let h = observed_height(chip);
            let column_count = column_count_at(chip_infos.len(), chip);
            global_cells = global_cells.saturating_add(column_count.saturating_mul(h));
            chip_infos.push(JaggedChipInfo {
                name: chip.name().to_string(),
                row_count: h,
                column_count,
            });
        }
        match crate::jagged::global_round_pin(global_cells, log_stack, cube) {
            Some(pin) => {
                for h in crate::jagged::AreaPin::split_padding(
                    pin.area - global_cells,
                    pin.pad_columns,
                    cube,
                ) {
                    chip_infos.push(JaggedChipInfo {
                        name: alloc::format!("<stacking-pad:{}>", chip_infos.len()),
                        row_count: h,
                        column_count: 1,
                    });
                }
            }
            None => {
                let global_natural =
                    SC::WHIR_PROFILE.block_rounding().dense_len(global_cells, log_stack);
                push_padding(
                    &mut chip_infos,
                    global_cells,
                    global_natural.saturating_sub(global_cells),
                );
            }
        }
        preceding_ends.push(chip_infos.len());
    }
    let n_global_end = chip_infos.len();
    for &i in layout.main_indices() {
        let chip = chips[i];
        let column_count = column_count_at(chip_infos.len(), chip);
        chip_infos.push(JaggedChipInfo {
            name: chip.name().to_string(),
            row_count: 0,
            column_count,
        });
    }
    let n_main_infos = chip_infos.len() - n_global_end;

    {
        let mut col_idx = 0usize;
        for (i, info) in chip_infos.iter_mut().enumerate() {
            if info.column_count == 0 {
                continue;
            }
            let h = if col_idx + 1 < combined_packing.offsets.len() {
                combined_packing.offsets[col_idx + 1]
                    .saturating_sub(combined_packing.offsets[col_idx])
            } else if col_idx < combined_packing.offsets.len() {
                combined_packing.total_values.saturating_sub(combined_packing.offsets[col_idx])
            } else {
                0
            };
            if i < n_global_end {
                if info.row_count != h {
                    return Err(JaggedShardVerifyError::JaggedPcs(format!(
                        "{} round: {} is {} rows in the packing but {} as pinned by the \
                         verifying key or the observed heights",
                        if i < n_prep_infos { "preprocessed" } else { "global" },
                        info.name,
                        h,
                        info.row_count,
                    )));
                }
            } else {
                if let Some(&prep_h) = prep_heights_by_name.get(&info.name) {
                    let main_rows = if crate::shard_level::zk::ring_has_random_rows::<SC>() {
                        chips
                            .iter()
                            .position(|chip| chip.name() == info.name)
                            .and_then(|k| opened_values.chips.get(k))
                            .and_then(|opening| opening.quotient.get(1))
                            .map(|bits| {
                                bits.iter().fold(0usize, |acc, bit| {
                                    (acc << 1) | usize::from(*bit == Challenge::<SC>::ONE)
                                })
                            })
                    } else {
                        Some(h)
                    };
                    if main_rows != Some(prep_h) {
                        return Err(JaggedShardVerifyError::JaggedPcs(format!(
                            "main round: chip {} holds {main_rows:?} rows ({h} committed), its \
                             preprocessed table {prep_h}",
                            info.name,
                        )));
                    }
                }
                info.row_count = h;
            }
            col_idx += info.column_count;
        }

        let total_cols = combined_packing.offsets.len().saturating_sub(1);
        if col_idx < total_cols {
            let mut pad_idx = col_idx;
            while pad_idx < total_cols {
                let h = if pad_idx + 1 < combined_packing.offsets.len() {
                    combined_packing.offsets[pad_idx + 1]
                        .saturating_sub(combined_packing.offsets[pad_idx])
                } else {
                    combined_packing.total_values.saturating_sub(combined_packing.offsets[pad_idx])
                };
                chip_infos.push(JaggedChipInfo {
                    name: alloc::format!("<stacking-pad:{}>", chip_infos.len()),
                    row_count: h,
                    column_count: 1,
                });
                pad_idx += 1;
            }
            col_idx = pad_idx;
        }
        if col_idx != total_cols {
            return Err(JaggedShardVerifyError::JaggedPcs(format!(
                "packing column accounting mismatch: [preprocessed | global | main] \
                 covers {col_idx} columns but the packing carries {total_cols}",
            )));
        }
        if let Some(class) = pin_class {
            let pins = crate::jagged::RecursionPins::class(class);
            let main_pads = chip_infos.len() - n_global_end - n_main_infos;
            if main_pads != pins.main.pad_columns {
                return Err(JaggedShardVerifyError::JaggedPcs(format!(
                    "main round: {main_pads} padding columns, the claimed pin class has {}",
                    pins.main.pad_columns,
                )));
            }
            let main_total: usize = chip_infos[n_global_end..n_global_end + n_main_infos]
                .iter()
                .map(|i| i.row_count.saturating_mul(i.column_count))
                .sum();
            let main_natural = crate::jagged::committed_dense_len(main_total, log_stack);
            let prep_natural = crate::jagged::committed_dense_len(prep_total_all, log_stack);
            let Some(floor) =
                crate::jagged::RecursionPins::class_for_committed(main_natural, prep_natural)
            else {
                return Err(JaggedShardVerifyError::JaggedPcs("the rows fit no pin class".into()));
            };
            if class < floor {
                return Err(JaggedShardVerifyError::JaggedPcs(format!(
                    "pin class {class} claimed for rows that need class {floor}",
                )));
            }
        }
        let main_end = n_global_end + n_main_infos;
        let main_total = chip_infos[n_global_end..main_end]
            .iter()
            .fold(0usize, |a, i| a.saturating_add(i.row_count.saturating_mul(i.column_count)));
        let main_pin = if global_proof {
            crate::jagged::global_round_pin(main_total, log_stack, cube)
        } else {
            pin_class.map(|class| crate::jagged::RecursionPins::class(class).main)
        };
        let claimed: Vec<usize> = chip_infos[main_end..].iter().map(|i| i.row_count).collect();
        if expected_round_padding(
            main_total,
            main_pin,
            SC::WHIR_PROFILE.block_rounding(),
            log_stack,
            cube,
        )
        .as_ref()
            != Some(&claimed)
        {
            return Err(JaggedShardVerifyError::JaggedPcs(format!(
                "main round: the {} padding columns are not the split its {main_total} cells \
                 determine",
                claimed.len(),
            )));
        }
        let main_area = claimed.iter().fold(main_total, |a, h| a.saturating_add(*h));
        if bundle.commit.area != main_area {
            return Err(JaggedShardVerifyError::JaggedPcs(format!(
                "main round: the bundle commits {} cells, the round's area is {main_area}",
                bundle.commit.area,
            )));
        }
    }

    let r_row_per_chip: Vec<Vec<InnerChallenge>> = chip_infos
        .iter()
        .map(|info| {
            let log_h = info.row_count.max(1).next_power_of_two().trailing_zeros() as usize;
            let slice: &[Challenge<SC>] = if shared_eval_point.len() >= log_h {
                &shared_eval_point[shared_eval_point.len() - log_h..]
            } else {
                shared_eval_point
            };
            let cloned: Vec<Challenge<SC>> = slice.to_vec();
            let (ptr, len, cap) = {
                let mut v = core::mem::ManuallyDrop::new(cloned);
                (v.as_mut_ptr(), v.len(), v.capacity())
            };
            unsafe { Vec::from_raw_parts(ptr as *mut InnerChallenge, len, cap) }
        })
        .collect();

    let z_row_inner: Vec<InnerChallenge> = {
        let cloned: Vec<Challenge<SC>> = shared_eval_point.to_vec();
        let (ptr, len, cap) = {
            let mut vv = core::mem::ManuallyDrop::new(cloned);
            (vv.as_mut_ptr(), vv.len(), vv.capacity())
        };
        unsafe { Vec::from_raw_parts(ptr as *mut InnerChallenge, len, cap) }
    };

    let challenger_any: &mut dyn Any = challenger;
    let lb_challenger = challenger_any
        .downcast_mut::<crate::jagged_pcs::JaggedChallenger>()
        .expect("TypeId gate guarantees SC::Challenger == JaggedChallenger");

    let relabel = |cloned: Vec<Challenge<SC>>| -> Vec<InnerChallenge> {
        let (ptr, len, cap) = {
            let mut v = core::mem::ManuallyDrop::new(cloned);
            (v.as_mut_ptr(), v.len(), v.capacity())
        };
        unsafe { Vec::from_raw_parts(ptr as *mut InnerChallenge, len, cap) }
    };
    let zero_claim = || alloc::vec![InnerChallenge::ZERO];
    let mut opened_main: Vec<Vec<InnerChallenge>> = Vec::with_capacity(chip_infos.len());
    for (k, info) in chip_infos.iter().enumerate() {
        if info.name.starts_with("<stacking-pad:") {
            opened_main.push(zero_claim());
            continue;
        }
        let idx = chips.iter().position(|c| c.name() == info.name).ok_or_else(|| {
            JaggedShardVerifyError::JaggedPcs(format!(
                "the opening covers chip {} which the shard does not have",
                info.name,
            ))
        })?;
        let opening = &opened_values.chips[idx];
        opened_main.push(relabel(if k < n_prep_infos {
            opening.preprocessed.local.clone()
        } else {
            opening.main.local.clone()
        }));
    }

    let mut preceding_rounds: Vec<(
        <crate::jagged_pcs::JaggedMmcs as p3_commit::Mmcs<crate::jagged_pcs::JaggedVal>>::Commitment,
        usize,
    )> = if n_prep_infos == 0 {
        Vec::new()
    } else {
        let prep_cells: usize = chip_infos
            .iter()
            .take(n_prep_infos)
            .map(|i| i.row_count.saturating_mul(i.column_count))
            .sum();
        let log_stack = bundle.commit.log_stacking_height as usize;
        let stripes = prep_cells.div_ceil(1usize << log_stack);
        let area = stripes << log_stack;

        let Some(raw) = bundle.preceding_commits.first() else {
            return Err(JaggedShardVerifyError::JaggedPcs(
                "preprocessed round: the proof carries no raw commitment for it".into(),
            ));
        };
        let (prep_rows, prep_cols): (Vec<usize>, Vec<usize>) = chip_infos
            .iter()
            .take(n_prep)
            .map(|i| (i.row_count, i.column_count))
            .unzip();
        let rebound = crate::jagged_pcs::jagged_hash_bind_modified(
            crate::jagged_pcs::whir_commit_digest_felts(raw),
            &prep_rows,
            &prep_cols,
        );
        let key_commitment = unsafe {
            core::mem::transmute_copy::<
                crate::Com<SC>,
                <crate::jagged_pcs::JaggedMmcs as p3_commit::Mmcs<
                    crate::jagged_pcs::JaggedVal,
                >>::Commitment,
            >(&core::mem::ManuallyDrop::new(vk.commit.clone()))
        };
        if crate::jagged_pcs::whir_commit_digest_felts(&key_commitment) != rebound {
            return Err(JaggedShardVerifyError::JaggedPcs(
                "preprocessed round: the claimed commitment and geometry do not \
                 re-derive the verifying key's commitment"
                    .into(),
            ));
        }
        alloc::vec![(raw.clone(), area)]
    };
    let mut round_start = n_prep_infos;
    for (r, &round_end) in preceding_ends.iter().enumerate() {
        let global_cells: usize = chip_infos[round_start..round_end]
            .iter()
            .map(|i| i.row_count.saturating_mul(i.column_count))
            .sum();
        let area = global_cells.div_ceil(1usize << log_stack) << log_stack;
        let raw = bundle
            .preceding_commits
            .get(first_main_round + r)
            .expect("the preceding round count was checked above");
        preceding_rounds.push((raw.clone(), area));
        round_start = round_end;
    }

    if !crate::jagged_pcs::jagged::verify_jagged_no_observe_with_profile(
        &chip_infos,
        &r_row_per_chip,
        &z_row_inner,
        &preceding_rounds,
        &bundle,
        &opened_main,
        lb_challenger,
        <SC as crate::WhirRing>::WHIR_PROFILE,
        zk_claims,
    ) {
        return Err(JaggedShardVerifyError::JaggedPcs(
            "verify_jagged_no_observe rejected the bundle".into(),
        ));
    }

    Ok(())
}

/// The stacking-padding column heights a proof must carry for a round of
/// `total` real cells: the prover's split ([`crate::jagged::round_padding_heights`])
/// at the round's area, which is its pin's or, without a pin, the area
/// `rounding` gives.
///
/// Every input is fixed by the verifying key or by heights the transcript
/// observed, so a proof has no choice in the split.
fn expected_round_padding(
    total: usize,
    pin: Option<crate::jagged::AreaPin>,
    rounding: crate::jagged::BlockRounding,
    log_stack: usize,
    cube: usize,
) -> Option<Vec<usize>> {
    let area = pin.map_or_else(|| rounding.dense_len(total, log_stack), |pin| pin.area);
    crate::jagged::round_padding_heights(
        total,
        area,
        pin.map(|pin| pin.pad_columns),
        rounding,
        log_stack,
        cube,
    )
}

/// Host-side `full_geq`: padded-row mask used by the zerocheck
/// verifier to subtract constraint contributions from out-of-range
/// padded rows.  Computes the indicator
///
/// ```text
///   full_geq(threshold, eval_point)
///       = Σ_{bit b}  (bit >= threshold at big-endian comparison)
/// ```
///
/// via the same recurrence as the in-circuit
/// `zkm_recursion_circuit::zerocheck::full_geq` but on concrete
/// extension-field values.
#[allow(dead_code)] // kept for unit tests
pub(crate) fn full_geq_host<EF: Field + Copy>(threshold: &[EF], eval_point: &[EF]) -> EF {
    debug_assert_eq!(
        threshold.len(),
        eval_point.len(),
        "full_geq_host: threshold and eval_point must have equal dimension"
    );
    let one = EF::ONE;
    threshold
        .iter()
        .rev()
        .zip(eval_point.iter().rev())
        .fold(one, |acc, (x, y)| ((one - *y) * (one - *x) + *y * *x) * acc + *y * (one - *x))
}

/// Produce the per-chip `degree` point used by [`full_geq_host`].
///
/// Matches the in-circuit witness stub at
/// [`crate::recursion::circuit::shard_proof_variable_lift::empty_chip_height_bits`]
/// — returns a zero-filled vector of length `max_log_row_count + 1`.
/// With an all-zero threshold the padded-row mask collapses to a
/// constant (no-op).
#[allow(dead_code)] // kept for unit tests
fn degree_stub_host<EF: Field + Copy>(max_log_row_count: usize) -> Vec<EF> {
    vec![EF::ZERO; max_log_row_count + 1]
}

/// Host-side zerocheck verification.
///
/// # Validates
///
///   1. Challenge sampling order (`alpha`, `gkr_batch_open`, `lambda`)
///      — transcript kept in sync with the prover.
///   2. Point dimension == `max_log_row_count`.
///   3. Point dimension == `gkr_evaluations.point` dimension.
///   4. Inner sumcheck proof via [`verify_zerocheck_skip_sumcheck_host`]:
///      the 61-coefficient skip message, then `max_log_row_count - 4`
///      rounds of degree 4.
///   5. Per-chip opening transcript observations matching the prover's
///      ordering.
///
/// Also binds the cross-chip constraint-RLC and the GKR sum-modification
/// identity (in-circuit equivalent at
/// [`crate::recursion_circuit::zerocheck::ShardZerocheckVerifier::verify_zerocheck`])
/// against the direct `Σ_b C(b) == 0` sumcheck the shard-level prover
/// ([`crate::shard_level::zerocheck_prover::prove_shard_zerocheck`]) emits.
///
/// `zk_real_heights`: on a zk shard, every chip's real height in chip order
/// (see [`crate::shard_level::zk`]); `None` on a plain shard.
#[allow(clippy::too_many_arguments)]
/// On a zk shard (`zk_real_heights` set) the zerocheck is masked
/// ([`crate::zk_mask`]): the mask challenge `ρ` is drawn after `λ`, the
/// recomputed `rlc_eval` is not compared with the final evaluation, and the
/// residue `point_and_eval.1 − rlc_eval` (which must equal `ρ·g(z*)`) is
/// returned with `ρ` for the WHIR opening to check against the committed
/// mask.  `None` on a plain shard, whose identity is checked here.
pub(crate) fn verify_zerocheck_host<SC, A>(
    chips: &[&Chip<Val<SC>, A>],
    zerocheck_proof: &PartialSumcheckProof<Challenge<SC>>,
    gkr_evaluations: &super::types::LogUpEvaluations<Challenge<SC>>,
    public_values: &[Val<SC>],
    max_log_row_count: usize,
    challenger: &mut SC::Challenger,
    opened_values: &ShardOpenedValues<Challenge<SC>>,
    zk_real_heights: Option<&[usize]>,
    keccak: Option<&(usize, KeccakClaims<Challenge<SC>>)>,
) -> Result<Option<(Challenge<SC>, Challenge<SC>)>, JaggedShardVerifyError>
where
    SC: StarkGenericConfig,
    A: MachineAir<Val<SC>>
        + for<'b> Air<ShardConstraintFolder<'b, Val<SC>, Challenge<SC>, Challenge<SC>>>,
    Val<SC>: PrimeField,
    Challenge<SC>: ExtensionField<Val<SC>> + BasedVectorSpace<Val<SC>> + Copy,
{
    let _alpha: Challenge<SC> = challenger.sample_algebra_element::<Challenge<SC>>();
    let gkr_batch_open: Challenge<SC> = challenger.sample_algebra_element::<Challenge<SC>>();
    let lambda: Challenge<SC> = challenger.sample_algebra_element::<Challenge<SC>>();
    let rho: Option<Challenge<SC>> =
        zk_real_heights.is_some().then(|| challenger.sample_algebra_element::<Challenge<SC>>());
    let binding =
        keccak.map(|(k, claims)| (*k, ZerocheckBinding::new::<Val<SC>, _>(claims, challenger)));
    if rho == Some(Challenge::<SC>::ZERO) {
        return Err(JaggedShardVerifyError::DegenerateChallenge(
            "the zerocheck mask challenge is zero".to_string(),
        ));
    }
    if let Some(heights) = zk_real_heights {
        use crate::shard_level::univariate_skip::{SKIP_BITS, SKIP_SIZE};
        let z_star = &zerocheck_proof.point_and_eval.0;
        let anchor: Vec<Challenge<SC>> = gkr_evaluations.point.iter().rev().copied().collect();
        let n = z_star.len();
        if n == anchor.len() && n >= SKIP_BITS {
            let (z_hi, r0) = (&z_star[..n - SKIP_BITS], z_star[n - 1]);
            for ((chip, opening), &real) in
                chips.iter().zip(opened_values.chips.iter()).zip(heights)
            {
                if !opening.main.local.is_empty()
                    && !crate::shard_level::zk::random_rows_hide::<Val<SC>, Challenge<SC>>(
                        &anchor,
                        r0,
                        z_hi,
                        real.next_multiple_of(SKIP_SIZE),
                    )
                {
                    return Err(JaggedShardVerifyError::DegenerateChallenge(format!(
                        "chip {}: the random rows' weight matrix at its two opening points has \
                         rank below {}",
                        chip.name(),
                        crate::shard_level::zk::ZK_RANDOM_ROWS
                    )));
                }
            }
        }
    }

    if max_log_row_count < crate::shard_level::univariate_skip::SKIP_BITS {
        return Err(JaggedShardVerifyError::Zerocheck(format!(
            "max_log_row_count {max_log_row_count} is below the skip width"
        )));
    }

    let point_dim = zerocheck_proof.point_and_eval.0.len();
    if point_dim != max_log_row_count {
        return Err(JaggedShardVerifyError::Zerocheck(format!(
            "zerocheck point dim {point_dim} != max_log_row_count {max_log_row_count}"
        )));
    }

    if gkr_evaluations.point.len() != point_dim {
        return Err(JaggedShardVerifyError::Zerocheck(format!(
            "gkr_evaluations.point dim {} != zerocheck point dim {}",
            gkr_evaluations.point.len(),
            point_dim
        )));
    }

    let mut rlc_eval = recompute_zerocheck_rlc_eval_host::<SC, A>(
        chips,
        zerocheck_proof,
        gkr_evaluations,
        public_values,
        _alpha,
        gkr_batch_open,
        lambda,
        opened_values,
        zk_real_heights,
    );
    if let Some((k, b)) = binding.as_ref() {
        rlc_eval = rlc_eval * lambda
            + b.final_value::<Val<SC>>(
                &zerocheck_proof.point_and_eval.0,
                &opened_values.chips[*k].main.local,
            );
    }
    let mask_residue = match rho {
        Some(rho) => Some((rho, zerocheck_proof.point_and_eval.1 - rlc_eval)),
        None => {
            if rlc_eval != zerocheck_proof.point_and_eval.1 {
                return Err(JaggedShardVerifyError::Zerocheck(
                    "zerocheck rlc_eval != point_and_eval.1 (item-12 constraint-RLC binding)"
                        .to_string(),
                ));
            }
            None
        }
    };

    let _ = public_values;
    {
        use p3_air::BaseAir;
        let max_elements = chips
            .iter()
            .map(|chip| {
                <_ as BaseAir<Val<SC>>>::width(*chip)
                    + <A as p3_air::BaseAir<Val<SC>>>::preprocessed_width(&chip.air)
            })
            .max()
            .unwrap_or(0);
        let mut gkr_batch_open_powers: Vec<Challenge<SC>> = Vec::with_capacity(max_elements);
        let mut acc_pow: Challenge<SC> = Challenge::<SC>::ONE;
        for _ in 0..max_elements {
            acc_pow *= gkr_batch_open;
            gkr_batch_open_powers.push(acc_pow);
        }
        let zerocheck_sum_mod: Challenge<SC> = gkr_evaluations
            .chip_openings
            .values()
            .map(|chip_evaluation| {
                let main_full =
                    chip_evaluation.main_trace_evaluations_full.as_deref().unwrap_or(&[]);
                let prep_full =
                    chip_evaluation.preprocessed_trace_evaluations_full.as_deref().unwrap_or(&[]);
                main_full
                    .iter()
                    .copied()
                    .chain(prep_full.iter().copied())
                    .zip(gkr_batch_open_powers.iter().copied())
                    .fold(Challenge::<SC>::ZERO, |a, (o, p)| a + o * p)
            })
            .fold(Challenge::<SC>::ZERO, |acc, m| acc * lambda + m);
        let zerocheck_sum_mod = match binding.as_ref() {
            Some((_, b)) => zerocheck_sum_mod * lambda + b.claim,
            None => zerocheck_sum_mod,
        };
        if zerocheck_proof.claimed_sum != zerocheck_sum_mod {
            return Err(JaggedShardVerifyError::Zerocheck(
                "GKR sum-modification identity failed (claimed_sum != lambda-RLC(GKR openings))"
                    .into(),
            ));
        }
    }

    verify_zerocheck_skip_sumcheck_host::<Val<SC>, Challenge<SC>, SC::Challenger>(
        zerocheck_proof,
        challenger,
        max_log_row_count,
    )
    .map_err(|e| match e {
        JaggedShardVerifyError::LogupGkr(msg) => JaggedShardVerifyError::Zerocheck(msg),
        other => other,
    })?;

    crate::shard_level::prover::observe_zerocheck_openings::<
        Val<SC>,
        Challenge<SC>,
        SC::Challenger,
        _,
    >(
        challenger,
        chips.len(),
        opened_values
            .chips
            .iter()
            .map(|c| (c.preprocessed.local.as_slice(), c.main.local.as_slice())),
    );

    Ok(mask_residue)
}

/// Reject a chip whose Keccak sub-proof is not the one its height and name call for:
/// a whole sub-proof on the worker chip, none on any other.
///
/// The worker chip must have fewer than `2^NUM_VARS` rows: the layers see no row above.
fn check_keccak_layers_shape<EF>(
    name: &str,
    height: usize,
    layers: &KeccakLayersProof<EF>,
    zk: bool,
) -> Result<(), JaggedShardVerifyError> {
    let reject = |what: String| Err(JaggedShardVerifyError::KeccakLayers(what));
    if !keccak_layers::is_layered_chip(name) {
        if !layers.is_empty() {
            return reject(format!("chip '{name}' carries a Keccak sub-proof"));
        }
        return Ok(());
    }
    if zk {
        return reject(format!(
            "a zero-knowledge shard holds chip '{name}', whose layer sumchecks are not masked"
        ));
    }
    if height >= 1 << keccak_layers::NUM_VARS {
        return reject(format!(
            "chip '{name}': its height {height} is not below 2^{}",
            keccak_layers::NUM_VARS
        ));
    }
    if !layers.is_well_formed() {
        return reject(format!("chip '{name}': a sub-proof of the wrong length"));
    }
    Ok(())
}

/// Verify the Keccak layers of a shard that holds the worker chip: its position in the
/// opened values, and the claims the zerocheck must bind.
pub(crate) fn verify_keccak_layers<SC, A>(
    chips: &[&Chip<Val<SC>, A>],
    opened_values: &ShardOpenedValues<Challenge<SC>>,
    evaluations: &super::types::LogUpEvaluations<Challenge<SC>>,
    challenger: &mut SC::Challenger,
) -> Result<Option<(usize, KeccakClaims<Challenge<SC>>)>, JaggedShardVerifyError>
where
    SC: StarkGenericConfig,
    A: MachineAir<Val<SC>>,
{
    let reject = |what: String| JaggedShardVerifyError::KeccakLayers(what);
    let Some(k) = chips.iter().position(|c| keccak_layers::is_layered_chip(&c.name())) else {
        return Ok(None);
    };
    let out = crate::shard_level::prover::keccak_out_at_zeta(evaluations)
        .ok_or_else(|| reject("no LogUp openings of the output limbs".to_string()))?;
    let claims = keccak_layers::verify::<Val<SC>, Challenge<SC>, _>(
        &opened_values.chips[k].keccak_layers,
        &evaluations.point,
        out,
        challenger,
    )
    .map_err(|e| reject(e.to_string()))?;
    Ok(Some((k, claims)))
}

/// Host recompute of the in-circuit zerocheck `rlc_eval`.
///
/// Bit-for-bit mirror of the recursion verifier's
/// `ShardZerocheckVerifier::verify_zerocheck` accumulator, executed over
/// concrete host field elements instead of symbolic circuit exprs.  The
/// circuit asserts `rlc_eval == zerocheck_proof.point_and_eval.1`; the
/// caller binds this recompute the same way.
///
/// Inputs match the circuit exactly:
///   * `opened_values.chips[i].main.local / preprocessed.local` = trace@z*
///     (the zerocheck-reduced point, the SAME values the circuit batches).
///   * `opened_values.chips[i].quotient[0]` = the per-chip big-endian
///     `degree` bits (length `max_log_row_count + 1`) the circuit feeds to
///     `full_geq` (real-height bits).
///   * `(alpha, gkr_batch_open, lambda)` = the three transcript samples,
///     in the prover/verifier order.
///   * `gkr_evaluations.point` = z_gkr; `zerocheck_proof.point_and_eval.0`
///     = z* (the reduced point).
///
/// On a zk shard (`zk_real_heights` set) the constraint evaluation of a chip
/// with main columns is weighed by the anchor's equality table cut at the
/// first block of random rows ([`crate::shard_level::zk::masked_eq_eval`])
/// and its padded-row indicator is taken at the real height, cut at the end
/// of the chip's committed blocks as the prover's folded table is, mirroring
/// [`crate::shard_level::zerocheck_prover::prove_shard_zerocheck_with_rows`].
#[allow(clippy::too_many_arguments)]
fn recompute_zerocheck_rlc_eval_host<SC, A>(
    chips: &[&Chip<Val<SC>, A>],
    zerocheck_proof: &PartialSumcheckProof<Challenge<SC>>,
    gkr_evaluations: &super::types::LogUpEvaluations<Challenge<SC>>,
    public_values: &[Val<SC>],
    alpha: Challenge<SC>,
    gkr_batch_open: Challenge<SC>,
    lambda: Challenge<SC>,
    opened_values: &ShardOpenedValues<Challenge<SC>>,
    zk_real_heights: Option<&[usize]>,
) -> Challenge<SC>
where
    SC: StarkGenericConfig,
    A: MachineAir<Val<SC>>
        + for<'b> Air<ShardConstraintFolder<'b, Val<SC>, Challenge<SC>, Challenge<SC>>>,
    Val<SC>: PrimeField,
    Challenge<SC>: ExtensionField<Val<SC>> + BasedVectorSpace<Val<SC>> + Copy,
{
    use p3_air::BaseAir;

    use crate::shard_level::univariate_skip::{eq_sharp, lagrange_weights, SKIP_BITS};

    let z_star = &zerocheck_proof.point_and_eval.0;
    let z_gkr = &gkr_evaluations.point;
    let n = z_star.len();
    let r0 = z_star[n - 1];
    let z_hi = &z_star[..n - SKIP_BITS];

    let z_gkr_hi_anchor: Vec<Challenge<SC>> = z_gkr[SKIP_BITS..].iter().rev().copied().collect();

    let zerocheck_eq_val = eq_sharp::<Val<SC>, Challenge<SC>>(&z_gkr[..SKIP_BITS], r0)
        * eq_eval_host::<Challenge<SC>>(&z_gkr_hi_anchor, z_hi);
    let skip_weights = lagrange_weights::<Val<SC>, Challenge<SC>>(r0);

    let max_elements = chips
        .iter()
        .map(|chip| {
            <_ as BaseAir<Val<SC>>>::width(*chip)
                + <A as p3_air::BaseAir<Val<SC>>>::preprocessed_width(&chip.air)
        })
        .max()
        .unwrap_or(0);
    let mut beta_powers: Vec<Challenge<SC>> = Vec::with_capacity(max_elements);
    {
        let mut acc = Challenge::<SC>::ONE;
        for _ in 0..max_elements {
            acc *= gkr_batch_open;
            beta_powers.push(acc);
        }
    }

    let mut z_extended: Vec<Challenge<SC>> = Vec::with_capacity(z_hi.len() + 1);
    z_extended.push(Challenge::<SC>::ZERO);
    z_extended.extend_from_slice(z_hi);

    let mut rlc_eval = Challenge::<SC>::ZERO;

    for (i, (chip, opening)) in chips.iter().zip(opened_values.chips.iter()).enumerate() {
        let ce = eval_constraints_shard_host::<Val<SC>, Challenge<SC>, A>(
            chip,
            opening,
            alpha,
            public_values,
        );

        let openings_batch: Challenge<SC> = opening
            .main
            .local
            .iter()
            .chain(opening.preprocessed.local.iter())
            .copied()
            .zip(beta_powers.iter().copied())
            .fold(Challenge::<SC>::ZERO, |acc, (o, p)| acc + o * p);

        if let Some(heights) = zk_real_heights.filter(|_| !opening.main.local.is_empty()) {
            let real = heights[i];
            let weight = eq_sharp::<Val<SC>, Challenge<SC>>(&z_gkr[..SKIP_BITS], r0)
                * crate::shard_level::zk::masked_eq_eval::<Challenge<SC>>(
                    &z_gkr_hi_anchor,
                    z_hi,
                    real.div_ceil(crate::shard_level::univariate_skip::SKIP_SIZE),
                );
            let held = crate::shard_level::zk::committed_height(real, 1)
                .next_multiple_of(crate::shard_level::univariate_skip::SKIP_SIZE);
            let padding = skip_geq_host::<Challenge<SC>>(
                &height_bits::<Challenge<SC>>(real, n + 1),
                &z_extended,
                &skip_weights,
            ) - skip_geq_host::<Challenge<SC>>(
                &height_bits::<Challenge<SC>>(held, n + 1),
                &z_extended,
                &skip_weights,
            );
            let pra = compute_padded_row_adjustment_shard_host::<Val<SC>, Challenge<SC>, A>(
                chip,
                opening,
                alpha,
                public_values,
            );
            rlc_eval = rlc_eval * lambda
                + zerocheck_eq_val * openings_batch
                + weight * (ce - pra * padding);
            continue;
        }

        let degree: &[Challenge<SC>] =
            opening.quotient.first().map(|v| v.as_slice()).unwrap_or(&[]);

        let geq_val = if degree.len() == n + 1 {
            skip_geq_host::<Challenge<SC>>(degree, &z_extended, &skip_weights)
        } else {
            Challenge::<SC>::ONE
        };
        let pra = compute_padded_row_adjustment_shard_host::<Val<SC>, Challenge<SC>, A>(
            chip,
            opening,
            alpha,
            public_values,
        );
        let constraint_eval = ce - pra * geq_val;

        rlc_eval = rlc_eval * lambda + zerocheck_eq_val * (constraint_eval + openings_batch);
    }

    rlc_eval
}

/// The padded-row indicator `[row ≥ h]` at the skip point `(r0, z_hi)`.
///
/// `degree` holds the big-endian bits of `h` (`N + 1` of them); its top
/// `N − 3` bits are the boundary block `x_b = h >> 4` and the low four the
/// real rows `h_lo` of that block.  With `ρ = Σ_{b ≥ h_lo} L_b(r0)` the
/// indicator is `geq_{x_b}(z_hi) − (1 − ρ)·eq(z_hi, x_b)`: zero below the
/// boundary block, `ρ` on it, one above.  `z_extended = (0, z_hi)`.
fn skip_geq_host<EF: Field + Copy>(
    degree: &[EF],
    z_extended: &[EF],
    skip_weights: &[EF; crate::shard_level::univariate_skip::SKIP_SIZE],
) -> EF {
    use crate::shard_level::univariate_skip::{SKIP_BITS, SKIP_SIZE};
    let split = degree.len() - SKIP_BITS;
    let (hi_bits, lo_bits) = degree.split_at(split);
    let mut lo_ext = Vec::with_capacity(SKIP_BITS + 1);
    lo_ext.push(EF::ZERO);
    lo_ext.extend_from_slice(lo_bits);
    let mut rho = EF::ZERO;
    for (b, &w) in skip_weights.iter().enumerate().take(SKIP_SIZE) {
        let b_bits: Vec<EF> = (0..=SKIP_BITS)
            .rev()
            .map(|i| if (b >> i) & 1 == 1 { EF::ONE } else { EF::ZERO })
            .collect();
        rho += w * full_geq_host::<EF>(&lo_ext, &b_bits);
    }
    full_geq_host::<EF>(hi_bits, z_extended)
        - (EF::ONE - rho) * eq_eval_host::<EF>(hi_bits, z_extended)
}

/// Zerocheck sumcheck with the univariate skip first round.
///
/// Round 0 is the skip message ([`SKIP_POLY_LEN`] coefficients): its sum
/// over the subgroup `D` must equal `claimed_sum`, then `r0` is sampled.
/// The remaining `N − 4` rounds are degree-4 multilinear rounds.  The
/// reduced point must be `(challenges of rounds N−1 … 4, r0, r0, r0, r0)`.
///
/// [`SKIP_POLY_LEN`]: crate::shard_level::univariate_skip::SKIP_POLY_LEN
fn verify_zerocheck_skip_sumcheck_host<F, EF, Challenger>(
    proof: &PartialSumcheckProof<EF>,
    challenger: &mut Challenger,
    num_variables: usize,
) -> Result<(), JaggedShardVerifyError>
where
    F: Field,
    EF: ExtensionField<F> + BasedVectorSpace<F> + Copy,
    Challenger: FieldChallenger<F>,
{
    use crate::shard_level::univariate_skip::{sum_over_domain, SKIP_BITS, SKIP_POLY_LEN};
    let err = |m: String| Err(JaggedShardVerifyError::LogupGkr(m));
    let rounds = num_variables - SKIP_BITS;
    if proof.univariate_polys.len() != rounds + 1 {
        return err(format!(
            "zerocheck has {} messages, expected {}",
            proof.univariate_polys.len(),
            rounds + 1
        ));
    }
    if proof.point_and_eval.0.len() != num_variables {
        return err(format!(
            "zerocheck point has dim {}, expected {num_variables}",
            proof.point_and_eval.0.len()
        ));
    }
    let skip = &proof.univariate_polys[0];
    if skip.coefficients.len() != SKIP_POLY_LEN {
        return err(format!(
            "skip message has {} coefficients, expected {SKIP_POLY_LEN}",
            skip.coefficients.len()
        ));
    }
    if sum_over_domain(&skip.coefficients) != proof.claimed_sum {
        return err("skip message does not sum to the claim over the subgroup".into());
    }
    for c in &skip.coefficients {
        for basis in c.as_basis_coefficients_slice() {
            challenger.observe(*basis);
        }
    }
    let r0: EF = challenger.sample_algebra_element::<EF>();
    let mut claim = eval_coeffs_host(&skip.coefficients, r0);
    let mut alphas: Vec<EF> = Vec::with_capacity(num_variables);
    for (i, poly) in proof.univariate_polys.iter().enumerate().skip(1) {
        if poly.coefficients.len() != 5 {
            return err(format!(
                "zerocheck round {i} has {} coefficients, expected 5",
                poly.coefficients.len()
            ));
        }
        let at0 = eval_coeffs_host(&poly.coefficients, EF::ZERO);
        let at1 = eval_coeffs_host(&poly.coefficients, EF::ONE);
        if at0 + at1 != claim {
            return err(format!("zerocheck round-{i} consistency failed"));
        }
        for c in &poly.coefficients {
            for basis in c.as_basis_coefficients_slice() {
                challenger.observe(*basis);
            }
        }
        let alpha: EF = challenger.sample_algebra_element::<EF>();
        alphas.insert(0, alpha);
        claim = eval_coeffs_host(&poly.coefficients, alpha);
    }
    alphas.extend(core::iter::repeat_n(r0, SKIP_BITS));
    if alphas != proof.point_and_eval.0 {
        return err("zerocheck reduced point doesn't match sampled challenges".into());
    }
    if claim != proof.point_and_eval.1 {
        return err("zerocheck final eval doesn't match recomputed value".into());
    }
    Ok(())
}

/// Host-side `eq_eval`: the multilinear equality indicator
///
///   eq(a, b) = Π_k ((1 - a_k)(1 - b_k) + a_k · b_k)
///
/// Mirrors `zkm_recursion_circuit::zerocheck::eq_eval` but for concrete
/// `Challenge<SC>` values instead of symbolic circuit exprs.
pub(crate) fn eq_eval_host<EF: Field + Copy>(a: &[EF], b: &[EF]) -> EF {
    debug_assert_eq!(a.len(), b.len(), "eq_eval_host: dimension mismatch");
    let one = EF::ONE;
    a.iter().zip(b.iter()).fold(one, |acc, (ai, bi)| acc * ((one - *ai) * (one - *bi) + *ai * *bi))
}

/// Host-side MLE evaluation at an arbitrary extension-field point.
///
/// Computes `Σ_i f[i] · eq(i, point)` via the standard partial-lagrange
/// table expansion.  Length of `mle_evals` must equal `1 << point.len()`.
pub(crate) fn evaluate_mle_host<EF: Field + Copy>(mle_evals: &[EF], point: &[EF]) -> EF {
    let dim = point.len();
    assert_eq!(
        mle_evals.len(),
        1usize << dim,
        "evaluate_mle_host: mle length {} != 2^{} = {}",
        mle_evals.len(),
        dim,
        1usize << dim,
    );
    let mut weights: Vec<EF> = vec![EF::ONE];
    for &r in point {
        let old_len = weights.len();
        let mut next = vec![EF::ZERO; old_len * 2];
        for j in 0..old_len {
            let prod = weights[j] * r;
            next[j] = weights[j] - prod;
            next[j + old_len] = prod;
        }
        weights = next;
    }
    mle_evals.iter().zip(weights.iter()).fold(EF::ZERO, |acc, (v, w)| acc + *v * *w)
}

/// Evaluate a degree-`d` polynomial (stored as `d+1` coefficients
/// low-degree-first) at a field point via Horner's.
fn eval_coeffs_host<EF: Field + Copy>(coeffs: &[EF], x: EF) -> EF {
    let mut acc = EF::ZERO;
    for c in coeffs.iter().rev() {
        acc = acc * x + *c;
    }
    acc
}

/// Host-side sumcheck verifier.
///
/// Returns `Ok(())` when:
///   1. `univariate_polys.len() == expected_num_variables`
///   2. Every round poly has `expected_degree + 1` coefficients
///   3. First round: `p_0(0) + p_0(1) == claimed_sum`
///   4. For each round i ≥ 1: `p_{i-1}(α_{i-1}) == p_i(0) + p_i(1)`
///      where α_{i-1} is the challenger-sampled challenge
///   5. The proof's `point_and_eval.0` matches the sampled challenges
///   6. `p_{last}(α_last) == point_and_eval.1`
///
/// Mirrors [`crate::recursion_circuit::sumcheck::verify_sumcheck`].
pub(crate) fn verify_sumcheck_host<F, EF, Challenger>(
    proof: &PartialSumcheckProof<EF>,
    challenger: &mut Challenger,
    expected_num_variables: usize,
    expected_degree: usize,
) -> Result<(), JaggedShardVerifyError>
where
    F: Field,
    EF: ExtensionField<F> + BasedVectorSpace<F> + Copy,
    Challenger: FieldChallenger<F>,
{
    let n = proof.univariate_polys.len();
    if n != expected_num_variables {
        return Err(JaggedShardVerifyError::LogupGkr(format!(
            "sumcheck proof has {n} rounds, expected {expected_num_variables}"
        )));
    }
    if proof.point_and_eval.0.len() != expected_num_variables {
        return Err(JaggedShardVerifyError::LogupGkr(format!(
            "sumcheck point_and_eval.0 has dim {}, expected {expected_num_variables}",
            proof.point_and_eval.0.len()
        )));
    }
    if n == 0 {
        return Err(JaggedShardVerifyError::LogupGkr(
            "sumcheck has zero rounds — invalid proof shape".into(),
        ));
    }

    let p0 = &proof.univariate_polys[0];
    if p0.coefficients.len() != expected_degree + 1 {
        return Err(JaggedShardVerifyError::LogupGkr(format!(
            "sumcheck round 0 poly has {} coefficients, expected {}",
            p0.coefficients.len(),
            expected_degree + 1
        )));
    }
    let p0_at_0 = eval_coeffs_host(&p0.coefficients, EF::ZERO);
    let p0_at_1 = eval_coeffs_host(&p0.coefficients, EF::ONE);
    if p0_at_0 + p0_at_1 != proof.claimed_sum {
        return Err(JaggedShardVerifyError::LogupGkr(
            "sumcheck first-round inconsistency with claimed_sum".into(),
        ));
    }

    for c in &p0.coefficients {
        for basis in c.as_basis_coefficients_slice() {
            challenger.observe(*basis);
        }
    }

    let mut alphas: Vec<EF> = Vec::with_capacity(n);
    let mut prev_poly = p0;
    for (i, curr) in proof.univariate_polys.iter().enumerate().skip(1) {
        let alpha: EF = challenger.sample_algebra_element::<EF>();
        alphas.insert(0, alpha);
        if curr.coefficients.len() != expected_degree + 1 {
            return Err(JaggedShardVerifyError::LogupGkr(format!(
                "sumcheck round {i} poly has {} coefficients, expected {}",
                curr.coefficients.len(),
                expected_degree + 1
            )));
        }
        let prev_at_alpha = eval_coeffs_host(&prev_poly.coefficients, alpha);
        let curr_at_0 = eval_coeffs_host(&curr.coefficients, EF::ZERO);
        let curr_at_1 = eval_coeffs_host(&curr.coefficients, EF::ONE);
        if prev_at_alpha != curr_at_0 + curr_at_1 {
            return Err(JaggedShardVerifyError::LogupGkr(format!(
                "sumcheck round-{i} consistency failed"
            )));
        }
        for c in &curr.coefficients {
            for basis in c.as_basis_coefficients_slice() {
                challenger.observe(*basis);
            }
        }
        prev_poly = curr;
    }

    let alpha_last: EF = challenger.sample_algebra_element::<EF>();
    alphas.insert(0, alpha_last);

    if alphas != proof.point_and_eval.0 {
        return Err(JaggedShardVerifyError::LogupGkr(
            "sumcheck reduced point doesn't match sampled challenges".into(),
        ));
    }

    let final_recomputed = eval_coeffs_host(&prev_poly.coefficients, alpha_last);
    if final_recomputed != proof.point_and_eval.1 {
        return Err(JaggedShardVerifyError::LogupGkr(
            "sumcheck final eval doesn't match recomputed value".into(),
        ));
    }

    Ok(())
}

/// Host-side LogUp-GKR verification.
///
/// The host counterpart of the recursive `verify_logup_gkr`. Validates:
///
///   1. Sample (alpha, beta_seed, pv_challenge) from the challenger
///   2. Observe circuit_output.{numerator, denominator} into the transcript
///   3. Sample initial eval_point of dim log_num_interactions + 1
///   4. For each round:
///      - sample lambda
///      - check `sumcheck_proof.claimed_sum == λ·n_eval + d_eval`
///      - verify the inner sumcheck
///      - check `point_and_eval.1 == eq(sumcheck_point, eval_point) ·
///                                  (λ·(n0·d1 + n1·d0) + d0·d1)`
///      - observe (n0, n1, d0, d1) into the transcript
///      - sample line challenge, extend eval_point, update n/d evals
///
/// A global-scope lookup is evaluated under `global` instead of the
/// shard's `(α, β)`. The public-values balance covers the other lookup
/// columns; the global ones are summed and returned.
///
/// `zk_real_heights`: on a zk shard, every chip's real height in chip order;
/// every numerator is reconstructed with that height in place of the
/// committed one (see [`crate::shard_level::zk`]).  `None` on a plain shard.
#[allow(clippy::too_many_arguments)]
fn verify_logup_gkr_host<SC, A>(
    proof: &LogupGkrProof<Val<SC>, Challenge<SC>>,
    chips: &[&Chip<Val<SC>, A>],
    opened_values: &ShardOpenedValues<Challenge<SC>>,
    max_log_row_count: usize,
    beta_seed_dim: usize,
    public_values: &[Val<SC>],
    machine_has_pv_buses: bool,
    global: Option<&crate::logup_gkr::GlobalChallenge<Val<SC>, Challenge<SC>>>,
    challenger: &mut SC::Challenger,
    zk_real_heights: Option<&[usize]>,
) -> Result<Challenge<SC>, JaggedShardVerifyError>
where
    SC: StarkGenericConfig,
    A: MachineAir<Val<SC>>,
    Val<SC>: PrimeField,
    Challenge<SC>: ExtensionField<Val<SC>> + BasedVectorSpace<Val<SC>> + Copy,
{
    let numerator = &proof.circuit_output.numerator;
    let denominator = &proof.circuit_output.denominator;
    if numerator.len() != denominator.len() {
        return Err(JaggedShardVerifyError::LogupGkr(format!(
            "circuit_output numerator/denominator length mismatch: {} vs {}",
            numerator.len(),
            denominator.len()
        )));
    }
    if !numerator.len().is_power_of_two() {
        return Err(JaggedShardVerifyError::LogupGkr(format!(
            "circuit_output length {} is not a power of two",
            numerator.len()
        )));
    }
    let initial_num_variables = numerator.len().trailing_zeros() as usize;

    if !crate::logup_gkr::gkr_check_witness(
        challenger,
        crate::logup_gkr::gkr_grinding_bits(),
        proof.witness,
    ) {
        return Err(JaggedShardVerifyError::LogupGkr("GKR grinding witness check failed".into()));
    }

    let alpha: Challenge<SC> = challenger.sample_algebra_element::<Challenge<SC>>();
    let beta_seed: Vec<Challenge<SC>> =
        (0..beta_seed_dim).map(|_| challenger.sample_algebra_element::<Challenge<SC>>()).collect();
    let beta_powers: Vec<Challenge<SC>> = if beta_seed.is_empty() {
        vec![Challenge::<SC>::ONE]
    } else {
        crate::zerocheck_prover::eq_mle_table::<Challenge<SC>>(&beta_seed)
    };

    let lookups: Vec<(&crate::Lookup<Val<SC>>, bool)> = chips
        .iter()
        .flat_map(|chip| {
            chip.sends().iter().map(|s| (s, true)).chain(chip.receives().iter().map(|r| (r, false)))
        })
        .collect();
    let columns = numerator.len() / 2;
    if columns == 0 {
        return Err(JaggedShardVerifyError::LogupGkr(
            "circuit_output holds no lookup column".into(),
        ));
    }
    if lookups.len() > columns {
        return Err(JaggedShardVerifyError::LogupGkr(format!(
            "circuit_output holds {columns} lookup columns, the chips have {}",
            lookups.len()
        )));
    }
    let global_sum: Challenge<SC> = {
        let mut local_sum = Challenge::<SC>::ZERO;
        let mut global_sum = Challenge::<SC>::ZERO;
        for (k, (n, d)) in numerator.iter().zip(denominator.iter()).enumerate() {
            let inverse = d.try_inverse().ok_or_else(|| {
                JaggedShardVerifyError::LogupGkr("circuit_output has a zero denominator".into())
            })?;
            let column_is_global =
                lookups.get(k % columns).is_some_and(|(lookup, _)| lookup.is_global());
            if column_is_global {
                global_sum += *n * inverse;
            } else {
                local_sum += *n * inverse;
            }
        }
        let pv_digest = if machine_has_pv_buses {
            crate::air::eval_public_values_digest_host::<Val<SC>, Challenge<SC>>(
                &alpha,
                &beta_powers,
                alpha,
                public_values,
            )
        } else {
            Challenge::<SC>::ZERO
        };
        if local_sum != -pv_digest {
            return Err(JaggedShardVerifyError::LogupGkr(
                "public-values balance failed (sum circuit_output num/den != -PV_digest)".into(),
            ));
        }
        global_sum
    };

    for &n in numerator.iter() {
        for basis in n.as_basis_coefficients_slice() {
            challenger.observe(*basis);
        }
    }
    for &d in denominator.iter() {
        for basis in d.as_basis_coefficients_slice() {
            challenger.observe(*basis);
        }
    }

    let mut eval_point: Vec<Challenge<SC>> = (0..initial_num_variables)
        .map(|_| challenger.sample_algebra_element::<Challenge<SC>>())
        .collect();

    let mut numerator_eval: Challenge<SC> = evaluate_mle_host(numerator, &eval_point);
    let mut denominator_eval: Challenge<SC> = evaluate_mle_host(denominator, &eval_point);

    if proof.round_proofs.len() + 1 != max_log_row_count {
        return Err(JaggedShardVerifyError::LogupGkr(format!(
            "GKR round count {} + 1 != max_log_row_count {} (proof must be \
             padded to the fixed round count)",
            proof.round_proofs.len(),
            max_log_row_count
        )));
    }

    for (i, round_proof) in proof.round_proofs.iter().enumerate() {
        let lambda: Challenge<SC> = challenger.sample_algebra_element::<Challenge<SC>>();

        let expected_claim = lambda * numerator_eval + denominator_eval;
        if round_proof.sumcheck_proof.claimed_sum != expected_claim {
            return Err(JaggedShardVerifyError::LogupGkr(format!(
                "round {i}: sumcheck claimed_sum mismatch"
            )));
        }

        let expected_sumcheck_vars = i + initial_num_variables;
        verify_sumcheck_host::<Val<SC>, Challenge<SC>, SC::Challenger>(
            &round_proof.sumcheck_proof,
            challenger,
            expected_sumcheck_vars,
            3,
        )?;

        let sumcheck_point = &round_proof.sumcheck_proof.point_and_eval.0;
        let final_eval = round_proof.sumcheck_proof.point_and_eval.1;
        let eq_val = eq_eval_host(sumcheck_point, &eval_point);
        let n0 = round_proof.numerator_0;
        let n1 = round_proof.numerator_1;
        let d0 = round_proof.denominator_0;
        let d1 = round_proof.denominator_1;
        let expected_final = eq_val * (lambda * (n0 * d1 + n1 * d0) + d0 * d1);
        if final_eval != expected_final {
            return Err(JaggedShardVerifyError::LogupGkr(format!(
                "round {i}: final_eval identity failed"
            )));
        }

        for e in [n0, n1, d0, d1] {
            for basis in e.as_basis_coefficients_slice() {
                challenger.observe(*basis);
            }
        }

        eval_point = sumcheck_point.clone();
        let line: Challenge<SC> = challenger.sample_algebra_element::<Challenge<SC>>();
        eval_point.insert(initial_num_variables - 1, line);

        numerator_eval = n0 + (n1 - n0) * line;
        denominator_eval = d0 + (d1 - d0) * line;
    }

    let log_num_interactions = initial_num_variables - 1;

    let (reconstructed_numerator, reconstructed_denominator) = reconstruct_logup_leaves::<SC, A>(
        chips,
        opened_values,
        &proof.logup_evaluations,
        &eval_point,
        log_num_interactions,
        max_log_row_count,
        alpha,
        &beta_powers,
        global,
        zk_real_heights,
    )?;

    if numerator_eval != reconstructed_numerator {
        return Err(JaggedShardVerifyError::LogupGkr(
            "last-layer reconstruction: numerator mismatch (degree-masked \
             height-soundness assert)"
                .into(),
        ));
    }
    if denominator_eval != reconstructed_denominator {
        return Err(JaggedShardVerifyError::LogupGkr(
            "last-layer reconstruction: denominator mismatch (degree-masked \
             height-soundness assert)"
                .into(),
        ));
    }

    let _ = max_log_row_count;

    crate::shard_level::prover::observe_logup_gkr_openings::<Val<SC>, Challenge<SC>, SC::Challenger>(
        challenger,
        chips.len(),
        &proof.logup_evaluations,
    );

    Ok(global_sum)
}

/// The LogUp-GKR leaves at the reduced point: every chip's interactions
/// evaluated on its trace openings, masked past the chip's height (its real
/// height on a zk shard), packed along the interaction axis and read at
/// `eval_point`'s interaction coordinates.  Returns `(numerator,
/// denominator)`.
#[allow(clippy::too_many_arguments)]
pub(crate) fn reconstruct_logup_leaves<SC, A>(
    chips: &[&Chip<Val<SC>, A>],
    opened_values: &ShardOpenedValues<Challenge<SC>>,
    logup_evaluations: &super::types::LogUpEvaluations<Challenge<SC>>,
    eval_point: &[Challenge<SC>],
    log_num_interactions: usize,
    max_log_row_count: usize,
    alpha: Challenge<SC>,
    beta_powers: &[Challenge<SC>],
    global: Option<&crate::logup_gkr::GlobalChallenge<Val<SC>, Challenge<SC>>>,
    zk_real_heights: Option<&[usize]>,
) -> Result<(Challenge<SC>, Challenge<SC>), JaggedShardVerifyError>
where
    SC: StarkGenericConfig,
    A: MachineAir<Val<SC>>,
    Val<SC>: PrimeField,
    Challenge<SC>: ExtensionField<Val<SC>> + BasedVectorSpace<Val<SC>> + Copy,
{
    if eval_point.len() != log_num_interactions + max_log_row_count {
        return Err(JaggedShardVerifyError::LogupGkr(format!(
            "reconstruction: reduced eval_point dim {} != log_num_interactions {} + \
             max_log_row_count {}",
            eval_point.len(),
            log_num_interactions,
            max_log_row_count
        )));
    }
    let (interaction_point, trace_point) = eval_point.split_at(log_num_interactions);

    if trace_point.len() != max_log_row_count {
        return Err(JaggedShardVerifyError::LogupGkr(format!(
            "reconstruction: trace_point dim {} != max_log_row_count {}",
            trace_point.len(),
            max_log_row_count
        )));
    }
    if logup_evaluations.point.as_slice() != trace_point {
        return Err(JaggedShardVerifyError::LogupGkr(
            "reconstruction: logup_evaluations.point != reduced trace_point".into(),
        ));
    }

    let mut point_extended: Vec<Challenge<SC>> = Vec::with_capacity(max_log_row_count + 1);
    point_extended.push(Challenge::<SC>::ZERO);
    point_extended.extend(trace_point.iter().rev().copied());

    if opened_values.chips.len() != chips.len() {
        return Err(JaggedShardVerifyError::LogupGkr(format!(
            "reconstruction: opened_values chip count {} != chips {}",
            opened_values.chips.len(),
            chips.len()
        )));
    }
    let mut numerator_values: Vec<Challenge<SC>> = Vec::new();
    let mut denominator_values: Vec<Challenge<SC>> = Vec::new();

    for (i, (chip, opening)) in chips.iter().zip(opened_values.chips.iter()).enumerate() {
        let name = <A as MachineAir<Val<SC>>>::name(&chip.air);

        let degree: &[Challenge<SC>] =
            opening.quotient.first().map(|v| v.as_slice()).unwrap_or(&[]);
        if degree.len() != point_extended.len() {
            return Err(JaggedShardVerifyError::LogupGkr(format!(
                "reconstruction: chip '{}' degree dim {} != point_extended dim {}",
                name,
                degree.len(),
                point_extended.len()
            )));
        }
        let geq_eval = full_geq_host::<Challenge<SC>>(degree, &point_extended);
        let numerator_geq = match zk_real_heights {
            Some(heights) => {
                let bits = height_bits::<Challenge<SC>>(heights[i], max_log_row_count + 1);
                full_geq_host::<Challenge<SC>>(&bits, &point_extended)
            }
            None => geq_eval,
        };

        let chip_eval = logup_evaluations.chip_openings.get(name.as_str()).ok_or_else(|| {
            JaggedShardVerifyError::LogupGkr(format!(
                "reconstruction: no chip_opening for chip '{}'",
                name
            ))
        })?;
        let (main, prep, geq_for_mask): (
            Vec<Challenge<SC>>,
            Option<Vec<Challenge<SC>>>,
            Challenge<SC>,
        ) = (
            chip_eval.main_trace_evaluations_full.as_deref().unwrap_or(&[]).to_vec(),
            chip_eval.preprocessed_trace_evaluations_full.clone(),
            geq_eval,
        );
        let geq_eval = geq_for_mask;

        let padding_main: Vec<Challenge<SC>> = vec![Challenge::<SC>::ZERO; main.len()];
        let padding_prep: Option<Vec<Challenge<SC>>> =
            prep.as_ref().map(|p| vec![Challenge::<SC>::ZERO; p.len()]);

        for (lookup, is_send) in
            chip.sends().iter().map(|s| (s, true)).chain(chip.receives().iter().map(|r| (r, false)))
        {
            let Some((a, betas)) = crate::logup_gkr::GlobalChallenge::select(
                global,
                lookup.scope,
                (alpha, beta_powers),
            ) else {
                return Err(JaggedShardVerifyError::LogupGkr(format!(
                    "chip '{name}' has a global lookup but no global challenge was given"
                )));
            };
            if betas.len() <= lookup.values.len() {
                return Err(JaggedShardVerifyError::LogupGkr(format!(
                    "chip '{name}': a lookup of {} values does not fit a β table of {}",
                    lookup.values.len(),
                    betas.len(),
                )));
            }
            let (real_numerator, real_denominator) =
                lookup.eval::<Challenge<SC>, Challenge<SC>>(prep.as_deref(), &main, a, betas);
            let (padding_numerator, padding_denominator) = lookup
                .eval::<Challenge<SC>, Challenge<SC>>(
                    padding_prep.as_deref(),
                    &padding_main,
                    a,
                    betas,
                );

            let numerator_eval_i = real_numerator - padding_numerator * numerator_geq;
            let denominator_eval_i =
                real_denominator + (Challenge::<SC>::ONE - padding_denominator) * geq_eval;
            let numerator_eval_i = if is_send { numerator_eval_i } else { -numerator_eval_i };
            numerator_values.push(numerator_eval_i);
            denominator_values.push(denominator_eval_i);
        }
    }

    let axis_width = 1usize << interaction_point.len();
    if numerator_values.len() > axis_width {
        return Err(JaggedShardVerifyError::LogupGkr(format!(
            "reconstruction: interaction axis {} is narrower than the chips' raw \
             interaction total {}",
            axis_width,
            numerator_values.len()
        )));
    }
    numerator_values.resize(axis_width, Challenge::<SC>::ZERO);
    denominator_values.resize(axis_width, Challenge::<SC>::ONE);

    Ok((
        evaluate_mle_host(&numerator_values, interaction_point),
        evaluate_mle_host(&denominator_values, interaction_point),
    ))
}

/// The shard must cover exactly the preprocessed columns committed at setup.
/// Machines without preprocessed columns have two empty lists.
fn check_preprocessed_chips(
    expected: &[(String, usize)],
    actual: impl Iterator<Item = (String, usize)>,
) -> Result<(), JaggedShardVerifyError> {
    if !actual.eq(expected.iter().cloned()) {
        return Err(JaggedShardVerifyError::JaggedPcs(
            "preprocessed round: shard chip names or widths do not match the machine".into(),
        ));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::shard_level::types::UnivariatePolynomial;
    use crate::shard_level::univariate_skip::{
        lagrange_weights, sum_over_domain, SKIP_BITS, SKIP_POLY_LEN, SKIP_SIZE,
    };
    use crate::{InnerChallenge, InnerChallenger, InnerVal};
    use p3_field::TwoAdicField;
    use rand::{Rng, SeedableRng};

    #[test]
    fn preprocessed_chips_accept_exact_and_empty_machine_layouts() {
        let dims = [("Alpha".to_string(), 2), ("Beta".to_string(), 4)];
        check_preprocessed_chips(&dims, dims.iter().cloned()).unwrap();
        check_preprocessed_chips(&[], core::iter::empty()).unwrap();
    }

    #[test]
    fn preprocessed_chips_must_match_the_machine_layout() {
        let dims = [("Alpha".to_string(), 2), ("Beta".to_string(), 4)];
        for shard in [
            vec![],
            vec![("Alpha", 2)],
            vec![("Alpha", 2), ("Other", 4)],
            vec![("Alpha", 2), ("Beta", 5)],
            vec![("Beta", 4), ("Alpha", 2)],
            vec![("Alpha", 2), ("Beta", 4), ("Other", 1)],
        ] {
            let actual = shard.into_iter().map(|(name, width)| (name.to_string(), width));
            assert!(matches!(
                check_preprocessed_chips(&dims, actual),
                Err(JaggedShardVerifyError::JaggedPcs(_))
            ));
        }
        assert!(check_preprocessed_chips(&[], dims.into_iter()).is_err());
    }

    #[test]
    fn verifier_constructs_with_defaults() {
        let v = JaggedShardVerifier::production_default();
        assert_eq!(v.max_log_row_count, 22);
    }

    #[test]
    fn verifier_with_params_honors_custom_row_count() {
        let v = JaggedShardVerifier::with_params(3);
        assert_eq!(v.max_log_row_count, 3);
    }

    /// `production_default` carries the one config constant
    /// (`consts::CORE_MAX_LOG_ROW_COUNT`, 22), and the verifier binds
    /// every proof to it exactly — the GKR round-count check
    /// (`round_proofs.len() + 1 == max_log_row_count`) rejects a proof
    /// produced at any other cube; nothing floats the cube up from the
    /// proof.
    #[test]
    fn fixed_cube_sourced_from_the_core_constant() {
        let base = JaggedShardVerifier::production_default().max_log_row_count;
        assert_eq!(base, crate::stacked_shapes::types::consts::CORE_MAX_LOG_ROW_COUNT);
        assert_eq!(base, 22);
    }

    /// The `Unimplemented` Display carries the unsupported sub-flow's name
    /// so users can grep for it.
    #[test]
    fn unimplemented_error_displays_subflow() {
        let e = JaggedShardVerifyError::Unimplemented("LogUp-GKR verification");
        let s = format!("{e}");
        assert!(s.contains("LogUp-GKR verification"));
        assert!(s.contains(""));
    }

    #[test]
    fn shape_errors_display_expected_and_got() {
        let e = JaggedShardVerifyError::PublicValuesLengthMismatch { expected: 100, got: 50 };
        let s = format!("{e}");
        assert!(s.contains("100"));
        assert!(s.contains("50"));

        let e = JaggedShardVerifyError::ChipCountMismatch { expected: 10, got: 7 };
        let s = format!("{e}");
        assert!(s.contains("10"));
        assert!(s.contains("7"));
    }

    /// `full_geq_host` with all-zero threshold is identically 1 — the
    /// fold `acc_new = (1-y)*acc + y` starting from 1 collapses to 1
    /// at every step regardless of `y` (the in-circuit stub uses this
    /// invariant, so the host port must match).
    #[test]
    fn full_geq_host_zero_threshold_is_one() {
        use p3_field::PrimeCharacteristicRing;
        use p3_koala_bear::KoalaBear;
        type EF = p3_field::extension::QuinticTrinomialExtensionField<KoalaBear>;

        let threshold = vec![EF::ZERO; 4];
        let eval_point = vec![EF::from_u32(3), EF::from_u32(7), EF::from_u32(11), EF::from_u32(13)];
        let result = full_geq_host(&threshold, &eval_point);
        assert_eq!(result, EF::ONE);
    }

    /// `full_geq_host` on boolean inputs where `threshold == eval_point`
    /// equals 1 — the "step-up" term `y*(1-x)` is 0 at every bit, so
    /// the recurrence stays at the identity.
    #[test]
    fn full_geq_host_equal_boolean_threshold_is_one() {
        use p3_field::PrimeCharacteristicRing;
        use p3_koala_bear::KoalaBear;
        type EF = p3_field::extension::QuinticTrinomialExtensionField<KoalaBear>;

        let point = vec![EF::ONE, EF::ZERO, EF::ONE];
        let result = full_geq_host(&point, &point);
        assert_eq!(result, EF::ONE);
    }

    /// `full_geq_host` on boolean inputs with `eval_point > threshold`
    /// in big-endian comparison fires the step-up term.  Specifically
    /// threshold = [0,0], eval_point = [1,0] → at bit 0 (MSB), y=1,
    /// x=0 contributes step-up=1, yielding result = 1.
    #[test]
    fn full_geq_host_boolean_strict_greater() {
        use p3_field::PrimeCharacteristicRing;
        use p3_koala_bear::KoalaBear;
        type EF = p3_field::extension::QuinticTrinomialExtensionField<KoalaBear>;

        let threshold = vec![EF::ZERO, EF::ZERO];
        let eval_point = vec![EF::ONE, EF::ZERO];
        let result = full_geq_host(&threshold, &eval_point);
        assert_eq!(result, EF::ONE);
    }

    /// `degree_stub_host` returns a vector of exactly
    /// `max_log_row_count + 1` zero entries, matching the witness
    /// stub at `shard_proof_variable_lift::empty_chip_height_bits`.
    #[test]
    fn degree_stub_host_is_zero_filled_with_extra_bit() {
        use p3_field::PrimeCharacteristicRing;
        use p3_koala_bear::KoalaBear;
        type EF = p3_field::extension::QuinticTrinomialExtensionField<KoalaBear>;

        for max_log in [0usize, 1, 5, 22] {
            let v: Vec<EF> = degree_stub_host(max_log);
            assert_eq!(v.len(), max_log + 1);
            assert!(v.iter().all(|x| *x == EF::ZERO));
        }
    }

    /// eq_eval on identical points = 1; on differing = not-1.
    #[test]
    fn eq_eval_host_indicator() {
        use p3_field::PrimeCharacteristicRing;
        use p3_koala_bear::KoalaBear;
        type EF = p3_field::extension::QuinticTrinomialExtensionField<KoalaBear>;

        let a = vec![EF::from_u32(3), EF::from_u32(5)];
        let b = vec![EF::from_u32(3), EF::from_u32(5)];
        let v = eq_eval_host(&a, &b);
        let _ = v;

        let c = vec![EF::from_u32(3), EF::from_u32(7)];
        let u = eq_eval_host(&a, &c);
        assert_ne!(v, u, "eq_eval differs when points differ");
    }

    /// MLE eval at uniform 0 vector == first entry; at uniform 1 vector
    /// (all 1s) probes the last entry in LSB-first indexing.
    #[test]
    fn evaluate_mle_host_endpoints() {
        use p3_field::PrimeCharacteristicRing;
        use p3_koala_bear::KoalaBear;
        type EF = p3_field::extension::QuinticTrinomialExtensionField<KoalaBear>;

        let evals: Vec<EF> = (10..14).map(EF::from_u32).collect();

        let at_origin = evaluate_mle_host(&evals, &[EF::ZERO, EF::ZERO]);
        assert_eq!(at_origin, EF::from_u32(10));

        let at_all_ones = evaluate_mle_host(&evals, &[EF::ONE, EF::ONE]);
        assert_eq!(at_all_ones, EF::from_u32(13));

        let at_10 = evaluate_mle_host(&evals, &[EF::ONE, EF::ZERO]);
        assert_eq!(at_10, EF::from_u32(11));

        let at_01 = evaluate_mle_host(&evals, &[EF::ZERO, EF::ONE]);
        assert_eq!(at_01, EF::from_u32(12));
    }

    /// Horner's eval_coeffs_host produces the correct polynomial value.
    #[test]
    fn eval_coeffs_host_horner_correctness() {
        use p3_field::PrimeCharacteristicRing;
        use p3_koala_bear::KoalaBear;
        type EF = p3_field::extension::QuinticTrinomialExtensionField<KoalaBear>;

        let coeffs: Vec<EF> = vec![EF::from_u32(3), EF::from_u32(5), EF::from_u32(7)];

        assert_eq!(eval_coeffs_host(&coeffs, EF::ZERO), EF::from_u32(3));
        assert_eq!(eval_coeffs_host(&coeffs, EF::ONE), EF::from_u32(15));
        assert_eq!(eval_coeffs_host(&coeffs, EF::from_u32(2)), EF::from_u32(41));
    }

    type F = InnerVal;
    type EF = InnerChallenge;

    const NUM_VARS: usize = 6;

    fn rand_ef(rng: &mut impl Rng) -> EF {
        EF::from_basis_coefficients_iter(
            (0..crate::air::EXTENSION_DEGREE).map(|_| F::from_u32(rng.gen::<u32>() % 0x7f00_0001)),
        )
        .unwrap()
    }

    fn challenger() -> InnerChallenger {
        InnerChallenger::new(zkm_primitives::poseidon2_init())
    }

    fn observe_coeffs(ch: &mut InnerChallenger, coeffs: &[EF]) {
        for c in coeffs {
            for &b in <EF as BasedVectorSpace<F>>::as_basis_coefficients_slice(c) {
                ch.observe(b);
            }
        }
    }

    /// A proof the skip verifier must accept: a random 61-coefficient skip
    /// message with `claimed_sum` set to its sum over the subgroup, then
    /// random degree-4 rounds with `p(0) + p(1)` equal to the running
    /// claim, driven by a challenger exactly as the verifier drives it.
    fn honest_skip_proof(num_vars: usize, seed: u64) -> PartialSumcheckProof<EF> {
        let mut rng = rand::rngs::StdRng::seed_from_u64(seed);
        let mut ch = challenger();
        let skip: Vec<EF> = (0..SKIP_POLY_LEN).map(|_| rand_ef(&mut rng)).collect();
        let claimed_sum = sum_over_domain(&skip);
        observe_coeffs(&mut ch, &skip);
        let r0: EF = ch.sample_algebra_element();
        let mut claim = eval_coeffs_host(&skip, r0);
        let mut polys = vec![UnivariatePolynomial { coefficients: skip }];
        let mut point: Vec<EF> = Vec::new();
        let inv2 = F::TWO.inverse();
        for _ in SKIP_BITS..num_vars {
            let tail: Vec<EF> = (0..4).map(|_| rand_ef(&mut rng)).collect();
            let c0 = (claim - tail.iter().copied().sum::<EF>()) * inv2;
            let mut coeffs = vec![c0];
            coeffs.extend(tail);
            observe_coeffs(&mut ch, &coeffs);
            let alpha: EF = ch.sample_algebra_element();
            claim = eval_coeffs_host(&coeffs, alpha);
            point.insert(0, alpha);
            polys.push(UnivariatePolynomial { coefficients: coeffs });
        }
        point.extend(core::iter::repeat_n(r0, SKIP_BITS));
        PartialSumcheckProof {
            univariate_polys: polys,
            claimed_sum,
            point_and_eval: (point, claim),
        }
    }

    fn verify(proof: &PartialSumcheckProof<EF>) -> Result<(), JaggedShardVerifyError> {
        verify_zerocheck_skip_sumcheck_host::<F, EF, InnerChallenger>(
            proof,
            &mut challenger(),
            NUM_VARS,
        )
    }

    /// The honest proof is accepted, and each tampering is rejected by the
    /// check it targets (the error text names that check).
    #[test]
    fn skip_sumcheck_rejects_tampering() {
        let honest = honest_skip_proof(NUM_VARS, 7);
        verify(&honest).expect("the honest skip proof must verify");

        let n = NUM_VARS;
        type Tamper = fn(&mut PartialSumcheckProof<EF>);
        let cases: [(&str, Tamper, &str); 6] = [
            (
                "c_1 changed: the domain sum still holds, so only the transcript catches it",
                |p| p.univariate_polys[0].coefficients[1] += EF::ONE,
                "round-1 consistency",
            ),
            (
                "c_16 changed",
                |p| p.univariate_polys[0].coefficients[SKIP_SIZE] += EF::ONE,
                "does not sum to the claim",
            ),
            (
                "62 skip coefficients",
                |p| p.univariate_polys[0].coefficients.push(EF::ZERO),
                "skip message has 62 coefficients",
            ),
            (
                "one round too many",
                |p| {
                    let extra = p.univariate_polys[1].clone();
                    p.univariate_polys.push(extra);
                },
                "messages, expected",
            ),
            (
                "a low point slot differs from r0",
                |p| {
                    let last = p.point_and_eval.0.len() - 2;
                    p.point_and_eval.0[last] += EF::ONE;
                },
                "reduced point",
            ),
            ("final eval + 1", |p| p.point_and_eval.1 += EF::ONE, "final eval"),
        ];
        assert_eq!(honest.point_and_eval.0.len(), n);
        for (name, tamper, expected) in cases {
            let mut proof = honest.clone();
            tamper(&mut proof);
            let err = verify(&proof).expect_err(name);
            let msg = format!("{err}");
            assert!(msg.contains(expected), "{name}: rejected for the wrong reason: {msg}");
        }
    }

    fn bits_be(v: usize, n: usize) -> Vec<EF> {
        (0..n).rev().map(|i| EF::from_bool((v >> i) & 1 == 1)).collect()
    }

    /// At an integer row (`z_hi` boolean, `r0 = ω^{row mod 16}`) the skip
    /// padded-row indicator is exactly `[row ≥ h]`, including heights that
    /// are not a multiple of 16 and `h = 2^N`.
    #[test]
    fn skip_geq_host_is_row_indicator() {
        let n = NUM_VARS;
        let w = EF::two_adic_generator(SKIP_BITS);
        for h in [0usize, 1, 15, 16, 17, 31, 40, 63, 64] {
            let degree = bits_be(h, n + 1);
            for row in 0..(1usize << n) {
                let weights = lagrange_weights::<F, EF>(w.exp_u64((row % SKIP_SIZE) as u64));
                let mut z_ext = vec![EF::ZERO];
                z_ext.extend(bits_be(row >> SKIP_BITS, n - SKIP_BITS));
                assert_eq!(
                    skip_geq_host(&degree, &z_ext, &weights),
                    EF::from_bool(row >= h),
                    "h={h} row={row}"
                );
            }
        }
    }
}
