//! Shard-level prover assembly: transcript prologue → LogUp-GKR →
//! zerocheck → bridge observe → jagged-PCS → assemble.

use crate::keccak_layers::{
    is_layered_chip, KeccakClaims, KeccakLayersProof, CHIP_NAME, COL_OUT, OUT_LIMBS,
};
use p3_challenger::CanObserve;
use p3_field::{BasedVectorSpace, ExtensionField, PrimeCharacteristicRing, PrimeField};
use p3_matrix::dense::RowMajorMatrix;

use super::shard_proof::{FoldOrientation, JaggedShardProof};
use crate::air::MachineAir;
use crate::prover::ShardData;
use crate::shard_level::row_gkr::top_level::prove_shard_logup_gkr_rows_with_rows;
use crate::shard_level::zerocheck_prover::prove_shard_zerocheck_with_rows;
use crate::{Challenge, Chip, ShardOpenedValues, StarkGenericConfig, Val};

/// Commits the shard's main round and returns `(C_main, precompute)`.
///
/// `main_traces` is keyed by chip name, so a trace cannot be paired with the
/// wrong chip; the round commits in the map's (name) order. `pin` is the main
/// round's area pin, `None` on a machine that commits at its natural area.
///
/// `C_main` is what the transcript observes. On the inner ring it binds the
/// packing geometry, `C_main = compress(root, H(n ‖ (h_i)_i ‖ (w_i)_i))`; on the
/// outer ring it is the root itself. The precompute is what the jagged open
/// proves against, and the open does not observe the commitment again.
///
/// The traces are borrowed: each is relabelled in place, and no cell is copied.
/// The mask region of a zk shard, read off the main round's extra entry
/// ([`crate::whir::zk::zk_region`]) as the configuration's own field elements; `Val`
/// is KoalaBear on every configuration with a WHIR commitment.
#[cfg(feature = "zk")]
fn zk_region_of<SC>(
    commit: &crate::jagged_pcs::jagged::PrecomputedJaggedCommitGeneric<
        <SC as crate::WhirRing>::WhirMmcs,
    >,
) -> Vec<Val<SC>>
where
    SC: StarkGenericConfig + crate::WhirRing,
    Val<SC>: 'static,
{
    assert!(
        core::any::TypeId::of::<Val<SC>>() == core::any::TypeId::of::<crate::InnerVal>(),
        "the mask region is read off a KoalaBear stripe"
    );
    let cells = crate::whir::zk::zk_region(&commit.whir_data);
    let cells: &[Val<SC>] =
        unsafe { core::slice::from_raw_parts(cells.as_ptr() as *const Val<SC>, cells.len()) };
    cells.to_vec()
}

pub fn commit_traces<SC>(
    main_traces: &crate::traces::Traces<Val<SC>>,
    pin: Option<crate::jagged::AreaPin>,
) -> (
    [Val<SC>; 8],
    crate::jagged_pcs::jagged::PrecomputedJaggedCommitGeneric<<SC as crate::WhirRing>::WhirMmcs>,
)
where
    SC: StarkGenericConfig + crate::WhirRing,
    Val<SC>: PrimeField + 'static,
    Challenge<SC>: ExtensionField<Val<SC>> + 'static,
    SC::Challenger: 'static,
{
    use crate::{InnerChallenge, InnerVal, WhirRing};
    use core::any::TypeId;

    assert!(
        TypeId::of::<Val<SC>>() == TypeId::of::<InnerVal>()
            && TypeId::of::<Challenge<SC>>() == TypeId::of::<InnerChallenge>(),
        "commit_traces: requires Val==KoalaBear / \
         Challenge==KoalaBear^4 (shared by inner + outer rings)",
    );
    let is_inner =
        TypeId::of::<SC::Challenger>() == TypeId::of::<crate::jagged_pcs::JaggedChallenger>();

    let named_inner: alloc::vec::Vec<crate::jagged_pcs::jagged::ChipTraceView> = main_traces
        .iter()
        .map(|(name, pm)| {
            let pm_inner: crate::multilinear::PaddedMle<InnerVal> = unsafe {
                core::mem::transmute_copy::<
                    crate::multilinear::PaddedMle<Val<SC>>,
                    crate::multilinear::PaddedMle<InnerVal>,
                >(&core::mem::ManuallyDrop::new(pm.clone()))
            };
            (name.clone(), pm_inner)
        })
        .collect();

    let (main_commitment, precomputed_generic): (
        [Val<SC>; 8],
        crate::jagged_pcs::jagged::PrecomputedJaggedCommitGeneric<
            <SC as crate::WhirRing>::WhirMmcs,
        >,
    ) = if is_inner {
        let precomputed: crate::jagged_pcs::jagged::PrecomputedJaggedCommit = {
            let any: Box<dyn core::any::Any> =
                Box::new(<SC as WhirRing>::commit_main_multilinears(&named_inner, pin));
            *any.downcast().unwrap_or_else(|_| {
                panic!("commit_traces: the inner ring's precompute is a JaggedMmcs precompute")
            })
        };
        let raw_root_inner: [InnerVal; 8] =
            crate::jagged_pcs::whir_commit_digest(&precomputed.commit);

        let digest_inner: [InnerVal; 8] = crate::jagged_pcs::jagged_hash_bind_from_jagged_packing(
            raw_root_inner,
            &precomputed.packing,
        );
        let main_commitment: [Val<SC>; 8] =
            unsafe { core::mem::transmute_copy::<[InnerVal; 8], [Val<SC>; 8]>(&digest_inner) };

        let precomputed_generic: crate::jagged_pcs::jagged::PrecomputedJaggedCommitGeneric<
            <SC as crate::WhirRing>::WhirMmcs,
        > = {
            let any: Box<dyn core::any::Any> = Box::new(precomputed);
            *any.downcast().unwrap_or_else(|_| {
                panic!(
                    "commit_traces: inner build path produces a \
                     JaggedMmcs precompute == SC::WhirMmcs"
                )
            })
        };
        (main_commitment, precomputed_generic)
    } else {
        let precomputed_generic = <SC as WhirRing>::commit_main_multilinears(&named_inner, pin);
        let digest_jv: [crate::jagged_pcs::JaggedVal; 8] =
            <SC as WhirRing>::digest_felts(&precomputed_generic.commit.original_commitment);
        let main_commitment: [Val<SC>; 8] = unsafe {
            core::mem::transmute_copy::<[crate::jagged_pcs::JaggedVal; 8], [Val<SC>; 8]>(&digest_jv)
        };
        (main_commitment, precomputed_generic)
    };

    drop(named_inner);

    (main_commitment, precomputed_generic)
}

/// The shard's chips committed in the global round, as indices into the
/// name-ordered `chips`: those named in the machine's `global_round`. Empty
/// when the machine does not split or the shard names none of them, and then
/// the shard commits a single main round.
pub fn global_round_indices<F, A: MachineAir<F>>(
    chips: &[&Chip<F, A>],
    global_round: Option<&std::collections::BTreeSet<String>>,
) -> Vec<usize>
where
    F: p3_field::Field,
{
    super::round_layout::TraceRoundLayout::for_chips(chips, global_round).global_indices().to_vec()
}

/// Splits a shard's name-keyed main traces into the global round's and the
/// rest, both still in name order. `None` when the shard names no chip of
/// `global_round`. The traces are shared, not copied.
pub fn split_global_round<F: Clone>(
    main_traces: &crate::traces::Traces<F>,
    global_round: Option<&std::collections::BTreeSet<String>>,
) -> Option<(crate::traces::Traces<F>, crate::traces::Traces<F>)> {
    let (mut preceding, local) = split_trace_rounds(main_traces, global_round.as_slice());
    preceding.pop().map(|global| (global, local))
}

/// Splits a shard's name-keyed main traces into the trace rounds before the
/// main round and the rest, all still in name order: round `r` holds the
/// tables named in `rounds[r]`, the first set that names a table taking it,
/// and a round that names no table is left out. The traces are shared, not
/// copied.
pub fn split_trace_rounds<F: Clone>(
    main_traces: &crate::traces::Traces<F>,
    rounds: &[&std::collections::BTreeSet<String>],
) -> (Vec<crate::traces::Traces<F>>, crate::traces::Traces<F>) {
    let mut preceding = vec![std::collections::BTreeMap::new(); rounds.len()];
    let mut local = std::collections::BTreeMap::new();
    for (name, pm) in main_traces.iter() {
        match rounds.iter().position(|set| set.contains(name.as_str())) {
            Some(r) => preceding[r].insert(name.clone(), pm.clone()),
            None => local.insert(name.clone(), pm.clone()),
        };
    }
    (
        preceding
            .into_iter()
            .filter(|round| !round.is_empty())
            .map(|named_traces| crate::traces::Traces { named_traces })
            .collect(),
        crate::traces::Traces { named_traces: local },
    )
}

/// The area pin of the global round over `tables`
/// (see [`crate::jagged::global_round_pin`]).
pub fn global_round_pin<F: p3_field::Field>(
    tables: &crate::traces::Traces<F>,
) -> Option<crate::jagged::AreaPin> {
    let cells = tables.values().map(|pm| pm.num_polynomials() * raw_chip_height(pm)).sum();
    let cube = tables.values().next().map_or(0, |pm| 1usize << pm.num_variables());
    crate::jagged::global_round_pin(
        cells,
        crate::jagged_pcs::DEFAULT_LOG_STACKING_HEIGHT as usize,
        cube,
    )
}

/// Commits the shard's main traces: first each trace round before the main
/// round that names a table (see [`split_trace_rounds`]), under its
/// [`global_round_pin`], then the main round over every other chip. Returns
/// the preceding rounds, in order, and `(C_main, precompute)` of the main
/// round. `pin` applies to the main round; a machine that splits is never
/// pinned.
#[allow(clippy::type_complexity)]
pub fn commit_trace_rounds<SC>(
    main_traces: &crate::traces::Traces<Val<SC>>,
    preceding_rounds: &[&std::collections::BTreeSet<String>],
    pin: Option<crate::jagged::AreaPin>,
) -> (
    Vec<crate::prover::RetainedRound<SC>>,
    [Val<SC>; 8],
    crate::jagged_pcs::jagged::PrecomputedJaggedCommitGeneric<<SC as crate::WhirRing>::WhirMmcs>,
)
where
    SC: StarkGenericConfig + crate::WhirRing,
    Val<SC>: PrimeField + 'static,
    Challenge<SC>: ExtensionField<Val<SC>> + 'static,
    SC::Challenger: 'static,
{
    let (preceding, local) = split_trace_rounds(main_traces, preceding_rounds);
    if preceding.is_empty() {
        let (commitment, precomputed) = commit_traces::<SC>(main_traces, pin);
        return (Vec::new(), commitment, precomputed);
    }
    assert!(pin.is_none(), "a shard that commits a global round is never pinned");
    let preceding = preceding
        .iter()
        .map(|round| {
            let (commitment, precomputed) = commit_traces::<SC>(round, global_round_pin(round));
            crate::prover::RetainedRound { commitment, precomputed, device_dense_q: None }
        })
        .collect();
    let (commitment, precomputed) = commit_traces::<SC>(&local, None);
    (preceding, commitment, precomputed)
}

/// Proves one shard from host-resident traces.
///
/// The transcript, in order:
///
/// ```text
///   observe  [h*], pv, (C_r)_r, C_main, n, (h_i, |name_i|, name_i)_{i<n}   prologue
///   observe  [root of the main round]
///   LogUp-GKR, ending in the openings g_i(ζ)
///   sample   α, β
///   zerocheck at the cube {0,1}^m, λ drawn inside, reducing to z*
///   observe  n, (prep_i(z*), main_i(z*))_{i<n}                  name order
///   jagged open of the preprocessed and trace rounds at z*
/// ```
///
/// with `h_i` the raw row count of chip `i`, `m = max_log_row_count` and `C_r`
/// the commitments of the trace rounds before the main round, in order. The
/// root is observed by the configurations that set
/// [`crate::WhirRing::OBSERVES_MAIN_COMMITMENT`].
/// Everything the shard contributes arrives on `data`. A device prover runs
/// the same sequence over resident traces and must emit the same bytes.
#[allow(clippy::too_many_arguments)]
pub fn prove_shard_with_data<SC, A>(
    data: crate::prover::ShardData<'_, SC, A>,
    challenger: &mut SC::Challenger,
) -> JaggedShardProof<Val<SC>, Challenge<SC>>
where
    SC: StarkGenericConfig + crate::WhirRing,
    A: MachineAir<Val<SC>> + crate::shard_level::constraint_folder::ShardProvableAir<SC>,
    Val<SC>: PrimeField + 'static,
    Challenge<SC>: ExtensionField<Val<SC>> + 'static,
    SC::Challenger: 'static
        + p3_challenger::FieldChallenger<crate::jagged_pcs::JaggedVal>
        + p3_challenger::GrindingChallenger<Witness = crate::jagged_pcs::JaggedVal>
        + CanObserve<crate::WhirRingCommitment<SC>>,
{
    let ShardData {
        chips,
        main_pin,
        preprocessed_traces,
        preprocessed_commit_data,
        main_traces,
        public_values,
        commit_data,
        preceding_rounds,
        global_challenge,
        max_log_row_count,
    } = data;
    debug_assert!(
        main_traces.values().all(|pm| pm.num_variables() as usize == max_log_row_count),
        "prove_shard_with_data: main_traces padded to a cube != the fixed \
         max_log_row_count {max_log_row_count}",
    );
    let shared_trace_mles_vec: Vec<crate::multilinear::PaddedMle<Val<SC>>> = chips
        .iter()
        .map(|chip| {
            let name = chip.name();
            match main_traces.get(&name) {
                Some(pm) => pm.clone(),
                None => panic!("prove_shard_with_data: chip {name} missing from main_traces",),
            }
        })
        .collect();
    let shared_trace_mles: &[crate::multilinear::PaddedMle<Val<SC>>] =
        shared_trace_mles_vec.as_slice();
    debug_assert_eq!(
        chips.len(),
        shared_trace_mles.len(),
        "chips and shared_trace_mles must be parallel arrays",
    );

    let trace_views: Vec<crate::multilinear::PaddedMle<Val<SC>>> = shared_trace_mles.to_vec();
    let n_chips = chips.len();
    let _shard_span = tracing::info_span!("prove shard with data", chips = n_chips).entered();

    let (preceding_commits, main_commitment, precomputed_commit) = {
        let _span = tracing::info_span!("commit traces").entered();
        match commit_data {
            Some(retained) => (retained.preceding, retained.main_commitment, retained.precomputed),
            None => commit_trace_rounds::<SC>(&main_traces, preceding_rounds, main_pin),
        }
    };
    let layout = super::round_layout::TraceRoundLayout::for_rounds(chips, preceding_rounds);
    assert_eq!(
        layout.preceding().len(),
        preceding_commits.len(),
        "prove_shard_with_data: the retained commit and the machine's trace rounds disagree on \
         the rounds the shard commits before its main round",
    );
    let round_commitments: Vec<[Val<SC>; 8]> =
        preceding_commits.iter().map(|round| round.commitment).collect();

    {
        observe_transcript_prologue_with_global::<SC, A>(
            challenger,
            global_challenge.map(|g| &g.h_star),
            &public_values,
            &round_commitments,
            &main_commitment,
            chips,
            shared_trace_mles,
        );
        observe_main_commitment::<SC>(challenger, &precomputed_commit.commit.original_commitment);
    }
    let zk_rows = crate::shard_level::zk::ring_has_random_rows::<SC>();
    #[cfg(feature = "zk")]
    let zk_region: Option<(Vec<Val<SC>>, crate::zk_mask::ZkCellLayout)> = zk_rows.then(|| {
        let layout = crate::zk_mask::ZkCellLayout::for_shard(
            <Challenge<SC> as BasedVectorSpace<Val<SC>>>::DIMENSION,
            max_log_row_count,
            crate::shard_level::zk::num_interaction_variables(chips),
        );
        (zk_region_of::<SC>(&precomputed_commit), layout)
    });
    #[cfg(not(feature = "zk"))]
    let zk_region: Option<(Vec<Val<SC>>, crate::zk_mask::ZkCellLayout)> = None;
    let zerocheck_mask: Option<crate::zk_mask::ZerocheckMask<Challenge<SC>>> =
        zk_region.as_ref().map(|(region, layout)| {
            crate::zk_mask::ZerocheckMask::from_cells(&region[layout.zerocheck..layout.jagged])
        });
    let _t_logup_gkr = std::time::Instant::now();
    let (logup_gkr_proof, mut zk_claims) = {
        let _span = tracing::info_span!("logup gkr proof").entered();
        match &zk_region {
            Some((region, layout)) => {
                assert!(
                    global_challenge.is_none(),
                    "a zk shard has no global lookups to batch under the cross-shard challenge"
                );
                crate::shard_level::row_gkr::zk::prove_shard_logup_gkr_zk::<
                    Val<SC>,
                    Challenge<SC>,
                    A,
                    SC::Challenger,
                >(
                    chips,
                    preprocessed_traces,
                    max_log_row_count,
                    challenger,
                    shared_trace_mles,
                    region,
                    layout,
                )
            }
            None => (
                prove_shard_logup_gkr_rows_with_rows::<Val<SC>, Challenge<SC>, A, SC::Challenger>(
                    chips,
                    preprocessed_traces,
                    max_log_row_count,
                    challenger,
                    shared_trace_mles,
                    global_challenge,
                    zk_rows,
                ),
                Vec::new(),
            ),
        }
    };
    tracing::info!(
        elapsed_ms = _t_logup_gkr.elapsed().as_millis() as u64,
        chips = n_chips,
        phase = "logup_gkr",
        "shard phase done"
    );

    let keccak = prove_keccak_layers::<SC, A>(
        chips,
        shared_trace_mles,
        &logup_gkr_proof.logup_evaluations,
        challenger,
    );
    assert!(
        !(zk_rows && keccak.is_some()),
        "a zero-knowledge shard cannot hold the Keccak worker chip: its layer sumchecks are not \
         masked"
    );

    let _t_zerocheck = std::time::Instant::now();
    let (alpha, gkr_batch_open) =
        crate::shard_level::zerocheck_prover::sample_zerocheck_batching_challenges::<SC>(
            challenger,
        );

    let (zerocheck_proof, trace_at_z) = {
        let _span = tracing::info_span!("zerocheck").entered();
        let (zerocheck_proof, trace_at_z, zerocheck_rho) = prove_shard_zerocheck_with_rows::<SC, A>(
            chips,
            preprocessed_traces,
            &public_values,
            alpha,
            gkr_batch_open,
            &logup_gkr_proof.logup_evaluations,
            max_log_row_count,
            challenger,
            shared_trace_mles,
            zk_rows,
            zerocheck_mask.as_ref(),
            keccak.as_ref().map(|(chip, _, claims)| super::zerocheck_prover::KeccakSlot {
                claims,
                trace: &shared_trace_mles[*chip],
            }),
        );
        if let (Some(rho), Some(mask), Some((region, layout))) =
            (zerocheck_rho, zerocheck_mask.as_ref(), zk_region.as_ref())
        {
            let point = &zerocheck_proof.point_and_eval.0;
            zk_claims.push(crate::zk_mask::ZkCellClaim {
                value: rho * mask.evaluate(point),
                weights: crate::zk_mask::zerocheck_claim_weights::<Val<SC>, Challenge<SC>>(
                    layout.zerocheck,
                    point,
                    rho,
                ),
            });
            debug_assert_eq!(
                crate::zk_mask::claim_over_cells::<Val<SC>, Challenge<SC>>(
                    &zk_claims.last().expect("the zerocheck claim").weights,
                    region
                ),
                zk_claims.last().expect("the zerocheck claim").value
            );
        }

        observe_zerocheck_openings_from_residual::<SC, A>(challenger, chips, &trace_at_z);

        (zerocheck_proof, trace_at_z)
    };
    tracing::info!(
        elapsed_ms = _t_zerocheck.elapsed().as_millis() as u64,
        chips = n_chips,
        phase = "zerocheck",
        "shard phase done"
    );

    let open_heights: Vec<Option<usize>> = shared_trace_mles
        .iter()
        .map(|pm| if pm.inner().is_none() { pm.metadata_height() } else { None })
        .collect();

    let has_preprocessed =
        chips.iter().any(|chip| p3_air::BaseAir::<Val<SC>>::preprocessed_width(*chip) > 0);
    let prep_chip_infos: &[_] =
        if has_preprocessed { &preprocessed_commit_data.packing.chip_infos } else { &[] };
    let mut preprocessed_named: Vec<(String, crate::multilinear::PaddedMle<Val<SC>>)> =
        Vec::with_capacity(prep_chip_infos.len());
    let mut preprocessed_claims: Vec<Vec<Challenge<SC>>> =
        Vec::with_capacity(prep_chip_infos.len());
    for info in prep_chip_infos.iter() {
        let idx = chips
            .iter()
            .position(|c| MachineAir::<Val<SC>>::name(*c) == info.name)
            .unwrap_or_else(|| {
                panic!(
                    "preprocessed round: committed chip {} is absent from the shard's \
                 chip set — the proving key and the shard disagree",
                    info.name,
                )
            });
        preprocessed_named.push((info.name.clone(), preprocessed_traces[idx].clone()));
        let evals = trace_at_z.get(&info.name).unwrap_or_else(|| {
            panic!("preprocessed round: chip {} has no zerocheck residual", info.name)
        });
        assert!(
            evals.len() >= info.column_count,
            "preprocessed round: chip {} residual is {} wide but the commit has {} \
         preprocessed columns",
            info.name,
            evals.len(),
            info.column_count,
        );
        preprocessed_claims.push(evals[..info.column_count].to_vec());
    }

    let residual_y: Vec<Vec<Challenge<SC>>> = compute_residual_y_openings::<SC, A>(
        chips,
        &trace_views,
        preprocessed_traces,
        &trace_at_z,
        &logup_gkr_proof.logup_evaluations,
        &open_heights,
    );

    let _t_prove_eval_claims = std::time::Instant::now();
    let evaluation_proof = {
        let _span = tracing::info_span!("prove evaluation claims").entered();
        prove_trusted_evaluations_with_global::<SC, A>(
            chips,
            &preprocessed_named,
            preprocessed_claims,
            preprocessed_commit_data,
            &trace_views,
            &zerocheck_proof.point_and_eval.0,
            challenger,
            layout
                .preceding()
                .iter()
                .cloned()
                .zip(preceding_commits.into_iter().map(|round| round.precomputed))
                .collect(),
            precomputed_commit,
            residual_y,
            &[],
            &zk_claims,
        )
    };
    tracing::info!(
        elapsed_ms = _t_prove_eval_claims.elapsed().as_millis() as u64,
        chips = n_chips,
        phase = "prove_evaluation_claims",
        "shard phase done"
    );

    let chip_heights = build_chip_heights::<SC, A>(chips, shared_trace_mles);

    let mut opened_values =
        build_opened_values::<SC, A>(chips, trace_at_z, &chip_heights, max_log_row_count);
    if zk_rows {
        let mut real_heights: Vec<(String, usize)> = chips
            .iter()
            .zip(shared_trace_mles.iter())
            .map(|(chip, pm)| {
                (
                    MachineAir::<Val<SC>>::name(*chip),
                    pm.zk_real_height().unwrap_or_else(|| raw_chip_height(pm)),
                )
            })
            .collect();
        real_heights.sort();
        for ((_, real), opening) in real_heights.iter().zip(opened_values.chips.iter_mut()) {
            opening
                .quotient
                .push(super::verifier::height_bits::<Challenge<SC>>(*real, max_log_row_count + 1));
        }
    }

    if let Some((_, layers, _)) = keccak {
        attach_keccak_layers::<SC, A>(chips, &mut opened_values, layers);
    }

    let mut proof = assemble_jagged_shard_proof_with_global::<SC>(
        public_values,
        round_commitments,
        main_commitment,
        logup_gkr_proof,
        zerocheck_proof,
        opened_values,
        chip_heights,
        evaluation_proof,
    );
    proof.global_pow_witness = global_challenge.map(|g| g.pow_witness);
    proof
}

/// A shard's Keccak layers: the worker chip's position, the sub-proof, and the claims
/// the zerocheck binds.
pub type ShardKeccakLayers<EF> = (usize, KeccakLayersProof<EF>, KeccakClaims<EF>);

/// Prove the [`crate::keccak_layers`] of the shard's Keccak worker chip, if it has one,
/// right after the LogUp-GKR and on the same transcript.
pub fn prove_keccak_layers<SC, A>(
    chips: &[&Chip<Val<SC>, A>],
    shared_trace_mles: &[crate::multilinear::PaddedMle<Val<SC>>],
    evaluations: &super::types::LogUpEvaluations<Challenge<SC>>,
    challenger: &mut SC::Challenger,
) -> Option<ShardKeccakLayers<Challenge<SC>>>
where
    SC: StarkGenericConfig,
    A: MachineAir<Val<SC>>,
{
    let chip = keccak_chip::<SC, A>(chips)?;
    let started = std::time::Instant::now();
    let trace = &shared_trace_mles[chip];
    let cells = trace.inner().as_ref().expect("the Keccak worker's trace is on the host").guts();
    let (layers, claims) = crate::keccak_layers::prove::<Val<SC>, Challenge<SC>, _>(
        cells.as_slice(),
        &evaluations.point,
        keccak_out_at_zeta(evaluations).expect("the Keccak worker's LogUp openings"),
        challenger,
    );
    tracing::info!(
        elapsed_ms = started.elapsed().as_millis() as u64,
        rows = trace.num_real_entries(),
        phase = "keccak_layers",
        "shard phase done"
    );
    Some((chip, layers, claims))
}

/// Position of the Keccak worker chip in `chips`.
pub fn keccak_chip<SC, A>(chips: &[&Chip<Val<SC>, A>]) -> Option<usize>
where
    SC: StarkGenericConfig,
    A: MachineAir<Val<SC>>,
{
    chips.iter().position(|c| is_layered_chip(&MachineAir::<Val<SC>>::name(*c)))
}

/// The LogUp openings of the Keccak worker's output limbs.
pub fn keccak_out_at_zeta<EF>(evaluations: &super::types::LogUpEvaluations<EF>) -> Option<&[EF]> {
    let main = evaluations.chip_openings.get(CHIP_NAME)?.main_trace_evaluations_full.as_deref()?;
    main.get(COL_OUT..COL_OUT + OUT_LIMBS)
}

/// Put the sub-proof into the opened values of the Keccak worker chip.
pub fn attach_keccak_layers<SC, A>(
    chips: &[&Chip<Val<SC>, A>],
    opened_values: &mut ShardOpenedValues<Challenge<SC>>,
    layers: KeccakLayersProof<Challenge<SC>>,
) where
    SC: StarkGenericConfig,
    A: MachineAir<Val<SC>>,
{
    let mut names: Vec<String> = chips.iter().map(|c| MachineAir::<Val<SC>>::name(*c)).collect();
    names.sort();
    let k = names.iter().position(|n| is_layered_chip(n)).expect("the Keccak worker chip");
    opened_values.chips[k].keccak_layers = layers;
}

// Shared NON-DEVICE shard-driver orchestration helpers, `pub` so the
// ziren-gpu device-native drivers reuse them instead of duplicating.  Each
// helper's operation order + observe/sample sequence must stay in lockstep
// with the inline driver above (the drivers must emit byte-identical proofs).

/// Per-chip RAW height for the transcript prologue + the proof's
/// `chip_heights` map (the observed felt is the raw
/// `num_real_entries`, 0 allowed for an unexercised chip — NOT its
/// ceil-log2).  Device-residency aware: a device chip's REAL height is
/// baked into its dummy MLE (`metadata_height()`), floored at 1 — the
/// device dummy's VirtualGeq floor.  This is the SINGLE source for the
/// observe, the proof map and the degree-bit decomposition; deriving any
/// of them separately risks a transcript-vs-proof desync.
#[inline]
pub fn raw_chip_height<F: p3_field::Field>(pm: &crate::multilinear::PaddedMle<F>) -> usize {
    if pm.inner().is_some() {
        pm.num_real_entries()
    } else {
        pm.metadata_height().unwrap_or(0).max(1)
    }
}

/// ceil(log2(h)) with `ceil_log2(0) == 0` — the shared geometry
/// derivation for consumers that need a LOG height (shape lookups,
/// `log_degree`) from the RAW `chip_heights` value.  Kept separate from
/// the transcript felt: the prologue observes the RAW height, never this.
#[inline]
pub fn ceil_log2(h: usize) -> usize {
    if h <= 1 {
        0
    } else if h.is_power_of_two() {
        h.trailing_zeros() as usize
    } else {
        (usize::BITS - h.leading_zeros()) as usize
    }
}

/// Stage-1 transcript prologue.  Observes, in order:
/// `public_values → main_commitment → num_chips → per-chip {height_felt,
/// name_len, name_bytes}`.  These are the ONLY challenger writes of the
/// prologue; the device-native drivers call this to reproduce the exact
/// Fiat-Shamir binding of the shard's chip-set identity + per-chip row count.
pub fn observe_transcript_prologue<SC, A>(
    challenger: &mut SC::Challenger,
    public_values: &[Val<SC>],
    main_commitment: &[Val<SC>; 8],
    chips: &[&Chip<Val<SC>, A>],
    shared_trace_mles: &[crate::multilinear::PaddedMle<Val<SC>>],
) where
    SC: StarkGenericConfig + crate::WhirRing,
    A: MachineAir<Val<SC>>,
{
    observe_transcript_prologue_with_global::<SC, A>(
        challenger,
        None,
        public_values,
        &[],
        main_commitment,
        chips,
        shared_trace_mles,
    );
}

/// [`observe_transcript_prologue`] for a shard that may use the cross-shard
/// challenge and commit trace rounds before its main round: the challenge's
/// digest `h_star` opens the transcript, and the digests `round_commitments`
/// of those rounds are observed, in round order, between the public values
/// and `C_main`, so the order is `[h_star] → public_values → (C_r)_r → C_main
/// → num_chips → per-chip {height_felt, name_len, name_bytes}`. A shard has at
/// most one such round, its global round.
pub fn observe_transcript_prologue_with_global<SC, A>(
    challenger: &mut SC::Challenger,
    h_star: Option<&[Val<SC>; 8]>,
    public_values: &[Val<SC>],
    round_commitments: &[[Val<SC>; 8]],
    main_commitment: &[Val<SC>; 8],
    chips: &[&Chip<Val<SC>, A>],
    shared_trace_mles: &[crate::multilinear::PaddedMle<Val<SC>>],
) where
    SC: StarkGenericConfig + crate::WhirRing,
    A: MachineAir<Val<SC>>,
{
    for &h in h_star.into_iter().flatten() {
        challenger.observe(h);
    }
    for &pv in public_values.iter() {
        challenger.observe(pv);
    }
    for &c in round_commitments.iter().flatten() {
        challenger.observe(c);
    }
    for &c in main_commitment.iter() {
        challenger.observe(c);
    }
    let num_chips = Val::<SC>::from_u64(chips.len() as u64);
    challenger.observe(num_chips);
    assert_eq!(
        chips.len(),
        shared_trace_mles.len(),
        "observe_transcript_prologue: chips/shared_trace_mles must be parallel",
    );
    let zk_rows = crate::shard_level::zk::ring_has_random_rows::<SC>();
    for (chip, pm) in chips.iter().zip(shared_trace_mles.iter()) {
        let h = raw_chip_height(pm);
        challenger.observe(Val::<SC>::from_u64(h as u64));
        if zk_rows {
            let real = pm.zk_real_height().unwrap_or(h);
            challenger.observe(Val::<SC>::from_u64(real as u64));
        }

        let name_bytes = chip.name();
        let len_felt = Val::<SC>::from_u64(name_bytes.len() as u64);
        challenger.observe(len_felt);
        for byte in name_bytes.bytes() {
            challenger.observe(Val::<SC>::from_u64(byte as u64));
        }
    }
}

/// Observes the commitment of the main round after the prologue, on a
/// configuration that sets [`crate::WhirRing::OBSERVES_MAIN_COMMITMENT`]; on
/// the others the prologue's felts bind it and nothing is observed.
pub fn observe_main_commitment<SC>(
    challenger: &mut SC::Challenger,
    commitment: &crate::WhirRingCommitment<SC>,
) where
    SC: StarkGenericConfig + crate::WhirRing,
    SC::Challenger: CanObserve<crate::WhirRingCommitment<SC>>,
{
    if SC::OBSERVES_MAIN_COMMITMENT {
        challenger.observe(commitment.clone());
    }
}

/// Observe a LENGTH-PREFIXED extension-field slice.
///
/// Observes the element COUNT as one felt, then each element's basis
/// coefficients.  The prefix is what removes the parsing ambiguity between
/// two adjacent opening slices — without it, a prover free to move a column
/// between two chips (or between the preprocessed and main halves of one
/// chip) reaches the same transcript state from different opening vectors.
pub fn observe_length_prefixed_ext<F, EF, Challenger>(challenger: &mut Challenger, data: &[EF])
where
    F: p3_field::PrimeField,
    EF: BasedVectorSpace<F>,
    Challenger: p3_challenger::FieldChallenger<F>,
{
    challenger.observe(F::from_u64(data.len() as u64));
    for v in data.iter() {
        for basis in v.as_basis_coefficients_slice() {
            challenger.observe(*basis);
        }
    }
}

/// Observe the LogUp-GKR trace openings `O_{i,k} = T̃_{i,k}(anchor)`.
///
/// Called after the GKR walk fixes `anchor` and before any zerocheck
/// challenge `α, γ, λ` is sampled.  Absorbs `|chips|`, then per chip (name
/// order) the length-prefixed preprocessed openings, the openings at the
/// trailing `log h` coordinates, and the openings at the full point.
///
/// # Why before `α, γ, λ`
///
/// The verifier checks
///
/// ```text
///   Σ_i λ^i Σ_k γ^k O_{i,k}  =  Σ_i λ^i [ C̃_{α,i}(anchor) + Σ_k γ^k T̃_{i,k}(anchor) ]
/// ```
///
/// With `O` fixed first, both sides are polynomials in `α, γ, λ` and
/// Schwartz–Zippel forces `O = T̃(anchor)` and `Σ_i λ^i C̃_{α,i} = 0`.  With
/// the challenges known first, it is one linear equation in `|O|` unknowns,
/// solvable for an `O` that absorbs a nonzero constraint sum; the LogUp
/// last-layer check adds only two scalar equations on the interaction columns.
///
/// Both opening sets are absorbed, each length-prefixed, so the binding holds
/// whichever one the stage's claim uses.
pub fn observe_logup_gkr_openings<F, EF, Challenger>(
    challenger: &mut Challenger,
    num_chips: usize,
    logup_evaluations: &crate::shard_level::types::LogUpEvaluations<EF>,
) where
    F: p3_field::PrimeField,
    EF: BasedVectorSpace<F>,
    Challenger: p3_challenger::FieldChallenger<F>,
{
    challenger.observe(F::from_u64(num_chips as u64));
    for opening in logup_evaluations.chip_openings.values() {
        observe_length_prefixed_ext::<F, EF, Challenger>(
            challenger,
            opening.preprocessed_trace_evaluations_full.as_deref().unwrap_or(&[]),
        );
        observe_length_prefixed_ext::<F, EF, Challenger>(
            challenger,
            opening.main_trace_evaluations_full.as_deref().unwrap_or(&[]),
        );
    }
}

/// Observe slot **2** — the zerocheck openings (trace@z\*).
///
/// Observes the sumcheck's `component_poly_evals` right after the zerocheck
/// sumcheck returns and before the jagged phase — the `airs.len()` felt, then
/// per chip the length-prefixed preprocessed and main openings — so the
/// jagged phase's challenges are sampled with the openings they are meant to
/// be opening already bound.
///
/// `per_chip` yields `(preprocessed@z*, main@z*)` per chip in NAME order —
/// on the prover from the zerocheck residual `trace_at_z` split at each chip's
/// `preprocessed_width`, on the verifier from `opened_values.chips` (which
/// `build_opened_values` emits name-sorted with exactly that split).
pub fn observe_zerocheck_openings<'a, F, EF, Challenger, I>(
    challenger: &mut Challenger,
    num_chips: usize,
    per_chip: I,
) where
    F: p3_field::PrimeField,
    EF: BasedVectorSpace<F> + 'a,
    Challenger: p3_challenger::FieldChallenger<F>,
    I: IntoIterator<Item = (&'a [EF], &'a [EF])>,
{
    challenger.observe(F::from_u64(num_chips as u64));
    for (prep, main) in per_chip {
        observe_length_prefixed_ext::<F, EF, Challenger>(challenger, prep);
        observe_length_prefixed_ext::<F, EF, Challenger>(challenger, main);
    }
}

/// Prover-side adapter for [`observe_zerocheck_openings`]: split the zerocheck
/// residual `trace_at_z` (prep-then-main concatenated per chip) at each chip's
/// `preprocessed_width` and feed the pairs in NAME order — the same split and
/// the same order [`build_opened_values`] uses to build the `opened_values` the
/// verifier observes.
pub fn observe_zerocheck_openings_from_residual<SC, A>(
    challenger: &mut SC::Challenger,
    chips: &[&Chip<Val<SC>, A>],
    trace_at_z: &std::collections::BTreeMap<String, Vec<Challenge<SC>>>,
) where
    SC: StarkGenericConfig,
    A: MachineAir<Val<SC>>,
    Val<SC>: p3_field::PrimeField,
    Challenge<SC>: BasedVectorSpace<Val<SC>>,
{
    let mut name_sorted: Vec<&&Chip<Val<SC>, A>> = chips.iter().collect();
    name_sorted.sort_by_key(|a| MachineAir::<Val<SC>>::name(**a));
    observe_zerocheck_openings::<Val<SC>, Challenge<SC>, SC::Challenger, _>(
        challenger,
        chips.len(),
        name_sorted.iter().map(|chip| {
            let name = MachineAir::<Val<SC>>::name(**chip);
            let prep_width = p3_air::BaseAir::<Val<SC>>::preprocessed_width(**chip);
            let evals: &[Challenge<SC>] =
                trace_at_z.get(&name).map(|v| v.as_slice()).unwrap_or(&[]);
            let split = prep_width.min(evals.len());
            evals.split_at(split)
        }),
    );
}

/// Splice D2H-rematerialized device traces into the shared host trace store.
///
/// A device-resident chip has an EMPTY host `PaddedMle` (`inner() == None`);
/// when `eager_device_remat` carries a matrix for one, rebuild its `Mle` from
/// those cells.  Every other chip is an `Arc` bump.
///
/// The remat slots are almost always `None`: `compute_skip_device_d2h` is
/// `prospective_log_dense >= ZIREN_GPU_JAGGED_PCS_MIN_LOG_SIZE`, which
/// defaults to 0 and so is always true, leaving the eager D2H for the one case
/// where a device chip has no provider height.  On the pure-host driver every
/// slot is `None` by construction, making this `shared_trace_mles.to_vec()`.
///
/// This function exists only because a device trace cannot yet BE a
/// `PaddedMle<F, CudaBackend>` — see the `MleBaseBackend` work; once it can,
/// there is nothing left to splice.
pub fn splice_device_remat_traces<SC>(
    shared_trace_mles: &[crate::multilinear::PaddedMle<Val<SC>>],
    eager_device_remat: &[Option<RowMajorMatrix<Val<SC>>>],
) -> Vec<crate::multilinear::PaddedMle<Val<SC>>>
where
    SC: StarkGenericConfig,
{
    splice_device_remat_traces_owned::<SC>(shared_trace_mles, eager_device_remat.to_vec())
}

/// [`splice_device_remat_traces`] consuming the rematerialized matrices: a
/// present matrix moves into its `PaddedMle` with no copy of its cells.
pub fn splice_device_remat_traces_owned<SC>(
    shared_trace_mles: &[crate::multilinear::PaddedMle<Val<SC>>],
    eager_device_remat: Vec<Option<RowMajorMatrix<Val<SC>>>>,
) -> Vec<crate::multilinear::PaddedMle<Val<SC>>>
where
    SC: StarkGenericConfig,
{
    shared_trace_mles
        .iter()
        .zip(eager_device_remat)
        .map(|(pm, remat)| {
            if pm.inner().is_none() {
                if let Some(m) = remat {
                    let h = m.values.len().checked_div(m.width).unwrap_or(0);
                    let log_h = if h <= 1 { 0 } else { h.next_power_of_two().ilog2() };
                    let mle = std::sync::Arc::new(crate::whir::mle::Mle::from_row_major(m));
                    return crate::multilinear::PaddedMle::padded_with_zeros(mle, log_h);
                }
                return pm.clone();
            }
            pm.clone()
        })
        .collect()
}

/// The jagged column claims `y_i = T̃_i(z)`, read from the zerocheck residual.
///
/// The residual `trace_at_z[chip] = (prep ‖ main)(z)` already holds `T̃_i(z)`
/// as its last `w_i` entries, so no multilinear evaluation is recomputed; the
/// result is transcript-silent.
///
/// `heights[i]` is chip `i`'s row count when its commit trace is empty
/// (device-resident); a missing entry means `h_i = 0`.  Output `i` is empty
/// when `w_i = 0` and `[0; w_i]` when `h_i = 0`.
///
/// # Panics
/// When the chip slices are not parallel, a chip has no residual, or a
/// residual's width is not `prep_i + w_i`.
pub fn compute_residual_y_openings<SC, A>(
    chips: &[&Chip<Val<SC>, A>],
    commit_traces: &[crate::multilinear::PaddedMle<Val<SC>>],
    preprocessed_traces: &[crate::multilinear::PaddedMle<Val<SC>>],
    trace_at_z: &std::collections::BTreeMap<String, Vec<Challenge<SC>>>,
    logup_evaluations: &crate::shard_level::types::LogUpEvaluations<Challenge<SC>>,
    heights: &[Option<usize>],
) -> Vec<Vec<Challenge<SC>>>
where
    SC: StarkGenericConfig,
    A: MachineAir<Val<SC>>,
{
    assert!(
        !logup_evaluations.chip_openings.is_empty(),
        "compute_residual_y_openings: LogUp-GKR produced no chip openings",
    );
    assert_eq!(
        chips.len(),
        commit_traces.len(),
        "compute_residual_y_openings: chips/commit_traces must be parallel",
    );
    assert_eq!(
        chips.len(),
        preprocessed_traces.len(),
        "compute_residual_y_openings: chips/preprocessed_traces must be parallel",
    );
    let mut out: Vec<Vec<Challenge<SC>>> = Vec::with_capacity(chips.len());
    for (idx, ((chip, ctrace), ptrace)) in
        chips.iter().zip(commit_traces.iter()).zip(preprocessed_traces.iter()).enumerate()
    {
        let name = MachineAir::<Val<SC>>::name(*chip);
        let (ctrace_values, ctrace_width) = crate::jagged::real_cells(ctrace);
        let (w, h) = if ctrace_width == 0 {
            let dev_h = heights.get(idx).copied().flatten().unwrap_or(0);
            let dev_w = trace_at_z
                .get(&name)
                .map(|evals| evals.len().saturating_sub(ptrace.num_polynomials()))
                .unwrap_or(0);
            (dev_w, dev_h)
        } else {
            let w = ctrace_width;
            (w, ctrace_values.len() / w)
        };
        if w == 0 {
            out.push(Vec::new());
            continue;
        }
        if h == 0 {
            out.push(vec![Challenge::<SC>::ZERO; w]);
            continue;
        }
        let prep_cols = ptrace.num_polynomials();
        let evals = trace_at_z.get(&name).unwrap_or_else(|| {
            panic!(
                "compute_residual_y_openings: chip {name} has no zerocheck residual — \
                 the zerocheck and the commit disagree on the chip set",
            )
        });
        assert_eq!(
            evals.len(),
            prep_cols + w,
            "compute_residual_y_openings: chip {name} residual is {} wide but the chip \
             has {prep_cols} preprocessed + {w} main columns",
            evals.len(),
        );
        out.push(evals[prep_cols..].to_vec());
    }
    out
}

/// Per-chip RAW height map (the value stored on the proof as
/// `chip_heights`, observed in the Phase-1 prologue AND the VirtualGeq
/// threshold feeding the `opened_values` degree-bit decomposition),
/// device-residency aware.  MUST agree with the Phase-1 prologue observe +
/// the verifier re-observe — all three read [`raw_chip_height`].
pub fn build_chip_heights<SC, A>(
    chips: &[&Chip<Val<SC>, A>],
    shared_trace_mles: &[crate::multilinear::PaddedMle<Val<SC>>],
) -> std::collections::BTreeMap<String, usize>
where
    SC: StarkGenericConfig,
    A: MachineAir<Val<SC>>,
{
    let mut chip_heights = std::collections::BTreeMap::new();
    assert_eq!(
        chips.len(),
        shared_trace_mles.len(),
        "build_chip_heights: chips/shared_trace_mles must be parallel",
    );
    for (chip, pm) in chips.iter().zip(shared_trace_mles.iter()) {
        let h = raw_chip_height(pm);
        let name = MachineAir::<Val<SC>>::name(*chip);
        chip_heights.insert(name, h);
    }
    chip_heights
}

/// Per-chip trace@z opened values, emitted in chip-NAME order (matching the
/// recursion `opened_values.chips` BTreeMap key order).
/// `trace_at_z` is prep-then-main per chip; the REAL height's big-endian bit
/// decomposition is carried via the `quotient` slot for the recursion
/// `full_geq` degree.
pub fn build_opened_values<SC, A>(
    chips: &[&Chip<Val<SC>, A>],
    mut trace_at_z: std::collections::BTreeMap<String, Vec<Challenge<SC>>>,
    chip_heights: &std::collections::BTreeMap<String, usize>,
    max_log_row_count: usize,
) -> ShardOpenedValues<Challenge<SC>>
where
    SC: StarkGenericConfig,
    A: MachineAir<Val<SC>>,
{
    let mut name_sorted: Vec<&&Chip<Val<SC>, A>> = chips.iter().collect();
    name_sorted.sort_by_key(|a| MachineAir::<Val<SC>>::name(**a));
    let chip_opened: Vec<crate::types::ChipOpenedValues<Challenge<SC>>> = name_sorted
        .iter()
        .map(|chip| {
            let name = MachineAir::<Val<SC>>::name(**chip);
            let prep_width = p3_air::BaseAir::<Val<SC>>::preprocessed_width(**chip);
            let mut prep_local: Vec<Challenge<SC>> = trace_at_z.remove(&name).unwrap_or_default();
            let split = prep_width.min(prep_local.len());
            let main_local = prep_local.split_off(split);
            let height = *chip_heights.get(&name).unwrap_or(&0);
            let log_degree = ceil_log2(height);
            let bit_len = max_log_row_count + 1;
            let degree_bits: Vec<Challenge<SC>> = (0..bit_len)
                .map(|i| {
                    let shift = bit_len - 1 - i;
                    let bit = if shift < usize::BITS as usize { (height >> shift) & 1 } else { 0 };
                    if bit == 1 {
                        Challenge::<SC>::ONE
                    } else {
                        Challenge::<SC>::ZERO
                    }
                })
                .collect();
            crate::types::ChipOpenedValues {
                preprocessed: crate::types::AirOpenedValues { local: prep_local, next: Vec::new() },
                main: crate::types::AirOpenedValues { local: main_local, next: Vec::new() },
                keccak_layers: Default::default(),
                quotient: vec![degree_bits],
                local_cumulative_sum: Challenge::<SC>::ZERO,
                log_degree,
            }
        })
        .collect();
    ShardOpenedValues { chips: chip_opened }
}

/// The final `JaggedShardProof` construction.  Derives
/// the witnessed per-round row/padding-column counts and the RAW
/// WHIR root (`main_original_commitment`) from `evaluation_proof`, then
/// moves every piece into the proof.  PURE DATA — no transcript.
#[allow(clippy::too_many_arguments)]
pub fn assemble_jagged_shard_proof<SC>(
    public_values: Vec<Val<SC>>,
    main_commitment: [Val<SC>; 8],
    logup_gkr_proof: crate::shard_level::types::LogupGkrProof<Val<SC>, Challenge<SC>>,
    zerocheck_proof: crate::shard_level::types::PartialSumcheckProof<Challenge<SC>>,
    opened_values: ShardOpenedValues<Challenge<SC>>,
    chip_heights: std::collections::BTreeMap<String, usize>,
    evaluation_proof: crate::shard_level::shard_proof::EvaluationProof,
) -> JaggedShardProof<Val<SC>, Challenge<SC>>
where
    SC: StarkGenericConfig,
{
    assemble_jagged_shard_proof_with_global::<SC>(
        public_values,
        Vec::new(),
        main_commitment,
        logup_gkr_proof,
        zerocheck_proof,
        opened_values,
        chip_heights,
        evaluation_proof,
    )
}

/// [`assemble_jagged_shard_proof`] for a shard that may commit trace rounds
/// before its main round. `round_commitments` are those rounds' hash-bound
/// digests, in order; their raw roots are the bundle's last preceding
/// commitments, the ones right before the main round's.
#[allow(clippy::too_many_arguments)]
pub fn assemble_jagged_shard_proof_with_global<SC>(
    public_values: Vec<Val<SC>>,
    round_commitments: Vec<[Val<SC>; 8]>,
    main_commitment: [Val<SC>; 8],
    logup_gkr_proof: crate::shard_level::types::LogupGkrProof<Val<SC>, Challenge<SC>>,
    zerocheck_proof: crate::shard_level::types::PartialSumcheckProof<Challenge<SC>>,
    opened_values: ShardOpenedValues<Challenge<SC>>,
    chip_heights: std::collections::BTreeMap<String, usize>,
    evaluation_proof: crate::shard_level::shard_proof::EvaluationProof,
) -> JaggedShardProof<Val<SC>, Challenge<SC>>
where
    SC: StarkGenericConfig,
{
    let n_main_preceding = round_commitments.len();
    let (row_counts, padding_column_counts): (Vec<Vec<usize>>, Vec<usize>) = match &evaluation_proof
    {
        crate::shard_level::shard_proof::EvaluationProof::Bundle(bundle) => {
            let (rc, pcc) = crate::jagged::derive_row_and_padding_counts(
                &bundle.packing.column_counts,
                &bundle.packing.offsets,
                bundle.packing.total_values,
            );
            (vec![rc], vec![pcc])
        }
        _ => (Vec::new(), Vec::new()),
    };

    let main_original_commitment: [Val<SC>; 8] = match &evaluation_proof {
        crate::shard_level::shard_proof::EvaluationProof::Bundle(bundle) => {
            let raw_inner = crate::jagged_pcs::whir_commit_digest(&bundle.commit);
            unsafe { core::mem::transmute_copy::<[crate::InnerVal; 8], [Val<SC>; 8]>(&raw_inner) }
        }
        _ => main_commitment,
    };

    let (preprocessed_original_commitment, preprocessed_row_counts): ([Val<SC>; 8], Vec<Val<SC>>) =
        match &evaluation_proof {
            crate::shard_level::shard_proof::EvaluationProof::Bundle(bundle)
                if bundle.preceding_commits.len() > n_main_preceding
                    && bundle.packing.round_counts.len() >= 2 + n_main_preceding =>
            {
                let raw_inner =
                    crate::jagged_pcs::whir_commit_digest_felts(&bundle.preceding_commits[0]);
                let raw = unsafe {
                    core::mem::transmute_copy::<[crate::InnerVal; 8], [Val<SC>; 8]>(&raw_inner)
                };
                let heights: Vec<Val<SC>> = bundle.packing.round_counts[0]
                    .iter()
                    .map(|(h, _w)| Val::<SC>::from_usize(*h))
                    .collect();
                (raw, heights)
            }
            _ => ([Val::<SC>::ZERO; 8], Vec::new()),
        };

    let padding_row_heights: Vec<Vec<Val<SC>>> = match &evaluation_proof {
        crate::shard_level::shard_proof::EvaluationProof::Bundle(bundle) => bundle
            .packing
            .padding_heights
            .iter()
            .map(|round| round.iter().map(|h| Val::<SC>::from_usize(*h)).collect())
            .collect(),
        _ => Vec::new(),
    };

    let preceding_rounds: Vec<super::shard_proof::TraceRoundCommitment<Val<SC>>> =
        match &evaluation_proof {
            crate::shard_level::shard_proof::EvaluationProof::Bundle(bundle) => {
                let first = bundle
                    .preceding_commits
                    .len()
                    .checked_sub(n_main_preceding)
                    .expect("every trace round before the main round has its raw root");
                round_commitments
                    .iter()
                    .zip(bundle.preceding_commits[first..].iter())
                    .map(|(&commitment, raw)| {
                        let raw_inner = crate::jagged_pcs::whir_commit_digest_felts(raw);
                        super::shard_proof::TraceRoundCommitment {
                            commitment,
                            original_commitment: unsafe {
                                core::mem::transmute_copy::<[crate::InnerVal; 8], [Val<SC>; 8]>(
                                    &raw_inner,
                                )
                            },
                        }
                    })
                    .collect()
            }
            _ => round_commitments
                .iter()
                .map(|&commitment| super::shard_proof::TraceRoundCommitment {
                    commitment,
                    original_commitment: commitment,
                })
                .collect(),
        };

    JaggedShardProof {
        public_values,
        preceding_rounds,
        global_pow_witness: None,
        main_commitment,
        padding_row_heights,
        logup_gkr_proof,
        zerocheck_proof,
        opened_values,
        chip_heights,
        evaluation_proof,
        fold_orientation: FoldOrientation::Msb,
        row_counts,
        padding_column_counts,
        main_original_commitment,
        preprocessed_original_commitment,
        preprocessed_row_counts,
    }
}

/// Prove the trusted evaluations `y_k = T̃_k(z_row)` for every global column
/// `k` of the preprocessed and main rounds, the openings zerocheck consumed.
///
/// Let `Q` be the dense polynomial of both rounds in the order
/// `[preprocessed, main]`, each padded to its stacking area, and let column `k`
/// start at packed offset `o_k`.  After the openings are observed, one fresh
/// `z_col` is sampled for all columns of both rounds, and with
/// `W[o_k + j] = χ_k(z_col)·χ_j(z_row)`
///
/// ```text
///   t = Σ_k χ_k(z_col)·y_k = Σ_x Q[x]·W[x].
/// ```
///
/// The jagged sumcheck reduces `t` to `Q(r)·W(r)`, the jagged-evaluation proof
/// gives `W(r)` from the offsets, `z_row`, `z_col` and `r`, and the PCS opening
/// proves `Q(r)` against every round commitment.
///
/// * `main_traces`: borrowed views of the committed traces, never copied.
/// * `precomputed_commit`: the main commit, whose digest the transcript
///   already observed, so it is not observed again.
/// * `pre_y_per_chip[i]`: chip `i`'s `w_i` main-column claims; `w_i` zeros when
///   `h_i = 0`, empty only when `w_i = 0`.
/// * `heights[i]`: `h_i` of a chip whose commit trace is empty; a missing entry
///   means `h_i = 1`.
///
/// The ring-specific open is [`crate::WhirRing::prove_jagged_open`]; both
/// rings open the claims above.
///
/// # Panics
/// Unless `Val<SC> = KoalaBear` and `Challenge<SC> = KoalaBear⁴`, which makes
/// every `Val<SC> → InnerVal` reinterpret a layout-identical relabel; and
/// when `|chips| ≠ |main_traces|`.
#[allow(clippy::too_many_arguments)]
pub fn prove_trusted_evaluations<SC, A>(
    chips: &[&Chip<Val<SC>, A>],
    preprocessed_named: &[(String, crate::multilinear::PaddedMle<Val<SC>>)],
    preprocessed_claims: Vec<Vec<Challenge<SC>>>,
    preprocessed_commit: &crate::jagged_pcs::jagged::PrecomputedJaggedCommitGeneric<
        <SC as crate::WhirRing>::WhirMmcs,
    >,
    main_traces: &[crate::multilinear::PaddedMle<Val<SC>>],
    shared_eval_point: &[Challenge<SC>],
    challenger: &mut SC::Challenger,
    precomputed_commit: crate::jagged_pcs::jagged::PrecomputedJaggedCommitGeneric<
        <SC as crate::WhirRing>::WhirMmcs,
    >,
    pre_y_per_chip: Vec<Vec<Challenge<SC>>>,
    heights: &[Option<usize>],
) -> crate::shard_level::shard_proof::EvaluationProof
where
    SC: StarkGenericConfig + crate::WhirRing,
    A: MachineAir<Val<SC>>,
    Val<SC>: PrimeField + 'static,
    Challenge<SC>: ExtensionField<Val<SC>> + 'static,
    SC::Challenger: 'static
        + p3_challenger::FieldChallenger<crate::jagged_pcs::JaggedVal>
        + p3_challenger::GrindingChallenger<Witness = crate::jagged_pcs::JaggedVal>
        + p3_challenger::CanObserve<crate::WhirRingCommitment<SC>>,
{
    prove_trusted_evaluations_with_global::<SC, A>(
        chips,
        preprocessed_named,
        preprocessed_claims,
        preprocessed_commit,
        main_traces,
        shared_eval_point,
        challenger,
        Vec::new(),
        precomputed_commit,
        pre_y_per_chip,
        heights,
        &[],
    )
}

/// [`prove_trusted_evaluations`] for a shard that may commit trace rounds
/// before its main round. `preceding` names each such round's chips, as
/// indices into the name-ordered `chips`, together with its precomputed
/// commit; the rounds are then opened in the order `[preprocessed,
/// preceding.., main]`, each trace round over its own chips in name order, and
/// `precomputed_commit` is the main round over every chip in none of them.
/// `zk_claims`: the zk shard's claims on its mask region, empty elsewhere.
#[allow(clippy::too_many_arguments, clippy::type_complexity)]
pub fn prove_trusted_evaluations_with_global<SC, A>(
    chips: &[&Chip<Val<SC>, A>],
    preprocessed_named: &[(String, crate::multilinear::PaddedMle<Val<SC>>)],
    preprocessed_claims: Vec<Vec<Challenge<SC>>>,
    preprocessed_commit: &crate::jagged_pcs::jagged::PrecomputedJaggedCommitGeneric<
        <SC as crate::WhirRing>::WhirMmcs,
    >,
    main_traces: &[crate::multilinear::PaddedMle<Val<SC>>],
    shared_eval_point: &[Challenge<SC>],
    challenger: &mut SC::Challenger,
    preceding: Vec<(
        Vec<usize>,
        crate::jagged_pcs::jagged::PrecomputedJaggedCommitGeneric<
            <SC as crate::WhirRing>::WhirMmcs,
        >,
    )>,
    precomputed_commit: crate::jagged_pcs::jagged::PrecomputedJaggedCommitGeneric<
        <SC as crate::WhirRing>::WhirMmcs,
    >,
    pre_y_per_chip: Vec<Vec<Challenge<SC>>>,
    heights: &[Option<usize>],
    zk_claims: &[crate::zk_mask::ZkCellClaim<Challenge<SC>>],
) -> crate::shard_level::shard_proof::EvaluationProof
where
    SC: StarkGenericConfig + crate::WhirRing,
    A: MachineAir<Val<SC>>,
    Val<SC>: PrimeField + 'static,
    Challenge<SC>: ExtensionField<Val<SC>> + 'static,
    SC::Challenger: 'static
        + p3_challenger::FieldChallenger<crate::jagged_pcs::JaggedVal>
        + p3_challenger::GrindingChallenger<Witness = crate::jagged_pcs::JaggedVal>
        + p3_challenger::CanObserve<crate::WhirRingCommitment<SC>>,
{
    use crate::{InnerChallenge, InnerVal, WhirRing};
    use core::any::TypeId;

    assert!(
        TypeId::of::<Val<SC>>() == TypeId::of::<InnerVal>()
            && TypeId::of::<Challenge<SC>>() == TypeId::of::<InnerChallenge>(),
        "prove_trusted_evaluations requires Val==KoalaBear /          Challenge==KoalaBear^4 (shared by inner + outer rings) for the trace/point          transmutes below",
    );

    unsafe fn reinterpret_vec<A, B>(v: alloc::vec::Vec<A>) -> alloc::vec::Vec<B> {
        let mut v = core::mem::ManuallyDrop::new(v);
        alloc::vec::Vec::from_raw_parts(v.as_mut_ptr() as *mut B, v.len(), v.capacity())
    }

    assert_eq!(
        chips.len(),
        main_traces.len(),
        "prove_trusted_evaluations: chips/main_traces must be parallel",
    );

    let r_row_per_chip: Vec<Vec<InnerChallenge>> = chips
        .iter()
        .zip(main_traces.iter())
        .enumerate()
        .map(|(i, (_chip, pm))| {
            let (tvals, twidth) = crate::jagged::real_cells(pm);
            let main_height = tvals
                .len()
                .checked_div(twidth)
                .unwrap_or_else(|| heights.get(i).copied().flatten().unwrap_or(1));
            let log_h = main_height.max(1).next_power_of_two().trailing_zeros() as usize;
            let slice: &[Challenge<SC>] = if shared_eval_point.len() >= log_h {
                &shared_eval_point[shared_eval_point.len() - log_h..]
            } else {
                shared_eval_point
            };
            unsafe { reinterpret_vec::<Challenge<SC>, InnerChallenge>(slice.to_vec()) }
        })
        .collect();

    let chip_traces: Vec<crate::jagged_pcs::jagged::ChipTraceView> = chips
        .iter()
        .zip(main_traces.iter())
        .map(|(chip, pm)| {
            let name = chip.name();
            let pm_inner: crate::multilinear::PaddedMle<InnerVal> = unsafe {
                core::mem::transmute_copy::<
                    crate::multilinear::PaddedMle<Val<SC>>,
                    crate::multilinear::PaddedMle<InnerVal>,
                >(&core::mem::ManuallyDrop::new(pm.clone()))
            };
            (name, pm_inner)
        })
        .collect();

    let z_row: &[InnerChallenge] = unsafe {
        core::slice::from_raw_parts(
            shared_eval_point.as_ptr() as *const InnerChallenge,
            shared_eval_point.len(),
        )
    };

    let pre_y_inner: Vec<Vec<InnerChallenge>> = pre_y_per_chip
        .into_iter()
        .map(|v| unsafe { reinterpret_vec::<Challenge<SC>, InnerChallenge>(v) })
        .collect();

    let prep_r_row_per_chip: Vec<Vec<InnerChallenge>> = preprocessed_named
        .iter()
        .map(|(_name, pm)| {
            let (tvals, twidth) = crate::jagged::real_cells(pm);
            let h = tvals.len().checked_div(twidth).unwrap_or(1);
            let log_h = h.max(1).next_power_of_two().trailing_zeros() as usize;
            let slice: &[Challenge<SC>] = if shared_eval_point.len() >= log_h {
                &shared_eval_point[shared_eval_point.len() - log_h..]
            } else {
                shared_eval_point
            };
            unsafe { reinterpret_vec::<Challenge<SC>, InnerChallenge>(slice.to_vec()) }
        })
        .collect();
    let prep_chip_traces: Vec<crate::jagged_pcs::jagged::ChipTraceView> = preprocessed_named
        .iter()
        .map(|(name, pm)| {
            let pm_inner: crate::multilinear::PaddedMle<InnerVal> = unsafe {
                core::mem::transmute_copy::<
                    crate::multilinear::PaddedMle<Val<SC>>,
                    crate::multilinear::PaddedMle<InnerVal>,
                >(&core::mem::ManuallyDrop::new(pm.clone()))
            };
            (name.clone(), pm_inner)
        })
        .collect();
    let prep_claims_inner: Vec<Vec<InnerChallenge>> = preprocessed_claims
        .into_iter()
        .map(|v| unsafe { reinterpret_vec::<Challenge<SC>, InnerChallenge>(v) })
        .collect();

    struct TraceRound<MT: p3_commit::Mmcs<InnerVal>> {
        chip_traces: Vec<crate::jagged_pcs::jagged::ChipTraceView>,
        r_row_per_chip: Vec<Vec<InnerChallenge>>,
        claims: Vec<Vec<InnerChallenge>>,
        precomputed: crate::jagged_pcs::jagged::PrecomputedJaggedCommitGeneric<MT>,
    }
    let trace_rounds: Vec<TraceRound<<SC as WhirRing>::WhirMmcs>> = if preceding.is_empty() {
        vec![TraceRound {
            chip_traces,
            r_row_per_chip,
            claims: pre_y_inner,
            precomputed: precomputed_commit,
        }]
    } else {
        let (indices, precomputed): (Vec<_>, Vec<_>) = preceding.into_iter().unzip();
        let layout =
            super::round_layout::TraceRoundLayout::from_round_indices(chips.len(), indices);
        assert_eq!(
            layout.preceding().len(),
            precomputed.len(),
            "prove_trusted_evaluations: a trace round before the main round names no chip",
        );
        let mut claims: Vec<Option<Vec<InnerChallenge>>> =
            pre_y_inner.into_iter().map(Some).collect();
        let mut round = |indices: &[usize], precomputed| TraceRound {
            chip_traces: indices.iter().map(|&i| chip_traces[i].clone()).collect(),
            r_row_per_chip: indices.iter().map(|&i| r_row_per_chip[i].clone()).collect(),
            claims: indices
                .iter()
                .map(|&i| claims[i].take().expect("each chip is opened in one round"))
                .collect(),
            precomputed,
        };
        let mut rounds: Vec<_> = layout
            .preceding()
            .iter()
            .zip(precomputed)
            .map(|(indices, precomputed)| round(indices.as_slice(), precomputed))
            .collect();
        rounds.push(round(layout.main_indices(), precomputed_commit));
        rounds
    };
    for round in trace_rounds.iter() {
        debug_assert!(
            round.chip_traces.iter().map(|(name, _)| name).eq(round
                .precomputed
                .packing
                .chip_infos
                .iter()
                .map(|info| &info.name)),
            "prove_trusted_evaluations: a main round opens other chips than it committed",
        );
    }

    let mut rounds: Vec<crate::jagged_pcs::jagged::JaggedOpenRound<'_, _>> =
        Vec::with_capacity(1 + trace_rounds.len());
    if !prep_chip_traces.is_empty() {
        rounds.push(crate::jagged_pcs::jagged::JaggedOpenRound {
            chip_traces: &prep_chip_traces,
            r_row_per_chip: &prep_r_row_per_chip,
            claims: prep_claims_inner,
            precomputed: preprocessed_commit,
        });
    }
    for round in trace_rounds.iter() {
        rounds.push(crate::jagged_pcs::jagged::JaggedOpenRound {
            chip_traces: &round.chip_traces,
            r_row_per_chip: &round.r_row_per_chip,
            claims: round.claims.clone(),
            precomputed: &round.precomputed,
        });
    }
    let zk_claims: &[crate::zk_mask::ZkCellClaim<InnerChallenge>] = unsafe {
        core::slice::from_raw_parts(
            zk_claims.as_ptr() as *const crate::zk_mask::ZkCellClaim<InnerChallenge>,
            zk_claims.len(),
        )
    };
    <SC as WhirRing>::prove_jagged_open_zk(z_row, rounds, zk_claims, challenger)
}
