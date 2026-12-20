//! WHIR call site for the final wrap recursion stage.
//!
//! Consumes
//! [`zkm_pcs::shard_level::shard_proof::JaggedShardProof`]
//! and dispatches to
//! [`crate::shard::JaggedShardVerifier::verify_shard`].
//!
//! Wrap is the terminal stage: it verifies a single recursive proof
//! (the root of the recursion tree), asserts its root public values
//! are valid, and commits them to the output stream.

use std::borrow::Borrow;

use p3_field::PrimeCharacteristicRing;
use serde::{Deserialize, Serialize};
use zkm_pcs::air::MachineAir;
use zkm_pcs::{
    shard_level::shard_proof::JaggedShardProof, InnerChallenge, InnerVal, StarkVerifyingKey,
};
use zkm_recursion_compiler::ir::{Builder, Felt};
use zkm_recursion_core::stark::zkm_imm_wrap_vk_mode;
use zkm_recursion_core::air::RecursionPublicValues;
use zkm_recursion_core::DIGEST_SIZE;

use crate::{
    hash::{FieldHasher, FieldHasherVariable},
    machine::{
        compress::PublicValuesOutputDigest, recursion_public_values_digest,
        root_public_values_digest, RootPublicValues, ZKMMerkleProofVerifier,
        ZKMMerkleProofWitnessValues, ZKMMerkleProofWitnessVariable,
    },
    CircuitConfig, KoalaBearFriParametersVariable, VerifyingKeyVariable,
};

/// Witness values for the wrap stage — host-side input.
#[derive(Clone, Serialize, Deserialize)]
#[serde(bound(
    serialize = "StarkVerifyingKey<SC>: Serialize, ZKMMerkleProofWitnessValues<SC>: Serialize",
    deserialize = "StarkVerifyingKey<SC>: for<'d> Deserialize<'d>, ZKMMerkleProofWitnessValues<SC>: for<'d> Deserialize<'d>"
))]
pub struct ZKMWrapWitnessValues<
    SC: zkm_pcs::StarkGenericConfig + FieldHasher<p3_koala_bear::KoalaBear>,
> {
    /// Single `(vk, root-proof)` pair to wrap.
    pub vks_and_proofs: Vec<(StarkVerifyingKey<SC>, JaggedShardProof<InnerVal, InnerChallenge>)>,
    /// vk-merkle witness binding the input VK against the canonical
    /// vk_root.
    pub vk_merkle_data: ZKMMerkleProofWitnessValues<SC>,
}

pub struct ZKMWrapWitnessVariable<
    C: CircuitConfig<F = p3_koala_bear::KoalaBear>,
    SC: FieldHasherVariable<C> + KoalaBearFriParametersVariable<C>,
> {
    pub vks_and_proofs: Vec<(
        VerifyingKeyVariable<C, SC>,
        (
            [Felt<C::F>; 8],
            Vec<Felt<C::F>>,
            zkm_pcs::shard_level::types::LogupGkrProof<
                Felt<C::F>,
                zkm_recursion_compiler::ir::Ext<C::F, C::EF>,
            >,
            zkm_pcs::shard_level::types::PartialSumcheckProof<
                zkm_recursion_compiler::ir::Ext<C::F, C::EF>,
            >,
            crate::shard_level_witness::LiftedEvalProof<C>,
            crate::chip_opened_values::JaggedShardOpenedValuesVariable<C>,
            crate::shard_level_witness::ShardRoundsWitness<C>,
        ),
    )>,
    /// per-input per-chip log heights.
    pub chip_heights_per_input: Vec<std::collections::BTreeMap<String, usize>>,
    /// vk-merkle witness — in-circuit cousin of
    /// [`ZKMWrapWitnessValues::vk_merkle_data`].
    pub vk_merkle_data: ZKMMerkleProofWitnessVariable<C, SC>,
}

/// Verify the single-proof input at the wrap (terminal) stage.
///
/// Terminal-stage single-proof verify over
/// the whir shard proof shape.
///
/// The key tree's root is bound to the `vk_root` the verified proof's public
/// values carry, except for the stage that carries its digest: it pins the
/// key it verifies as a constant, and its one-leaf key tree only gives the
/// witness its shape.
pub fn verify_wrap_jagged<C, SC, A>(
    builder: &mut Builder<C>,
    input: ZKMWrapWitnessVariable<C, SC>,
    machine: &zkm_pcs::StarkMachine<SC, A>,
    value_assertions: bool,
    max_log_row_count: usize,
    output_digest_kind: PublicValuesOutputDigest,
) where
    SC: KoalaBearFriParametersVariable<C, Val = InnerVal>
        + FieldHasherVariable<C>
        + crate::hash::FieldHasher<p3_koala_bear::KoalaBear>,
    <SC as FieldHasherVariable<C>>::DigestVariable: IntoIterator<Item = Felt<C::F>>,
    SC::FriChallengerVariable: crate::challenger::FieldChallengerVariable<C, C::Bit>,
    C: CircuitConfig<F = InnerVal, EF = InnerChallenge>,
    A: MachineAir<SC::Val>
        + for<'b> p3_air::Air<crate::constraint_folder::ShardConstraintFolder<'b, C>>,
{
    let ZKMWrapWitnessVariable { vks_and_proofs, chip_heights_per_input, vk_merkle_data } = input;

    let vk_root = vk_merkle_data.root;
    let vk_hashes: Vec<_> = vks_and_proofs.iter().map(|(vk, _)| vk.hash(builder)).collect();
    ZKMMerkleProofVerifier::verify(builder, vk_hashes, vk_merkle_data, value_assertions);

    let vk_root = (!matches!(output_digest_kind, PublicValuesOutputDigest::Carried))
        .then(|| SC::digest_public_felts(builder, &vk_root));
    let [(vk_legacy, proof_tuple)] = vks_and_proofs.try_into().ok().unwrap();
    verify_wrap_jagged_core::<C, SC, A>(
        builder,
        vk_legacy,
        proof_tuple,
        chip_heights_per_input,
        machine,
        max_log_row_count,
        output_digest_kind,
        vk_root,
    );
}

/// The merkle-free shard-verify core, generic over the challenger +
/// Bit + vk-digest type. The recursion layer reaches it via
/// `verify_wrap_jagged` (which prepends the vk-merkle bind); the gnark OUTER
/// layer (`build_outer_circuit`, OuterConfig/OuterSC) calls it directly — no
/// merkle (binding is commit/pc_start + public vkey_hash).
#[allow(clippy::too_many_arguments)]
pub fn verify_wrap_jagged_core<C, SC, A>(
    builder: &mut Builder<C>,
    vk_legacy: VerifyingKeyVariable<C, SC>,
    proof_tuple: (
        [Felt<C::F>; 8],
        Vec<Felt<C::F>>,
        zkm_pcs::shard_level::types::LogupGkrProof<
            Felt<C::F>,
            zkm_recursion_compiler::ir::Ext<C::F, C::EF>,
        >,
        zkm_pcs::shard_level::types::PartialSumcheckProof<
            zkm_recursion_compiler::ir::Ext<C::F, C::EF>,
        >,
        crate::shard_level_witness::LiftedEvalProof<C>,
        crate::chip_opened_values::JaggedShardOpenedValuesVariable<C>,
        crate::shard_level_witness::ShardRoundsWitness<C>,
    ),
    chip_heights_per_input: Vec<std::collections::BTreeMap<String, usize>>,
    machine: &zkm_pcs::StarkMachine<SC, A>,
    max_log_row_count: usize,
    output_digest_kind: PublicValuesOutputDigest,
    vk_root: Option<[Felt<C::F>; DIGEST_SIZE]>,
) where
    SC: KoalaBearFriParametersVariable<C, Val = InnerVal> + FieldHasherVariable<C>,
    SC::FriChallengerVariable: crate::challenger::FieldChallengerVariable<C, C::Bit>,
    C: CircuitConfig<F = InnerVal, EF = InnerChallenge>,
    A: MachineAir<SC::Val>
        + for<'b> p3_air::Air<crate::constraint_folder::ShardConstraintFolder<'b, C>>,
{
    verify_wrap_jagged_core_with::<C, SC, A>(
        builder,
        vk_legacy,
        proof_tuple,
        chip_heights_per_input,
        machine,
        max_log_row_count,
        output_digest_kind,
        vk_root,
        None,
    );
}

/// The shape of a zk child ([`crate::zk::shard::ZkShardShape`]); without the
/// `zk` feature no child is one.
#[cfg(feature = "zk")]
pub type ZkChildShape = crate::zk::shard::ZkShardShape;
#[cfg(not(feature = "zk"))]
pub type ZkChildShape = core::convert::Infallible;

/// Verifies a zk compressed proof of the shape `shape` under the key whose
/// digest is `key_digest`, and commits its root statement.  The zk compress
/// key is in no key map: the program pins it, so the key of this program
/// stands for it.
#[cfg(feature = "zk")]
pub fn verify_zk_wrap<C, SC, A>(
    builder: &mut Builder<C>,
    input: ZKMWrapWitnessVariable<C, SC>,
    machine: &zkm_pcs::StarkMachine<SC, A>,
    max_log_row_count: usize,
    key_digest: [InnerVal; DIGEST_SIZE],
    shape: &ZkChildShape,
) where
    SC: KoalaBearFriParametersVariable<
            C,
            DigestVariable = [Felt<p3_koala_bear::KoalaBear>; 8],
            Val = InnerVal,
        > + FieldHasherVariable<C, DigestVariable = [Felt<p3_koala_bear::KoalaBear>; 8]>
        + crate::hash::FieldHasher<p3_koala_bear::KoalaBear>,
    SC::FriChallengerVariable: crate::challenger::FieldChallengerVariable<C, C::Bit>,
    C: CircuitConfig<F = InnerVal, EF = InnerChallenge>,
    A: MachineAir<SC::Val>
        + for<'b> p3_air::Air<crate::constraint_folder::ShardConstraintFolder<'b, C>>,
{
    let ZKMWrapWitnessVariable { vks_and_proofs, chip_heights_per_input, vk_merkle_data: _ } =
        input;
    let [(vk, proof_tuple)] = vks_and_proofs.try_into().ok().unwrap();
    for (limb, expected) in vk.hash(builder).into_iter().zip(key_digest) {
        builder.assert_felt_eq(limb, expected);
    }
    verify_wrap_jagged_core_with::<C, SC, A>(
        builder,
        vk,
        proof_tuple,
        chip_heights_per_input,
        machine,
        max_log_row_count,
        PublicValuesOutputDigest::Root,
        None,
        Some(shape),
    );
}

/// [`verify_wrap_jagged_core`], and with `zk` the verification of a zk
/// compressed child of that shape ([`crate::zk::shard::verify_zk_shard`]).
#[allow(clippy::too_many_arguments)]
pub fn verify_wrap_jagged_core_with<C, SC, A>(
    builder: &mut Builder<C>,
    vk_legacy: VerifyingKeyVariable<C, SC>,
    proof_tuple: (
        [Felt<C::F>; 8],
        Vec<Felt<C::F>>,
        zkm_pcs::shard_level::types::LogupGkrProof<
            Felt<C::F>,
            zkm_recursion_compiler::ir::Ext<C::F, C::EF>,
        >,
        zkm_pcs::shard_level::types::PartialSumcheckProof<
            zkm_recursion_compiler::ir::Ext<C::F, C::EF>,
        >,
        crate::shard_level_witness::LiftedEvalProof<C>,
        crate::chip_opened_values::JaggedShardOpenedValuesVariable<C>,
        crate::shard_level_witness::ShardRoundsWitness<C>,
    ),
    chip_heights_per_input: Vec<std::collections::BTreeMap<String, usize>>,
    machine: &zkm_pcs::StarkMachine<SC, A>,
    max_log_row_count: usize,
    output_digest_kind: PublicValuesOutputDigest,
    vk_root: Option<[Felt<C::F>; DIGEST_SIZE]>,
    zk: Option<&ZkChildShape>,
) where
    SC: KoalaBearFriParametersVariable<C, Val = InnerVal> + FieldHasherVariable<C>,
    SC::FriChallengerVariable: crate::challenger::FieldChallengerVariable<C, C::Bit>,
    C: CircuitConfig<F = InnerVal, EF = InnerChallenge>,
    A: MachineAir<SC::Val>
        + for<'b> p3_air::Air<crate::constraint_folder::ShardConstraintFolder<'b, C>>,
{
    assert_eq!(
        max_log_row_count,
        machine.max_log_row_count(),
        "a child proof is verified at the row cube of the machine that proved it"
    );
    let jagged_vk = crate::shard_proof_variable_lift::build_verifying_key_variable::<C, SC>(
        builder, &vk_legacy,
    );
    let (
        main_commit,
        public_values_raw,
        logup_gkr_proof,
        zerocheck_proof,
        evaluation_proof,
        proof_opened_values,
        rounds_witness,
    ) = proof_tuple;
    assert!(
        rounds_witness.preceding.is_empty(),
        "a recursion shard proof commits no trace round before its main round"
    );

    let chip_names: Vec<String> =
        logup_gkr_proof.logup_evaluations.chip_openings.keys().cloned().collect();

    let mut shard_chips: Vec<&zkm_pcs::MachineChip<SC, A>> = machine
        .chips()
        .iter()
        .filter(|c| chip_names.iter().any(|n| n.as_str() == c.name()))
        .collect();
    shard_chips.sort_by(|a, b| {
        MachineAir::<<SC as zkm_pcs::StarkGenericConfig>::Val>::name(*a)
            .cmp(&MachineAir::<<SC as zkm_pcs::StarkGenericConfig>::Val>::name(*b))
    });
    use p3_air::BaseAir;
    let prep_widths: Vec<usize> = {
        let mut dims: Vec<(String, usize)> = machine
            .chips()
            .iter()
            .filter_map(|c| {
                let w =
                    p3_air::BaseAir::<<SC as zkm_pcs::StarkGenericConfig>::Val>::preprocessed_width(
                        c,
                    );
                (w > 0)
                    .then(|| (MachineAir::<<SC as zkm_pcs::StarkGenericConfig>::Val>::name(c), w))
            })
            .collect();
        dims.sort_by(|a, b| a.0.cmp(&b.0));
        dims.into_iter().map(|(_, w)| w).collect()
    };
    let main_widths: Vec<usize> = shard_chips
        .iter()
        .map(|c| BaseAir::<<SC as zkm_pcs::StarkGenericConfig>::Val>::width(*c))
        .collect();
    let column_counts_by_round: Vec<Vec<usize>> = if prep_widths.is_empty() {
        vec![main_widths]
    } else {
        vec![prep_widths.clone(), main_widths]
    };
    let preceding_commitments: Vec<([Felt<C::F>; 8], [Felt<C::F>; 8])> = if prep_widths.is_empty() {
        Vec::new()
    } else {
        vec![(rounds_witness.preprocessed_raw_commit, jagged_vk.preprocessed_commit)]
    };

    let chip_height_felts_pre: Vec<Felt<C::F>> = {
        let mut hs: Vec<Felt<C::F>> = rounds_witness.preprocessed_row_counts.clone();
        hs.extend(crate::shard_proof_variable_lift::chip_height_felts_from_opened_degrees::<C>(
            builder,
            &chip_names,
            &proof_opened_values,
        ));
        hs
    };

    use crate::shard_level_witness::LiftedEvalProof;
    let mut outer_pack_info: Option<(usize, usize)> = None;
    let whir_evaluation_proof_var = match &evaluation_proof {
        crate::shard_level_witness::LiftedEvalProof::WhirBundle {
            host,
            whir_proof,
            sumcheck,
            jagged_eval,
            expected_eval,
            commit_root,
            modified_commitment,
        } => <SC as FieldHasherVariable<C>>::lift_whir_bundle_dispatch(
            builder,
            host,
            whir_proof.as_ref().clone(),
            whir_proof.batch_evaluations.clone(),
            sumcheck.clone(),
            jagged_eval.clone(),
            *expected_eval,
            *commit_root,
            *modified_commitment,
            &preceding_commitments,
            &rounds_witness.padding_heights,
            max_log_row_count,
            &column_counts_by_round,
            None,
            Some(&chip_height_felts_pre),
        ),
        LiftedEvalProof::WhirBundleBlake3 {
            host,
            whir_proof,
            sumcheck,
            jagged_eval,
            expected_eval,
            commit_root,
            preceding_roots,
            main_commitment,
        } => {
            let vk_preprocessed_root = (!prep_widths.is_empty()).then_some(vk_legacy.commitment);
            <SC as FieldHasherVariable<C>>::lift_whir_bundle_blake3_dispatch(
                builder,
                host,
                whir_proof.as_ref().clone(),
                sumcheck.clone(),
                jagged_eval.clone(),
                *expected_eval,
                *commit_root,
                *main_commitment,
                preceding_roots,
                vk_preprocessed_root,
                &[],
                &rounds_witness.padding_heights,
                max_log_row_count,
                &column_counts_by_round,
                Some(&chip_height_felts_pre),
            )
        }
        LiftedEvalProof::OuterBundle {
            host,
            whir_proof,
            sumcheck,
            jagged_eval,
            expected_eval,
            commit_root,
            preceding_roots,
        } => {
            let limbs = crate::challenger::split_32(builder, commit_root[0], 4);
            for (limb, observed) in limbs.iter().zip(main_commit.iter()) {
                builder.assert_felt_eq(*limb, *observed);
            }
            for observed in main_commit.iter().skip(limbs.len()) {
                builder.assert_felt_eq(*observed, C::F::ZERO);
            }
            outer_pack_info = Some((
                host.packing.offsets.len().saturating_sub(1),
                host.packing.padding_heights.iter().map(|p| p.len()).sum::<usize>(),
            ));
            <SC as FieldHasherVariable<C>>::lift_outer_bundle_dispatch(
                builder,
                host,
                whir_proof.clone(),
                sumcheck.clone(),
                jagged_eval.clone(),
                *expected_eval,
                *commit_root,
                preceding_roots,
                max_log_row_count,
                &column_counts_by_round,
                None,
                <SC as FieldHasherVariable<C>>::vk_outer_cap(vk_legacy.commitment),
            )
        }
    };
    let empty_heights_wrap = std::collections::BTreeMap::<String, usize>::new();
    let chip_heights_for_input = chip_heights_per_input.first().unwrap_or(&empty_heights_wrap);
    let chip_height_bits = <SC as FieldHasherVariable<C>>::chip_height_bits_dispatch(
        builder,
        &chip_names,
        &proof_opened_values,
        chip_heights_for_input,
        max_log_row_count,
    );
    let chip_metadata = crate::shard::JaggedShardVerifier::<
        crate::whir_circuit::RecursiveStackedWhirVerifier<SC>,
    >::chip_metadata_from_chips::<SC, A>(&shard_chips);
    let insertion_points = crate::shard::JaggedShardVerifier::<
        crate::whir_circuit::RecursiveStackedWhirVerifier<SC>,
    >::insertion_points_from_column_counts(&column_counts_by_round);
    let whir_pv = crate::shard_proof_variable_lift::assemble_jagged_shard_proof_variable::<C, SC, _>(
        main_commit,
        Vec::new(),
        public_values_raw.clone(),
        &logup_gkr_proof,
        &zerocheck_proof,
        whir_evaluation_proof_var,
        chip_height_bits,
    );
    let opened_values = proof_opened_values;
    let eval_public_values_fn = super::compress_jagged::noop_eval_public_values_fn::<C>();
    let wrap_real_num_cols: usize = {
        let widths: usize = column_counts_by_round.iter().flatten().sum::<usize>();
        let witness_pads: usize =
            rounds_witness.padding_heights.iter().map(|p| p.len()).sum::<usize>();
        match outer_pack_info {
            Some((total_cols, packing_pads)) => zkm_pcs::jagged_pcs::jagged_column_count(
                total_cols,
                widths,
                packing_pads,
                None,
                "wrap",
            ),
            None => widths + witness_pads,
        }
    };
    let jagged_evaluator_fn = super::compress_jagged::real_jagged_evaluator_fn::<
        C,
        SC::FriChallengerVariable,
    >(builder, wrap_real_num_cols);
    let mut challenger = machine.config().challenger_variable(builder);

    {
        use crate::challenger::CanObserveVariable;
        let num_pv = machine.num_pv_elts();
        vk_legacy.observe_into(builder, &mut challenger);
        for &pv in public_values_raw[0..num_pv].iter() {
            CanObserveVariable::observe(&mut challenger, builder, pv);
        }
    }

    let lsh = match &evaluation_proof {
        LiftedEvalProof::WhirBundle { host, .. } => host.commit.log_stacking_height,
        LiftedEvalProof::WhirBundleBlake3 { host, .. } => host.commit.log_stacking_height,
        LiftedEvalProof::OuterBundle { host, .. } => host.commit.log_stacking_height,
    };
    match zk {
        None => {
            let whir_verifier = crate::shard::JaggedShardVerifier::<
                crate::whir_circuit::RecursiveStackedWhirVerifier<SC>,
            > {
                stacked_pcs_verifier:
                    crate::recursive_stacked_pcs::RecursiveStackedPcsVerifier::new(
                        crate::whir_circuit::RecursiveStackedWhirVerifier::<SC> {
                            config: zkm_pcs::whir::jagged::whir_config_for_profile(
                                <SC as crate::KoalaBearFriParameters>::WHIR_PROFILE,
                                lsh as usize,
                            ),
                            log_stacking_height: lsh,
                            _hasher: core::marker::PhantomData,
                        },
                        lsh,
                    ),
                max_log_row_count,
            };
            whir_verifier.verify_shard::<C, SC, A, SC::FriChallengerVariable, SC, _, _>(
                builder,
                &jagged_vk,
                &whir_pv,
                &shard_chips,
                &chip_metadata,
                &opened_values,
                &insertion_points,
                &mut challenger,
                machine.num_pv_elts(),
                eval_public_values_fn,
                jagged_evaluator_fn,
                None,
                &zkm_pcs::shard_level::round_layout::TraceRoundLayout::from_round_indices(
                    shard_chips.len(),
                    Vec::new(),
                ),
            );
        }
        #[cfg(feature = "zk")]
        Some(shape) => {
            let whir = crate::zk::whir::RecursiveZkWhirVerifier::<SC>::new(
                zkm_pcs::whir::jagged::whir_config_for_profile(
                    <SC as crate::KoalaBearFriParameters>::WHIR_PROFILE,
                    lsh as usize,
                ),
                lsh as usize,
            );
            crate::zk::shard::verify_zk_shard::<C, SC, A, SC::FriChallengerVariable, SC, _, _>(
                builder,
                &whir,
                max_log_row_count,
                &whir_pv,
                &shard_chips,
                &chip_metadata,
                &opened_values,
                &insertion_points,
                &mut challenger,
                eval_public_values_fn,
                jagged_evaluator_fn,
                &zkm_pcs::shard_level::round_layout::TraceRoundLayout::from_round_indices(
                    shard_chips.len(),
                    Vec::new(),
                ),
                shape,
            );
        }
        #[cfg(not(feature = "zk"))]
        Some(never) => match *never {},
    }

    let public_values: &RootPublicValues<Felt<C::F>> = public_values_raw.as_slice().borrow();
    let mut inner = public_values.inner;

    builder.assert_felt_eq(inner.is_complete, C::F::ONE);

    if let Some(vk_root) = vk_root {
        for (expected, actual) in vk_root.iter().zip(inner.vk_root.iter()) {
            builder.assert_felt_eq(*expected, *actual);
        }
    }

    match output_digest_kind {
        PublicValuesOutputDigest::Root => {
            let expected = root_public_values_digest::<C, SC>(builder, &inner);
            for (value, recomputed) in inner.digest.iter().copied().zip(expected) {
                builder.assert_felt_eq(value, recomputed);
            }
            inner.digest = expected;
        }
        PublicValuesOutputDigest::ReduceToRoot => {
            let expected = recursion_public_values_digest::<C, SC>(builder, &inner);
            for (value, recomputed) in inner.digest.iter().copied().zip(expected) {
                builder.assert_felt_eq(value, recomputed);
            }
            inner.digest = root_public_values_digest::<C, SC>(builder, &inner);
        }
        PublicValuesOutputDigest::ReduceToRootStatement => {
            let expected = recursion_public_values_digest::<C, SC>(builder, &inner);
            for (value, recomputed) in inner.digest.iter().copied().zip(expected) {
                builder.assert_felt_eq(value, recomputed);
            }
            inner.digest = root_public_values_digest::<C, SC>(builder, &inner);
            let zero: Felt<C::F> = builder.eval(C::F::ZERO);
            inner = inner.root_statement(zero);
        }
        PublicValuesOutputDigest::Reduce => {
            let expected = recursion_public_values_digest::<C, SC>(builder, &inner);
            for (value, recomputed) in inner.digest.iter().copied().zip(expected) {
                builder.assert_felt_eq(value, recomputed);
            }
            inner.digest = expected;
        }
        PublicValuesOutputDigest::Carried => {}
    }

    if zkm_imm_wrap_vk_mode() {
        SC::commit_recursion_public_values_imm_wrap_vk(
            builder,
            inner,
            vk_legacy.commitment,
            vk_legacy.pc_start,
        );
    } else {
        SC::commit_recursion_public_values(builder, inner);
    }

    let _zero: Felt<_> = builder.eval(C::F::ZERO);
}

/// Same as [`verify_wrap_jagged`], but returns the verified [`RecursionPublicValues`] before
/// committing so callers (e.g. the BLAKE3 statement bridge) can compute a custom output digest
/// and commit directly without consulting legacy `ZKM_IMM_WRAP_VK` mode.
pub fn verify_wrap_jagged_uncommitted<C, SC, A>(
    builder: &mut Builder<C>,
    input: ZKMWrapWitnessVariable<C, SC>,
    machine: &zkm_pcs::StarkMachine<SC, A>,
    value_assertions: bool,
    max_log_row_count: usize,
    output_digest_kind: PublicValuesOutputDigest,
) -> RecursionPublicValues<Felt<C::F>>
where
    SC: KoalaBearFriParametersVariable<C, Val = InnerVal>
        + FieldHasherVariable<C>
        + crate::hash::FieldHasher<p3_koala_bear::KoalaBear>,
    <SC as FieldHasherVariable<C>>::DigestVariable: IntoIterator<Item = Felt<C::F>>,
    SC::FriChallengerVariable: crate::challenger::FieldChallengerVariable<C, C::Bit>,
    C: CircuitConfig<F = InnerVal, EF = InnerChallenge>,
    A: MachineAir<SC::Val>
        + for<'b> p3_air::Air<crate::constraint_folder::ShardConstraintFolder<'b, C>>,
{
    let ZKMWrapWitnessVariable { vks_and_proofs, chip_heights_per_input, vk_merkle_data } = input;
    let vk_root = vk_merkle_data.root;
    let vk_hashes: Vec<_> = vks_and_proofs.iter().map(|(vk, _)| vk.hash(builder)).collect();
    ZKMMerkleProofVerifier::verify(builder, vk_hashes, vk_merkle_data, value_assertions);

    let vk_root = (!matches!(output_digest_kind, PublicValuesOutputDigest::Carried))
        .then(|| SC::digest_public_felts(builder, &vk_root));
    let [(vk_legacy, proof_tuple)] = vks_and_proofs.try_into().ok().unwrap();
    verify_wrap_jagged_core_uncommitted::<C, SC, A>(
        builder,
        vk_legacy,
        proof_tuple,
        chip_heights_per_input,
        machine,
        max_log_row_count,
        output_digest_kind,
        vk_root,
        None,
    )
}

#[allow(clippy::too_many_arguments)]
pub fn verify_wrap_jagged_core_uncommitted<C, SC, A>(
    builder: &mut Builder<C>,
    vk_legacy: VerifyingKeyVariable<C, SC>,
    proof_tuple: (
        [Felt<C::F>; 8],
        Vec<Felt<C::F>>,
        zkm_pcs::shard_level::types::LogupGkrProof<
            Felt<C::F>,
            zkm_recursion_compiler::ir::Ext<C::F, C::EF>,
        >,
        zkm_pcs::shard_level::types::PartialSumcheckProof<
            zkm_recursion_compiler::ir::Ext<C::F, C::EF>,
        >,
        crate::shard_level_witness::LiftedEvalProof<C>,
        crate::chip_opened_values::JaggedShardOpenedValuesVariable<C>,
        crate::shard_level_witness::ShardRoundsWitness<C>,
    ),
    chip_heights_per_input: Vec<std::collections::BTreeMap<String, usize>>,
    machine: &zkm_pcs::StarkMachine<SC, A>,
    max_log_row_count: usize,
    output_digest_kind: PublicValuesOutputDigest,
    vk_root: Option<[Felt<C::F>; DIGEST_SIZE]>,
    zk: Option<&ZkChildShape>,
) -> RecursionPublicValues<Felt<C::F>>
where
    SC: KoalaBearFriParametersVariable<C, Val = InnerVal> + FieldHasherVariable<C>,
    SC::FriChallengerVariable: crate::challenger::FieldChallengerVariable<C, C::Bit>,
    C: CircuitConfig<F = InnerVal, EF = InnerChallenge>,
    A: MachineAir<SC::Val>
        + for<'b> p3_air::Air<crate::constraint_folder::ShardConstraintFolder<'b, C>>,
{
    assert_eq!(
        max_log_row_count,
        machine.max_log_row_count(),
        "a child proof is verified at the row cube of the machine that proved it"
    );
    let _ = chip_heights_per_input;
    let jagged_vk =
        crate::shard_proof_variable_lift::build_verifying_key_variable::<C, SC>(builder, &vk_legacy);
    let (
        main_commit,
        public_values_raw,
        logup_gkr_proof,
        zerocheck_proof,
        evaluation_proof,
        proof_opened_values,
        rounds_witness,
    ) = proof_tuple;
    assert!(
        rounds_witness.preceding.is_empty(),
        "a recursion shard proof commits no trace round before its main round"
    );

    let chip_names: Vec<String> =
        logup_gkr_proof.logup_evaluations.chip_openings.keys().cloned().collect();

    let mut shard_chips: Vec<&zkm_pcs::MachineChip<SC, A>> = machine
        .chips()
        .iter()
        .filter(|c| chip_names.iter().any(|n| n.as_str() == c.name()))
        .collect();
    shard_chips.sort_by(|a, b| {
        MachineAir::<<SC as zkm_pcs::StarkGenericConfig>::Val>::name(*a).cmp(&MachineAir::<
            <SC as zkm_pcs::StarkGenericConfig>::Val,
        >::name(
            *b
        ))
    });
    use p3_air::BaseAir;
    let main_widths: Vec<usize> = shard_chips
        .iter()
        .map(|c| BaseAir::<<SC as zkm_pcs::StarkGenericConfig>::Val>::width(*c))
        .collect();
    let prep_widths: Vec<usize> = {
        let mut dims: Vec<(String, usize)> = machine
            .chips()
            .iter()
            .filter_map(|c| {
                let w =
                    p3_air::BaseAir::<<SC as zkm_pcs::StarkGenericConfig>::Val>::preprocessed_width(
                        c,
                    );
                (w > 0).then(|| {
                    (MachineAir::<<SC as zkm_pcs::StarkGenericConfig>::Val>::name(c), w)
                })
            })
            .collect();
        dims.sort_by(|a, b| a.0.cmp(&b.0));
        dims.into_iter().map(|(_, w)| w).collect()
    };
    let column_counts_by_round: Vec<Vec<usize>> = if prep_widths.is_empty() {
        vec![main_widths]
    } else {
        vec![prep_widths.clone(), main_widths]
    };

    let chip_height_felts_pre: Option<Vec<Felt<C::F>>> = Some({
        let mut hs: Vec<Felt<C::F>> = rounds_witness.preprocessed_row_counts.clone();
        hs.extend(
            crate::shard_proof_variable_lift::chip_height_felts_from_opened_degrees::<C>(
                builder,
                &chip_names,
                &proof_opened_values,
            ),
        );
        hs
    });
    let jagged_vk_pre =
        crate::shard_proof_variable_lift::build_verifying_key_variable::<C, SC>(builder, &vk_legacy);
    let preceding_commitments: Vec<([Felt<C::F>; 8], [Felt<C::F>; 8])> = if prep_widths.is_empty() {
        Vec::new()
    } else {
        vec![(rounds_witness.preprocessed_raw_commit, jagged_vk_pre.preprocessed_commit)]
    };

    use crate::shard_level_witness::LiftedEvalProof;
    let (whir_evaluation_proof_var, pack_info) = match &evaluation_proof {
        LiftedEvalProof::WhirBundle {
            host,
            whir_proof,
            sumcheck,
            jagged_eval,
            expected_eval,
            commit_root,
            modified_commitment,
        } => {
            let pack_info = (
                host.packing.offsets.len().saturating_sub(1),
                host.packing.padding_heights.iter().map(|p| p.len()).sum::<usize>(),
            );
            let lifted = <SC as crate::hash::FieldHasherVariable<C>>::lift_whir_bundle_dispatch(
                builder,
                host,
                whir_proof.as_ref().clone(),
                whir_proof.batch_evaluations.clone(),
                sumcheck.clone(),
                jagged_eval.clone(),
                *expected_eval,
                *commit_root,
                *modified_commitment,
                &preceding_commitments,
                &rounds_witness.padding_heights,
                max_log_row_count,
                &column_counts_by_round,
                None,
                chip_height_felts_pre.as_deref(),
            );
            (lifted, pack_info)
        }
        LiftedEvalProof::WhirBundleBlake3 {
            host,
            whir_proof,
            sumcheck,
            jagged_eval,
            expected_eval,
            commit_root,
            preceding_roots,
            main_commitment,
        } => {
            let pack_info = (
                host.packing.offsets.len().saturating_sub(1),
                host.packing.padding_heights.iter().map(|p| p.len()).sum::<usize>(),
            );
            let vk_preprocessed_root = (!prep_widths.is_empty()).then_some(vk_legacy.commitment);
            let lifted =
                <SC as crate::hash::FieldHasherVariable<C>>::lift_whir_bundle_blake3_dispatch(
                    builder,
                    host,
                    whir_proof.as_ref().clone(),
                    sumcheck.clone(),
                    jagged_eval.clone(),
                    *expected_eval,
                    *commit_root,
                    *main_commitment,
                    preceding_roots,
                    vk_preprocessed_root,
                    &[],
                    &rounds_witness.padding_heights,
                    max_log_row_count,
                    &column_counts_by_round,
                    chip_height_felts_pre.as_deref(),
                );
            (lifted, pack_info)
        }
        LiftedEvalProof::OuterBundle { .. } => {
            unreachable!("uncommitted inner wrap never carries an OUTER (gnark) bundle")
        }
    };
    let chip_height_bits =
        crate::shard_proof_variable_lift::chip_height_bits_from_opened_degrees::<C>(
            builder,
            &chip_names,
            &proof_opened_values,
            max_log_row_count,
        );
    let chip_metadata = crate::shard::JaggedShardVerifier::<
        crate::whir_circuit::RecursiveStackedWhirVerifier<SC>,
    >::chip_metadata_from_chips::<SC, A>(&shard_chips);
    let insertion_points = crate::shard::JaggedShardVerifier::<
        crate::whir_circuit::RecursiveStackedWhirVerifier<SC>,
    >::insertion_points_from_column_counts(&column_counts_by_round);
    let whir_pv =
        crate::shard_proof_variable_lift::assemble_jagged_shard_proof_variable::<C, SC, _>(
            main_commit,
            Vec::new(),
            public_values_raw.clone(),
            &logup_gkr_proof,
            &zerocheck_proof,
            whir_evaluation_proof_var,
            chip_height_bits,
        );
    let eval_public_values_fn = super::compress_jagged::noop_eval_public_values_fn::<C>();
    let jagged_evaluator_fn =
        super::compress_jagged::real_jagged_evaluator_fn::<C, SC::FriChallengerVariable>(
            builder,
            {
                let widths: usize = column_counts_by_round.iter().flatten().sum::<usize>();
                let witness_pads: usize =
                    rounds_witness.padding_heights.iter().map(|p| p.len()).sum::<usize>();
                let (total_cols, packing_pads) = pack_info;
                zkm_pcs::jagged_pcs::jagged_column_count(
                    total_cols,
                    widths,
                    packing_pads,
                    Some(witness_pads),
                    "wrap",
                )
            },
        );
    let mut challenger = machine.config().challenger_variable(builder);
    {
        use crate::challenger::CanObserveVariable;
        let num_pv = machine.num_pv_elts();
        vk_legacy.observe_into(builder, &mut challenger);
        for &pv in public_values_raw[0..num_pv].iter() {
            CanObserveVariable::observe(&mut challenger, builder, pv);
        }
    }
    let lsh = match &evaluation_proof {
        LiftedEvalProof::WhirBundle { host, .. } => host.commit.log_stacking_height,
        LiftedEvalProof::WhirBundleBlake3 { host, .. } => host.commit.log_stacking_height,
        LiftedEvalProof::OuterBundle { .. } => unreachable!(),
    };
    let _ = zk;
    let whir_verifier = crate::shard::JaggedShardVerifier::<
        crate::whir_circuit::RecursiveStackedWhirVerifier<SC>,
    > {
        stacked_pcs_verifier: crate::recursive_stacked_pcs::RecursiveStackedPcsVerifier::new(
            crate::whir_circuit::RecursiveStackedWhirVerifier::<SC> {
                config: zkm_pcs::whir::jagged::whir_config_for_profile(
                    <SC as crate::KoalaBearFriParameters>::WHIR_PROFILE,
                    lsh as usize,
                ),
                log_stacking_height: lsh,
                _hasher: core::marker::PhantomData,
            },
            lsh,
        ),
        max_log_row_count,
    };
    whir_verifier.verify_shard::<C, SC, A, SC::FriChallengerVariable, SC, _, _>(
        builder,
        &jagged_vk,
        &whir_pv,
        &shard_chips,
        &chip_metadata,
        &proof_opened_values,
        &insertion_points,
        &mut challenger,
        machine.num_pv_elts(),
        eval_public_values_fn,
        jagged_evaluator_fn,
        None,
        &zkm_pcs::shard_level::round_layout::TraceRoundLayout::from_round_indices(
            shard_chips.len(),
            Vec::new(),
        ),
    );

    let public_values: &RootPublicValues<Felt<C::F>> = public_values_raw.as_slice().borrow();
    let mut inner = public_values.inner;

    builder.assert_felt_eq(inner.is_complete, C::F::ONE);

    if let Some(vk_root) = vk_root {
        for (expected, actual) in vk_root.iter().zip(inner.vk_root.iter()) {
            builder.assert_felt_eq(*expected, *actual);
        }
    }

    match output_digest_kind {
        PublicValuesOutputDigest::Root => {
            let expected = root_public_values_digest::<C, SC>(builder, &inner);
            for (value, recomputed) in inner.digest.iter().copied().zip(expected) {
                builder.assert_felt_eq(value, recomputed);
            }
            inner.digest = expected;
        }
        PublicValuesOutputDigest::ReduceToRoot => {
            let expected = recursion_public_values_digest::<C, SC>(builder, &inner);
            for (value, recomputed) in inner.digest.iter().copied().zip(expected) {
                builder.assert_felt_eq(value, recomputed);
            }
            inner.digest = root_public_values_digest::<C, SC>(builder, &inner);
        }
        PublicValuesOutputDigest::ReduceToRootStatement => {
            let expected = recursion_public_values_digest::<C, SC>(builder, &inner);
            for (value, recomputed) in inner.digest.iter().copied().zip(expected) {
                builder.assert_felt_eq(value, recomputed);
            }
            inner.digest = root_public_values_digest::<C, SC>(builder, &inner);
            let zero: Felt<C::F> = builder.eval(C::F::ZERO);
            inner = inner.root_statement(zero);
        }
        PublicValuesOutputDigest::Reduce => {
            let expected = recursion_public_values_digest::<C, SC>(builder, &inner);
            for (value, recomputed) in inner.digest.iter().copied().zip(expected) {
                builder.assert_felt_eq(value, recomputed);
            }
            inner.digest = expected;
        }
        PublicValuesOutputDigest::Carried => {}
    }

    inner
}

/// Domain tag hashed first into
/// [`ZKMWrapWitnessValues::shape_key`].
///
/// It keeps a wrap key distinct from a core or compress key even when the
/// fields hashed after it coincide; those keys open with
/// `CORE_SHAPE_KEY_DOMAIN` and `COMPRESS_SHAPE_KEY_DOMAIN`.  The value is
/// arbitrary and only has to differ from theirs.  Changing it changes every
/// wrap key, including the names of wrap programs in the on-disk program
/// cache.
const WRAP_SHAPE_KEY_DOMAIN: u32 = 0x3A_FE_BA_61;

impl<SC> ZKMWrapWitnessValues<SC>
where
    SC: zkm_pcs::WhirRing
        + zkm_pcs::StarkGenericConfig<Val = p3_koala_bear::KoalaBear, Challenge = InnerChallenge>
        + crate::hash::FieldHasher<p3_koala_bear::KoalaBear>,
    SC::Pcs: zkm_pcs::ZeroCommitment<SC>,
{
    /// Construct a dummy wrap witness for a given compress shape.
    /// Wrap takes a single `(vk, root-proof)` pair, so the input
    /// shape's first proof_shape drives the dummy proof construction.
    pub fn dummy<A>(
        machine: &zkm_pcs::StarkMachine<SC, A>,
        shape: &super::ZKMCompressWithVkeyShape,
    ) -> Self
    where
        A: zkm_pcs::air::MachineAir<p3_koala_bear::KoalaBear>
            + for<'b> p3_air::Air<zkm_pcs::folder::VerifierConstraintFolder<'b, SC>>,
    {
        let vks_and_proofs: Vec<_> = shape
            .compress_shape
            .proof_shapes
            .iter()
            .map(|proof_shape| {
                crate::stark::dummy_vk_and_shard_proof_rows::<_, A>(machine, &proof_shape.inner)
            })
            .collect();
        let vk_merkle_data = super::vkey_proof::ZKMMerkleProofWitnessValues::dummy(
            vks_and_proofs.len(),
            shape.merkle_tree_height,
        );
        Self { vks_and_proofs, vk_merkle_data }
    }

    /// Wrap program cache key covering witness layout and compile-time constants.
    ///
    /// For a fixed prover configuration and in the absence of hash collisions,
    /// equal keys must imply byte-identical wrap programs. Variable-length
    /// collections determine the witness layout; each verifying key's chip
    /// information and ordering and each proof's chip heights are compiled
    /// into the program as constants, so those are hashed by value.
    ///
    /// Review this key when changing `Witnessable::read` or `Witnessable::write`
    /// in `machine/witness.rs`, the shard-proof traversal in
    /// `shard_level_witness.rs`, or the verifier's program-generation logic.
    /// Any new input-dependent layout or compile-time constant must be covered
    /// here or by [`super::shape_signature::hash_shard_proof_structure`].
    pub fn shape_key(&self) -> u64 {
        use std::hash::{Hash, Hasher};
        let mut h = std::collections::hash_map::DefaultHasher::new();

        WRAP_SHAPE_KEY_DOMAIN.hash(&mut h);

        self.vks_and_proofs.len().hash(&mut h);
        for (vk, sp) in self.vks_and_proofs.iter() {
            vk.chip_information.len().hash(&mut h);
            for (name, domain, dims) in vk.chip_information.iter() {
                name.hash(&mut h);
                domain.log_size.hash(&mut h);
                domain.shift.hash(&mut h);
                dims.hash(&mut h);
            }
            let mut ordering: Vec<_> = vk.chip_ordering.iter().collect();
            ordering.sort();
            ordering.hash(&mut h);
            super::shape_signature::hash_shard_proof_structure(sp, &mut h);
            sp.chip_heights.hash(&mut h);
        }

        self.vk_merkle_data.vk_merkle_proofs.len().hash(&mut h);
        for proof in self.vk_merkle_data.vk_merkle_proofs.iter() {
            proof.path.len().hash(&mut h);
        }
        self.vk_merkle_data.values.len().hash(&mut h);

        h.finish()
    }
}
