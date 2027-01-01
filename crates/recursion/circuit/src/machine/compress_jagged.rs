//! The compose recursion stage: verifies a batch of
//! [`zkm_pcs::shard_level::shard_proof::JaggedShardProof`]s through
//! [`crate::shard::JaggedShardVerifier::verify_shard`] and aggregates
//! their public values.
//!
//! [`verify_compress_jagged`], per input:
//!
//!   1. assembles a [`crate::shard::JaggedShardProofVariable`] from
//!      the witnessed tuple of [`crate::shard_level_witness`] and the lifted
//!      jagged-PCS proof;
//!   2. builds the machine's wiring closures (`eval_public_values_fn`,
//!      `jagged_evaluator_fn`) from the compress chip set;
//!   3. verifies the shard, then folds its public values into the running
//!      accumulator.

use std::array;

use p3_koala_bear::KoalaBear;
use serde::{Deserialize, Serialize};
use zkm_pcs::{
    air::{MachineAir, POSEIDON_NUM_WORDS, PV_DIGEST_NUM_WORDS},
    shard_level::shard_proof::JaggedShardProof,
    InnerChallenge, InnerVal, StarkVerifyingKey, Word, DIGEST_SIZE,
};
use zkm_recursion_compiler::ir::{Builder, Ext, Felt, IrIter};
use zkm_recursion_core::air::{RecursionPublicValues, RECURSIVE_PROOF_NUM_PV_ELTS};

use zkm_primitives::types::RecursionProgramType;
use zkm_recursion_compiler::circuit::CircuitV2Builder;

use crate::hash::{FieldHasher, FieldHasherVariable};
use crate::jagged_circuit::{JaggedDimensionMetadata, JaggedSumcheckEvalProof};
use crate::machine::{
    ZKMMerkleProofVerifier, ZKMMerkleProofWitnessValues, ZKMMerkleProofWitnessVariable,
};
use crate::public_values_folder::RecursivePublicValuesConstraintFolder;
use crate::{CircuitConfig, KoalaBearFriParametersVariable, VerifyingKeyVariable};

/// Compress witness value type for the shard-level
/// proof shape — host-side input the prover packages and the
/// recursion harness threads through the witness layer.
///
/// Per-input `(vk, proof)` pairs plus the vk-merkle witness,
/// with each proof carried as a `JaggedShardProof`.
#[derive(Clone, Serialize, Deserialize)]
#[serde(bound(
    serialize = "StarkVerifyingKey<SC>: Serialize, ZKMMerkleProofWitnessValues<SC>: Serialize",
    deserialize = "StarkVerifyingKey<SC>: for<'d> Deserialize<'d>, ZKMMerkleProofWitnessValues<SC>: for<'d> Deserialize<'d>"
))]
pub struct ZKMCompressWitnessValues<SC: zkm_pcs::StarkGenericConfig + FieldHasher<KoalaBear>> {
    /// Per-input (vk, whir-proof) pairs to aggregate.
    pub vks_and_proofs: Vec<(StarkVerifyingKey<SC>, JaggedShardProof<InnerVal, InnerChallenge>)>,
    /// vk-merkle witness binding the vk_root used by the verifier to the
    /// allowed-VK set.
    /// vk_root is sourced from this witness rather than baked
    /// as a compile-time constant, so the compose program is independent
    /// of the vk_map root and vk_map regen is self-consistent.
    pub vk_merkle_data: ZKMMerkleProofWitnessValues<SC>,
    pub is_complete: bool,
}

/// Compress witness variable type — the in-circuit cousin of
/// [`ZKMCompressWitnessValues`].
///
/// The proof variable is the tuple `JaggedShardProof::read` returns
/// ([`crate::shard_level_witness`]): main commitment, public values,
/// LogUp-GKR proof, zerocheck proof, lifted evaluation proof, openings at z,
/// and the preprocessed round's inputs.
pub struct ZKMCompressWitnessVariable<
    C: CircuitConfig<F = KoalaBear>,
    SC: FieldHasherVariable<C> + KoalaBearFriParametersVariable<C>,
> {
    /// Per-input (vk, whir-proof-tuple) pairs.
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
    /// vk-merkle witness — the in-circuit cousin of
    /// [`ZKMCompressWitnessValues::vk_merkle_data`].
    pub vk_merkle_data: ZKMMerkleProofWitnessVariable<C, SC>,
    pub is_complete: Felt<C::F>,
}

/// Compress verifier over whir shard proofs.
/// Verify a batch of shard-level recursive proofs.
///
/// Per (vk, proof) in `vks_and_proofs`: assemble the
/// `JaggedShardProofVariable` from the witnessed tuple and the lifted
/// jagged-PCS proof, verify it with a `JaggedShardVerifier` built from the
/// machine, and fold its public values into the output.
///
/// The machine reference carries the bounds `verify_shard` needs:
/// `A: MachineAir<SC::Val>` and its constraint folders.
pub fn verify_compress_jagged<C, SC, A>(
    builder: &mut zkm_recursion_compiler::ir::Builder<C>,
    input: ZKMCompressWitnessVariable<C, SC>,
    machine: &zkm_pcs::StarkMachine<SC, A>,
    value_assertions: bool,
    kind: super::compress::PublicValuesOutputDigest,
    max_log_row_count: usize,
) where
    SC: KoalaBearFriParametersVariable<
            C,
            Val = zkm_pcs::InnerVal,
            DigestVariable = [Felt<zkm_pcs::InnerVal>; 8],
        > + FieldHasherVariable<C>,
    C: CircuitConfig<F = zkm_pcs::InnerVal, EF = zkm_pcs::InnerChallenge>,
    A: MachineAir<SC::Val>
        + for<'b> p3_air::Air<crate::constraint_folder::ShardConstraintFolder<'b, C>>,
{
    assert_eq!(
        max_log_row_count,
        machine.max_log_row_count(),
        "a child proof is verified at the row cube of the machine that proved it"
    );
    use std::borrow::BorrowMut;
    let ZKMCompressWitnessVariable { vks_and_proofs, vk_merkle_data, is_complete } = input;

    let vk_root = vk_merkle_data.root;
    let vk_hashes: Vec<_> = vks_and_proofs.iter().map(|(vk, _)| vk.hash(builder)).collect();
    ZKMMerkleProofVerifier::verify(builder, vk_hashes, vk_merkle_data, value_assertions);

    let mut _reduce_public_values_stream: Vec<Felt<C::F>> =
        (0..RECURSIVE_PROOF_NUM_PV_ELTS).map(|_| builder.uninit()).collect();
    let _compress_public_values: &mut RecursionPublicValues<Felt<C::F>> =
        _reduce_public_values_stream.as_mut_slice().borrow_mut();

    assert!(!vks_and_proofs.is_empty());

    let mut _zkm_vk_digest: [Felt<C::F>; DIGEST_SIZE] = array::from_fn(|_| builder.uninit());
    let mut _pc: Felt<C::F> = builder.uninit();
    let mut _shard: Felt<C::F> = builder.uninit();
    let mut _exit_code: Felt<C::F> = builder.uninit();
    let mut _execution_shard: Felt<C::F> = builder.uninit();
    let mut _committed_value_digest: [Word<Felt<C::F>>; PV_DIGEST_NUM_WORDS] =
        array::from_fn(|_| Word(array::from_fn(|_| builder.uninit())));
    let mut _deferred_proofs_digest: [Felt<C::F>; POSEIDON_NUM_WORDS] =
        array::from_fn(|_| builder.uninit());
    let mut _reconstruct_deferred_digest: [Felt<C::F>; POSEIDON_NUM_WORDS] =
        array::from_fn(|_| builder.uninit());
    let mut _global_chain: [Felt<C::F>; DIGEST_SIZE] = array::from_fn(|_| builder.uninit());
    let mut _init_addr_bits: [Felt<C::F>; 32] = array::from_fn(|_| builder.uninit());
    let mut _finalize_addr_bits: [Felt<C::F>; 32] = array::from_fn(|_| builder.uninit());
    use p3_field::PrimeCharacteristicRing;
    let mut _contains_execution_shard: Felt<C::F> = builder.eval(C::F::ZERO);
    let mut _global_sum: [Felt<C::F>; zkm_recursion_core::air::GLOBAL_SUM_NUM_ELTS] =
        array::from_fn(|_| builder.eval(C::F::ZERO));
    let mut _global_lookup_units: Felt<C::F> = builder.eval(C::F::ZERO);

    let _verify_pubvals: Vec<Vec<Felt<C::F>>> = vks_and_proofs
        .into_iter()
        .enumerate()
        .ir_par_map_collect::<Vec<_>, _, _>(builder, |builder, (_i, (vk_legacy, proof_tuple))| {
        let (
            main_commit,
            public_values,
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
        let _pubvals_for_aggregate: Vec<Felt<C::F>> = public_values.clone();

        let chip_names: Vec<String> =
            logup_gkr_proof.logup_evaluations.chip_openings.keys().cloned().collect();
        let mut shard_chips_pre: Vec<&zkm_pcs::MachineChip<SC, A>> = machine
            .chips()
            .iter()
            .filter(|c| chip_names.iter().any(|n| n.as_str() == c.name()))
            .collect();
        shard_chips_pre.sort_by(|a, b| {
            MachineAir::<<SC as zkm_pcs::StarkGenericConfig>::Val>::name(*a)
                .cmp(&MachineAir::<<SC as zkm_pcs::StarkGenericConfig>::Val>::name(*b))
        });
        use p3_air::BaseAir as _Base1;
        let _preprocessed_widths_pre: Vec<usize> = shard_chips_pre
            .iter()
            .map(|c| p3_air::BaseAir::<<SC as zkm_pcs::StarkGenericConfig>::Val>::preprocessed_width(*c))
            .collect();
        let main_widths_pre: Vec<usize> = shard_chips_pre
            .iter()
            .map(|c| _Base1::<<SC as zkm_pcs::StarkGenericConfig>::Val>::width(*c))
            .collect();
        let prep_widths_pre: Vec<usize> = {
            let mut dims: Vec<(String, usize)> = machine
                .chips()
                .iter()
                .filter_map(|c| {
                    let w = p3_air::BaseAir::<<SC as zkm_pcs::StarkGenericConfig>::Val>::preprocessed_width(c);
                    (w > 0).then(|| {
                        (MachineAir::<<SC as zkm_pcs::StarkGenericConfig>::Val>::name(c), w)
                    })
                })
                .collect();
            dims.sort_by(|a, b| a.0.cmp(&b.0));
            dims.into_iter().map(|(_, w)| w).collect()
        };
        let column_counts_by_round_pre: Vec<Vec<usize>> = if prep_widths_pre.is_empty() {
            vec![main_widths_pre]
        } else {
            vec![prep_widths_pre.clone(), main_widths_pre]
        };

        let chip_height_felts_pre: Option<Vec<Felt<C::F>>> = Some({
            let mut hs: Vec<Felt<C::F>> = rounds_witness.preprocessed_row_counts.clone();
            let main_hs =
                crate::shard_proof_variable_lift::chip_height_felts_from_opened_degrees::<C>(
                    builder,
                    &chip_names,
                    &proof_opened_values,
                );
            crate::shard_proof_variable_lift::bind_main_heights_to_preprocessed::<C>(
                builder,
                &{ let mut names: Vec<String> = machine.chips().iter().filter(|c| p3_air::BaseAir::<<SC as zkm_pcs::StarkGenericConfig>::Val>::preprocessed_width(*c) > 0).map(MachineAir::<<SC as zkm_pcs::StarkGenericConfig>::Val>::name).collect(); names.sort(); names },
                &rounds_witness.preprocessed_row_counts,
                &chip_names,
                &main_hs,
                <SC as crate::hash::FieldHasherVariable<C>>::jagged_hash_bind_in_circuit(),
            );
            hs.extend(main_hs);
            hs
        });
        let cps_heights: Option<&[Felt<C::F>]> = chip_height_felts_pre.as_deref();
        let jagged_vk_pre =
            crate::shard_proof_variable_lift::build_verifying_key_variable::<C, SC>(
                builder,
                &vk_legacy,
            );
        let preceding_commitments: Vec<([Felt<C::F>; 8], [Felt<C::F>; 8])> =
            if prep_widths_pre.is_empty() {
                Vec::new()
            } else {
                vec![(rounds_witness.preprocessed_raw_commit, jagged_vk_pre.preprocessed_commit)]
            };

        use crate::shard_level_witness::LiftedEvalProof;
        let whir_evaluation_proof_var = match &evaluation_proof {
            LiftedEvalProof::WhirBundle {
                host,
                whir_proof,
                sumcheck,
                jagged_eval,
                expected_eval,
                commit_root,
                modified_commitment,
            } => {
                crate::shard_level_witness::lift_jagged_bundle_generic::<C, SC, _>(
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
                    &column_counts_by_round_pre,
                    None,
                    cps_heights,
                )
            }
            LiftedEvalProof::OuterBundle { .. } => {
                unreachable!("compress path never carries an OUTER (gnark) bundle")
            }
        };

        let chip_height_bits =
            crate::shard_proof_variable_lift::chip_height_bits_from_opened_degrees::<C>(
                builder,
                &chip_names,
                &proof_opened_values,
                max_log_row_count,
            );

        let mut _shard_chips: Vec<&zkm_pcs::MachineChip<SC, A>> = machine
            .chips()
            .iter()
            .filter(|c| chip_names.iter().any(|n| n.as_str() == c.name()))
            .collect();
        _shard_chips.sort_by(|a, b| {
            MachineAir::<<SC as zkm_pcs::StarkGenericConfig>::Val>::name(*a)
                .cmp(&MachineAir::<<SC as zkm_pcs::StarkGenericConfig>::Val>::name(*b))
        });
        let _chip_metadata = crate::shard::JaggedShardVerifier::<
            crate::whir_circuit::RecursiveStackedWhirVerifier<SC>,
        >::chip_metadata_from_chips::<SC, A>(&_shard_chips);

        use p3_air::BaseAir;
        let _preprocessed_widths: Vec<usize> = _shard_chips
            .iter()
            .map(|c| p3_air::BaseAir::<<SC as zkm_pcs::StarkGenericConfig>::Val>::preprocessed_width(*c))
            .collect();
        let main_widths: Vec<usize> = _shard_chips
            .iter()
            .map(|c| BaseAir::<<SC as zkm_pcs::StarkGenericConfig>::Val>::width(*c))
            .collect();
        let _ = main_widths;
        let _column_counts_by_round: Vec<Vec<usize>> = column_counts_by_round_pre.clone();
        let _insertion_points = crate::shard::JaggedShardVerifier::<
            crate::whir_circuit::RecursiveStackedWhirVerifier<SC>,
        >::insertion_points_from_column_counts(&_column_counts_by_round);
        let whir_pv =
            crate::shard_proof_variable_lift::assemble_jagged_shard_proof_variable::<C, SC, _>(
                main_commit,
                Vec::new(),
                public_values,
                &logup_gkr_proof,
                &zerocheck_proof,
                whir_evaluation_proof_var,
                chip_height_bits,
            );

        let _jagged_vk =
            crate::shard_proof_variable_lift::build_verifying_key_variable::<C, SC>(
                builder,
                &vk_legacy,
            );

        let _eval_public_values_fn = noop_eval_public_values_fn::<C>();
        let _jagged_evaluator_fn = real_jagged_evaluator_fn::<C, SC::FriChallengerVariable>(
            builder,
            _column_counts_by_round.iter().flatten().sum::<usize>()
                + rounds_witness.padding_heights.iter().map(|p| p.len()).sum::<usize>(),
        );

        let _opened_values = proof_opened_values;

        let mut _challenger = machine.config().challenger_variable(builder);

        {
            use crate::challenger::CanObserveVariable;
            let num_pv = machine.num_pv_elts();
            vk_legacy.observe_into(builder, &mut _challenger);
            for &pv in _pubvals_for_aggregate[0..num_pv].iter() {
                CanObserveVariable::observe(&mut _challenger, builder, pv);
            }
        }

        let lsh = match &evaluation_proof {
            LiftedEvalProof::WhirBundle { host, .. } => host.commit.log_stacking_height,
            _ => unreachable!("whir proof variable implies a WhirBundle"),
        };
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
            &_jagged_vk,
            &whir_pv,
            &_shard_chips,
            &_chip_metadata,
            &_opened_values,
            &_insertion_points,
            &mut _challenger,
            machine.num_pv_elts(),
            _eval_public_values_fn,
            _jagged_evaluator_fn,
            None,
            &zkm_pcs::shard_level::round_layout::TraceRoundLayout::from_round_indices(
            _shard_chips.len(),
            Vec::new(),
        ),
        );

        _pubvals_for_aggregate
    });

    for (_i, public_values) in _verify_pubvals.into_iter().enumerate() {
        use std::borrow::Borrow;
        let _current_public_values: &zkm_recursion_core::air::RecursionPublicValues<Felt<C::F>> =
            public_values.as_slice().borrow();

        crate::machine::assert_recursion_public_values_valid::<C, SC>(
            builder,
            _current_public_values,
        );

        for (expected, actual) in vk_root.iter().zip(_current_public_values.vk_root.iter()) {
            builder.assert_felt_eq(*expected, *actual);
        }

        _exit_code = _current_public_values.exit_code;

        if _i == 0 {
            for (digest, current_digest, global_digest) in itertools::izip!(
                _reconstruct_deferred_digest.iter_mut(),
                _current_public_values.start_reconstruct_deferred_digest.iter(),
                _compress_public_values.start_reconstruct_deferred_digest.iter_mut(),
            ) {
                *digest = *current_digest;
                *global_digest = *current_digest;
            }

            for (digest, first_digest) in
                _zkm_vk_digest.iter_mut().zip(_current_public_values.zkm_vk_digest)
            {
                *digest = first_digest;
            }

            _compress_public_values.global_chain_start = _current_public_values.global_chain_start;
            _global_chain = _current_public_values.global_chain_start;
            _compress_public_values.global_h_star = _current_public_values.global_h_star;
            _compress_public_values.global_pow_witness = _current_public_values.global_pow_witness;

            _compress_public_values.start_pc = _current_public_values.start_pc;
            _pc = _current_public_values.start_pc;
            _compress_public_values.start_shard = _current_public_values.start_shard;
            _shard = _current_public_values.start_shard;
            _compress_public_values.start_execution_shard =
                _current_public_values.start_execution_shard;
            _execution_shard = _current_public_values.start_execution_shard;

            for (bit, (first_bit, current_bit)) in _init_addr_bits.iter_mut().zip(
                _compress_public_values
                    .previous_init_addr_bits
                    .iter_mut()
                    .zip(_current_public_values.previous_init_addr_bits.iter()),
            ) {
                *bit = *current_bit;
                *first_bit = *current_bit;
            }

            for (bit, (first_bit, current_bit)) in _finalize_addr_bits.iter_mut().zip(
                _compress_public_values
                    .previous_finalize_addr_bits
                    .iter_mut()
                    .zip(_current_public_values.previous_finalize_addr_bits.iter()),
            ) {
                *bit = *current_bit;
                *first_bit = *current_bit;
            }

            use itertools::Itertools;
            for (word, current_word) in _committed_value_digest
                .iter_mut()
                .zip_eq(_current_public_values.committed_value_digest.iter())
            {
                for (byte, current_byte) in word.0.iter_mut().zip_eq(current_word.0.iter()) {
                    *byte = *current_byte;
                }
            }
            for (digest, current_digest) in _deferred_proofs_digest
                .iter_mut()
                .zip_eq(_current_public_values.deferred_proofs_digest.iter())
            {
                *digest = *current_digest;
            }
        }

        use itertools::Itertools;
        use zkm_recursion_compiler::ir::SymbolicFelt;

        for (digest, current_digest) in _reconstruct_deferred_digest
            .iter()
            .zip_eq(_current_public_values.start_reconstruct_deferred_digest.iter())
        {
            builder.assert_felt_eq(*digest, *current_digest);
        }

        for (digest, current) in _zkm_vk_digest.iter().zip(_current_public_values.zkm_vk_digest) {
            builder.assert_felt_eq(*digest, current);
        }

        builder.assert_felt_eq(_pc, _current_public_values.start_pc);
        builder.assert_felt_eq(_shard, _current_public_values.start_shard);

        for (chain, current) in
            _global_chain.iter().zip_eq(_current_public_values.global_chain_start.iter())
        {
            builder.assert_felt_eq(*chain, *current);
        }
        builder.assert_felt_eq(
            _current_public_values.global_pow_witness
                * (_current_public_values.global_pow_witness
                    - _compress_public_values.global_pow_witness),
            C::F::ZERO,
        );
        for (h_star, current) in _compress_public_values
            .global_h_star
            .iter()
            .zip_eq(_current_public_values.global_h_star.iter())
        {
            builder.assert_felt_eq(
                _current_public_values.global_pow_witness * (*h_star - *current),
                C::F::ZERO,
            );
        }

        C::range_check_felt(
            builder,
            _current_public_values.start_shard,
            zkm_core_machine::mips::MAX_LOG_NUMBER_OF_SHARDS,
        );
        C::range_check_felt(
            builder,
            _current_public_values.next_shard,
            zkm_core_machine::mips::MAX_LOG_NUMBER_OF_SHARDS,
        );

        {
            builder.assert_felt_eq(
                _current_public_values.contains_execution_shard
                    * (SymbolicFelt::ONE - _current_public_values.contains_execution_shard),
                C::F::ZERO,
            );
            let is_first_execution_shard_seen: Felt<C::F> = builder.eval(
                _current_public_values.contains_execution_shard
                    * (SymbolicFelt::ONE - _contains_execution_shard),
            );
            _compress_public_values.start_execution_shard = builder.eval(
                _current_public_values.start_execution_shard * is_first_execution_shard_seen
                    + _compress_public_values.start_execution_shard
                        * (SymbolicFelt::ONE - is_first_execution_shard_seen),
            );
            _execution_shard = builder.eval(
                _current_public_values.start_execution_shard * is_first_execution_shard_seen
                    + _execution_shard * (SymbolicFelt::ONE - is_first_execution_shard_seen),
            );
            builder.assert_felt_eq(
                _current_public_values.contains_execution_shard
                    * (_execution_shard - _current_public_values.start_execution_shard),
                C::F::ZERO,
            );
        }

        for (bit, current_bit) in
            _init_addr_bits.iter().zip(_current_public_values.previous_init_addr_bits.iter())
        {
            builder.assert_felt_eq(*bit, *current_bit);
        }
        for (bit, current_bit) in _finalize_addr_bits
            .iter()
            .zip(_current_public_values.previous_finalize_addr_bits.iter())
        {
            builder.assert_felt_eq(*bit, *current_bit);
        }

        if _i > 0 {
            assert_digests_kept_without_execution(
                builder,
                _current_public_values.contains_execution_shard,
                &_committed_value_digest,
                &_deferred_proofs_digest,
                &_current_public_values.committed_value_digest,
                &_current_public_values.deferred_proofs_digest,
            );
        }
        {
            let mut is_non_zero_flags = vec![];
            for word in _committed_value_digest {
                for byte in word {
                    is_non_zero_flags.push(byte);
                }
            }
            for is_non_zero in is_non_zero_flags {
                for (word_current, word_public) in _committed_value_digest
                    .into_iter()
                    .zip(_current_public_values.committed_value_digest)
                {
                    for (byte_current, byte_public) in word_current.into_iter().zip(word_public) {
                        builder
                            .assert_felt_eq(is_non_zero * (byte_current - byte_public), C::F::ZERO);
                    }
                }
            }
            for (word, current_word) in _committed_value_digest
                .iter_mut()
                .zip_eq(_current_public_values.committed_value_digest.iter())
            {
                for (byte, current_byte) in word.0.iter_mut().zip_eq(current_word.0.iter()) {
                    *byte = *current_byte;
                }
            }

            let mut is_non_zero_flags = vec![];
            for element in _deferred_proofs_digest {
                is_non_zero_flags.push(element);
            }
            for is_non_zero in is_non_zero_flags {
                for (digest_current, digest_public) in _deferred_proofs_digest
                    .into_iter()
                    .zip(_current_public_values.deferred_proofs_digest)
                {
                    builder
                        .assert_felt_eq(is_non_zero * (digest_current - digest_public), C::F::ZERO);
                }
            }
            for (digest, current_digest) in _deferred_proofs_digest
                .iter_mut()
                .zip_eq(_current_public_values.deferred_proofs_digest.iter())
            {
                *digest = *current_digest;
            }
        }

        _contains_execution_shard = builder.eval(
            _contains_execution_shard
                + _current_public_values.contains_execution_shard
                    * (SymbolicFelt::ONE - _contains_execution_shard),
        );

        _execution_shard = builder.eval(
            _current_public_values.next_execution_shard
                * _current_public_values.contains_execution_shard
                + _execution_shard
                    * (SymbolicFelt::ONE - _current_public_values.contains_execution_shard),
        );

        for (digest, current_digest) in _reconstruct_deferred_digest
            .iter_mut()
            .zip_eq(_current_public_values.end_reconstruct_deferred_digest.iter())
        {
            *digest = *current_digest;
        }

        _pc = _current_public_values.next_pc;
        _shard = _current_public_values.next_shard;
        for (bit, next_bit) in
            _init_addr_bits.iter_mut().zip(_current_public_values.last_init_addr_bits.iter())
        {
            *bit = *next_bit;
        }
        for (bit, next_bit) in _finalize_addr_bits
            .iter_mut()
            .zip(_current_public_values.last_finalize_addr_bits.iter())
        {
            *bit = *next_bit;
        }

        _global_chain = _current_public_values.global_chain_end;
        for (sum, current) in _global_sum.iter_mut().zip_eq(_current_public_values.global_sum) {
            *sum = builder.eval(*sum + current);
        }
        _global_lookup_units = crate::global_challenge::add_global_lookup_units(
            builder,
            _global_lookup_units,
            _current_public_values.global_lookup_units,
        );
    }

    _compress_public_values.zkm_vk_digest = _zkm_vk_digest;
    _compress_public_values.next_pc = _pc;
    _compress_public_values.next_shard = _shard;
    _compress_public_values.next_execution_shard = _execution_shard;
    _compress_public_values.last_init_addr_bits = _init_addr_bits;
    _compress_public_values.last_finalize_addr_bits = _finalize_addr_bits;
    _compress_public_values.end_reconstruct_deferred_digest = _reconstruct_deferred_digest;
    _compress_public_values.deferred_proofs_digest = _deferred_proofs_digest;
    _compress_public_values.committed_value_digest = _committed_value_digest;
    _compress_public_values.global_chain_end = _global_chain;
    _compress_public_values.global_sum = _global_sum;
    _compress_public_values.global_lookup_units = _global_lookup_units;
    _compress_public_values.is_complete = is_complete;
    _compress_public_values.contains_execution_shard = _contains_execution_shard;
    _compress_public_values.exit_code = _exit_code;
    _compress_public_values.vk_root = vk_root;

    _compress_public_values.digest = match kind {
        super::compress::PublicValuesOutputDigest::Reduce => {
            crate::machine::recursion_public_values_digest::<C, SC>(
                builder,
                _compress_public_values,
            )
        }
        super::compress::PublicValuesOutputDigest::Root
        | super::compress::PublicValuesOutputDigest::ReduceToRoot
        | super::compress::PublicValuesOutputDigest::ReduceToRootStatement => {
            crate::machine::root_public_values_digest::<C, SC>(builder, _compress_public_values)
        }
    };

    crate::machine::assert_complete(builder, _compress_public_values, is_complete);

    if matches!(kind, super::compress::PublicValuesOutputDigest::ReduceToRootStatement) {
        let zero: Felt<C::F> = builder.eval(C::F::ZERO);
        *_compress_public_values = _compress_public_values.root_statement(zero);
    }
    SC::commit_recursion_public_values(builder, *_compress_public_values);
}

/// Asserts that a child without an execution shard leaves both digests as the
/// children before it left them: for each element,
/// `(1 - contains_execution) * (before - child) = 0`. The flag is asserted
/// boolean for every child.
///
/// The native verifier asserts this for every shard without execution, a zero
/// digest included. Here a child can cover several shards, and its public
/// values give the digests at its end only. So the rule covers every child
/// but the first of its node, and a child with an execution shard as a whole:
/// shards without execution that come first in such a child, or in the tree,
/// may carry its digests already. What holds for every node with an execution
/// shard is that a digest it ends with, when not zero, is a digest of one of
/// its execution shards; a node without one has one digest throughout.
fn assert_digests_kept_without_execution<C: CircuitConfig<F = KoalaBear>>(
    builder: &mut Builder<C>,
    contains_execution: Felt<C::F>,
    committed_value_digest: &[Word<Felt<C::F>>; PV_DIGEST_NUM_WORDS],
    deferred_proofs_digest: &[Felt<C::F>; POSEIDON_NUM_WORDS],
    child_committed_value_digest: &[Word<Felt<C::F>>; PV_DIGEST_NUM_WORDS],
    child_deferred_proofs_digest: &[Felt<C::F>; POSEIDON_NUM_WORDS],
) {
    use p3_field::PrimeCharacteristicRing;
    use zkm_recursion_compiler::ir::SymbolicFelt;

    let without_execution: Felt<C::F> = builder.eval(SymbolicFelt::ONE - contains_execution);
    let before = committed_value_digest.iter().flat_map(|word| word.0);
    let child = child_committed_value_digest.iter().flat_map(|word| word.0);
    let digests = before
        .zip(child)
        .chain(deferred_proofs_digest.iter().copied().zip(*child_deferred_proofs_digest));
    for (before, child) in digests {
        builder.assert_felt_eq(without_execution * (before - child), C::F::ZERO);
    }
}

/// No-op public-values constraint folder for compress.  The
/// compress program aggregates already-recursed proofs whose
/// pubvals were constraint-checked at production time; the
/// recursion AIR's transition constraints handle the rest.
pub fn noop_eval_public_values_fn<C: CircuitConfig>(
) -> impl FnOnce(&mut RecursivePublicValuesConstraintFolder<C>) {
    |_folder: &mut RecursivePublicValuesConstraintFolder<C>| {}
}

/// Real jagged-evaluator closure.
///
/// Runs the jagged-eval sub-sumcheck verification entirely in-circuit,
/// mirroring the host-side verifier at
/// [`zkm_pcs::jagged_sumcheck::verify_jagged_reduction`].
///
/// # Protocol
///
///   1. Observe `claimed_sum` (= `jagged_eval`) into the transcript.
///   2. Run [`crate::sumcheck::verify_sumcheck`] on the embedded
///      `partial_sumcheck_proof` — this verifies the round polys
///      and samples challenges in-circuit.
///   3. For each column `k`, the pair
///      `(col_prefix_sums[k], col_prefix_sums[k + 1])`:
///      merge bits, compute `(full_lagrange, prefix_sum_felt)` via
///      [`crate::jagged_eval_primitives::emit_prefix_sum_check`],
///      weight by `z_col_partial_lagrange[k]`, accumulate.
///   4. Split the sumcheck reduced point in half; evaluate the
///      branching-program polynomial via
///      [`crate::jagged_eval_primitives::emit_branching_program_eval`]
///      parameterized by `(z_row, z_eval)`.
///   5. Multiply the accumulator by the BP eval.
///   6. Assert the result equals `partial_sumcheck_proof.point_and_eval.1`.
///   7. Return `(jagged_eval, prefix_sum_felts)`.
///
/// # Arguments
///
/// - `meta.col_prefix_sums[k]` — bit decomposition of column `k`'s
///   cumulative row offset (Felt vec), `real_num_cols + 1` entries, the last
///   one the total area.
/// - `z_row` — outer zerocheck row-direction eval point.
/// - `z_col` — column-index challenges sampled just before this
///   closure in [`crate::recursive_jagged_pcs::RecursiveJaggedPcsVerifier`].
/// - `z_eval` — outer jagged sumcheck reduced point
///   (acts as the BP's `z_trace` parameter).
/// - `proof.partial_sumcheck_proof` — the sub-sumcheck to verify.
/// - `challenger` — in-circuit transcript.
pub fn real_jagged_evaluator_fn<C, FC>(
    _builder_outer: &mut Builder<C>,
    real_num_cols: usize,
) -> impl FnOnce(
    &mut Builder<C>,
    &JaggedDimensionMetadata<Felt<C::F>>,
    &[Ext<C::F, C::EF>],
    &[Ext<C::F, C::EF>],
    &[Ext<C::F, C::EF>],
    &JaggedSumcheckEvalProof<Ext<C::F, C::EF>>,
    &mut FC,
) -> (Ext<C::F, C::EF>, Vec<Felt<C::F>>)
where
    C: CircuitConfig<F = InnerVal, EF = InnerChallenge>,
    FC: crate::challenger::FieldChallengerVariable<C, C::Bit>,
{
    move |builder: &mut Builder<C>,
          meta: &JaggedDimensionMetadata<Felt<C::F>>,
          z_row: &[Ext<C::F, C::EF>],
          z_col: &[Ext<C::F, C::EF>],
          z_eval: &[Ext<C::F, C::EF>],
          proof: &JaggedSumcheckEvalProof<Ext<C::F, C::EF>>,
          challenger: &mut FC|
          -> (Ext<C::F, C::EF>, Vec<Felt<C::F>>) {
        use p3_field::PrimeCharacteristicRing;
        use zkm_recursion_compiler::ir::SymbolicExt;

        let JaggedSumcheckEvalProof { partial_sumcheck_proof } = proof;

        let jagged_eval = partial_sumcheck_proof.claimed_sum;
        let jagged_eval_felts: Vec<Felt<C::F>> = C::ext2felt(builder, jagged_eval).to_vec();
        challenger.observe_slice(builder, jagged_eval_felts);

        crate::sumcheck::verify_sumcheck::<C, FC>(builder, challenger, partial_sumcheck_proof);

        let proof_point: &[Ext<C::F, C::EF>] = &partial_sumcheck_proof.point_and_eval.0;
        let half = proof_point.len() / 2;
        let first_half_symbolic: Vec<SymbolicExt<C::F, C::EF>> =
            proof_point[..half].iter().rev().map(|e| (*e).into()).collect();
        let second_half_symbolic: Vec<SymbolicExt<C::F, C::EF>> =
            proof_point[half..].iter().rev().map(|e| (*e).into()).collect();

        let z_col_symbolic: Vec<SymbolicExt<C::F, C::EF>> =
            z_col.iter().map(|e| (*e).into()).collect();
        let z_col_lagrange: Vec<SymbolicExt<C::F, C::EF>> =
            crate::logup_gkr::partial_lagrange_symbolic::<C>(&z_col_symbolic);

        let cps = &meta.col_prefix_sums;
        assert_eq!(
            cps.len(),
            real_num_cols + 1,
            "jagged eval: {} prefix sums for {real_num_cols} columns",
            cps.len()
        );
        let mut prefix_sum_felts: Vec<Felt<C::F>> = Vec::new();
        let mut expected_eval: SymbolicExt<C::F, C::EF> = SymbolicExt::ZERO;

        // On the compress machine the per-column check is one `PrefixSumChecks`
        // chain: the column's prefix-sum bits followed by the next column's,
        // against the sumcheck point; the chain yields the Lagrange factor and
        // the column's prefix sum, and asserts every bit boolean.  Shrink and
        // wrap programs, whose machines lack the chip, emit the arithmetic.
        let chip_path = matches!(
            builder.program_type,
            RecursionProgramType::Core
                | RecursionProgramType::Deferred
                | RecursionProgramType::Compress
        );
        if chip_path {
            let point: Vec<Ext<C::F, C::EF>> = proof_point.to_vec();
            const PAR_BLOCKS_CHIP: usize = 64;
            let group_len = real_num_cols.div_ceil(PAR_BLOCKS_CHIP).max(1);
            let all_k: Vec<usize> = (0..real_num_cols).collect();
            let chunks: Vec<(Ext<C::F, C::EF>, Vec<Felt<C::F>>)> = all_k
                .chunks(group_len)
                .ir_par_map_collect::<Vec<_>, _, _>(builder, |b, group| {
                    let mut acc: SymbolicExt<C::F, C::EF> = SymbolicExt::ZERO;
                    let mut felts: Vec<Felt<C::F>> = Vec::with_capacity(group.len());
                    for &k in group {
                        let mut merged: Vec<Felt<C::F>> = cps[k].clone();
                        merged.extend_from_slice(&cps[k + 1]);
                        assert_eq!(
                            merged.len(),
                            point.len(),
                            "jagged eval: column {k} has {} prefix-sum bits for a point of {} coordinates",
                            merged.len(),
                            point.len()
                        );
                        let (lagrange, felt) = b.prefix_sum_checks_v2(merged, point.clone());
                        acc += z_col_lagrange[k] * lagrange;
                        felts.push(felt);
                    }
                    let partial: Ext<C::F, C::EF> = b.eval(acc);
                    (partial, felts)
                });
            for (partial, felts) in chunks {
                expected_eval += partial;
                prefix_sum_felts.extend(felts);
            }
        } else {
            let proof_point_vec: Vec<Ext<C::F, C::EF>> = proof_point.to_vec();

            let two_felt: Felt<C::F> = builder.constant(C::F::ONE + C::F::ONE);
            let mut slot_of: Vec<usize> = Vec::with_capacity(real_num_cols);
            let mut distinct: Vec<&Vec<Felt<C::F>>> = Vec::new();
            for ps in &cps[..real_num_cols] {
                match distinct.last() {
                    Some(prev_bits) if *prev_bits == ps => {}
                    _ => distinct.push(ps),
                }
                slot_of.push(distinct.len() - 1);
            }
            const PAR_BLOCKS: usize = 64;
            let group_len = distinct.len().div_ceil(PAR_BLOCKS).max(1);
            let accs: Vec<Felt<C::F>> = distinct
                .chunks(group_len)
                .ir_par_map_collect::<Vec<_>, _, _>(builder, |b, group| {
                    group
                        .iter()
                        .map(|bits| {
                            let mut ps_acc: Felt<C::F> = b.constant(C::F::ZERO);
                            for bit in bits.iter() {
                                ps_acc = b.eval(*bit + two_felt * ps_acc);
                            }
                            ps_acc
                        })
                        .collect::<Vec<_>>()
                })
                .into_iter()
                .flatten()
                .collect();
            prefix_sum_felts.extend(slot_of.iter().map(|&s| accs[s]));

            let eq_factors = crate::jagged_eval_primitives::precompute_eq_factors::<C>(
                builder,
                &proof_point_vec,
            );
            let mut eq_consumed: Option<usize> = None;
            for k in 0..real_num_cols {
                let merged_len = cps[k].len() + cps[k + 1].len();
                let consumed = merged_len.min(eq_factors.len());
                match eq_consumed {
                    None => eq_consumed = Some(consumed),
                    Some(prev) => assert_eq!(
                        prev, consumed,
                        "jagged eval: column {k} consumes {consumed} eq factors, not {prev}"
                    ),
                }
            }

            const PAR_BLOCKS_PASS2: usize = 64;
            let group_len_p2 = real_num_cols.div_ceil(PAR_BLOCKS_PASS2).max(1);
            let all_k: Vec<usize> = (0..real_num_cols).collect();
            let partials: Vec<Ext<C::F, C::EF>> = all_k
                .chunks(group_len_p2)
                .ir_par_map_collect::<Vec<_>, _, _>(builder, |b, group| {
                    let mut acc: SymbolicExt<C::F, C::EF> = SymbolicExt::ZERO;
                    for &k in group {
                        let mut merged: Vec<Felt<C::F>> = cps[k].clone();
                        merged.extend_from_slice(&cps[k + 1]);
                        let full_lagrange =
                            crate::jagged_eval_primitives::emit_prefix_sum_lagrange_pre::<C>(
                                &merged,
                                &eq_factors,
                            );
                        acc += z_col_lagrange[k] * full_lagrange;
                    }
                    let partial: Ext<C::F, C::EF> = b.eval(acc);
                    partial
                });
            for partial in partials {
                expected_eval += partial;
            }
            if let Some(n) = eq_consumed {
                expected_eval *= eq_factors.scale_for_len(n);
            }
        }

        let z_row_symbolic: Vec<SymbolicExt<C::F, C::EF>> =
            z_row.iter().rev().map(|e| (*e).into()).collect();
        let z_eval_symbolic: Vec<SymbolicExt<C::F, C::EF>> =
            z_eval.iter().map(|e| (*e).into()).collect();

        let bp_eval: SymbolicExt<C::F, C::EF> =
            crate::jagged_eval_primitives::emit_branching_program_eval::<C>(
                builder,
                &z_row_symbolic,
                &z_eval_symbolic,
                &first_half_symbolic,
                &second_half_symbolic,
            );
        expected_eval *= bp_eval;

        let expected_ext: Ext<C::F, C::EF> = builder.eval(expected_eval);
        builder.assert_ext_eq(expected_ext, partial_sumcheck_proof.point_and_eval.1);

        (jagged_eval, prefix_sum_felts)
    }
}

/// Domain tag hashed first into
/// [`ZKMCompressWitnessValues::shape_key`], the compose program's
/// cache key.
///
/// It keeps a compress key distinct from a core or wrap key even when the
/// fields hashed after it coincide; those keys open with
/// `CORE_SHAPE_KEY_DOMAIN` and `WRAP_SHAPE_KEY_DOMAIN`.  The value is
/// arbitrary and only has to differ from theirs.  Changing it changes every
/// compress key, including the names of compose programs in the on-disk
/// program cache.
const COMPRESS_SHAPE_KEY_DOMAIN: u32 = 0xC0_FE_BA_61;

impl<const P: u8>
    ZKMCompressWitnessValues<zkm_pcs::koala_bear_poseidon2::KoalaBearPoseidon2Ring<P>>
{
    /// Construct a dummy compress witness for a given compress shape.
    /// Drives the multi-chip whir dummy
    /// helper for each input proof shape.
    ///
    /// Used by `program_from_shape` to build whir compress
    /// programs from cached shapes.  Takes the full `ZKMCompressWithVkeyShape`
    /// so the embedded `merkle_tree_height` sizes the vk-merkle witness
    /// (vk-root from witness, not a baked constant).
    pub fn dummy<A>(
        machine: &zkm_pcs::StarkMachine<
            zkm_pcs::koala_bear_poseidon2::KoalaBearPoseidon2Ring<P>,
            A,
        >,
        shape: &super::ZKMCompressWithVkeyShape,
    ) -> Self
    where
        A: zkm_pcs::air::MachineAir<p3_koala_bear::KoalaBear>
            + for<'b> p3_air::Air<
                zkm_pcs::folder::VerifierConstraintFolder<
                    'b,
                    zkm_pcs::koala_bear_poseidon2::KoalaBearPoseidon2Ring<P>,
                >,
            >,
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
        Self { vks_and_proofs, vk_merkle_data, is_complete: false }
    }

    /// One line naming every component [`Self::shape_key`] hashes.
    ///
    /// Diagnostic only (call sites run it only when the shape events are on).  The
    /// compose pre-warm builds a key per (band, arity) yet real nodes still
    /// miss, and the hash alone cannot say which component diverged.
    pub fn shape_diag(&self) -> String {
        let mut s = format!("arity={}", self.vks_and_proofs.len());
        for (i, (_vk, sp)) in self.vks_and_proofs.iter().enumerate() {
            for (name, v) in crate::machine::shape_signature::describe_shard_proof_structure(sp) {
                s.push_str(&format!(" c{i}.{name}={v}"));
            }
        }
        s.push_str(&format!(
            " merkle_proofs={} paths={:?} values={} complete={}",
            self.vk_merkle_data.vk_merkle_proofs.len(),
            self.vk_merkle_data.vk_merkle_proofs.iter().map(|p| p.path.len()).collect::<Vec<_>>(),
            self.vk_merkle_data.values.len(),
            self.is_complete,
        ));
        s
    }

    /// Structural signature of the witness layout — the compose program
    /// cache key.
    ///
    /// `shape_key(a) == shape_key(b)  ⟹  compose_program(a) == compose_program(b)`
    /// bytewise.  The walk hashes every variable-length collection the
    /// `Witnessable::write` traversal meets, in write order, so a cache hit
    /// can only occur when the cached program's `Hint` count matches the next
    /// input's witness-stream length.  Keying on `arity` alone would not:
    /// per-input shapes vary widely across calls of equal arity.
    ///
    /// Walk order MUST mirror BOTH `Witnessable::<C>::write` impls the
    /// compose witness traverses: the compose-level one in
    /// `crates/recursion/circuit/src/machine/witness.rs` and the per-child
    /// `JaggedShardProof` one in
    /// `crates/recursion/circuit/src/shard_level_witness.rs` (delegated to
    /// [`crate::machine::shape_signature::hash_shard_proof_structure`]).
    /// Any change to either requires a matching update there.
    pub fn shape_key(&self) -> u64 {
        use std::hash::{Hash, Hasher};
        let mut h = std::collections::hash_map::DefaultHasher::new();

        COMPRESS_SHAPE_KEY_DOMAIN.hash(&mut h);

        self.vks_and_proofs.len().hash(&mut h);
        for (_vk, sp) in self.vks_and_proofs.iter() {
            crate::machine::shape_signature::hash_shard_proof_structure(sp, &mut h);
        }

        self.vk_merkle_data.vk_merkle_proofs.len().hash(&mut h);
        for proof in self.vk_merkle_data.vk_merkle_proofs.iter() {
            proof.path.len().hash(&mut h);
        }
        self.vk_merkle_data.values.len().hash(&mut h);

        self.is_complete.hash(&mut h);

        h.finish()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::utils::tests::run_test_recursion;
    use p3_field::PrimeCharacteristicRing;
    use zkm_recursion_compiler::config::InnerConfig;

    /// The committed value digest, one byte an element, and the deferred
    /// proofs digest.
    type Digests = ([u32; 4 * PV_DIGEST_NUM_WORDS], [u32; POSEIDON_NUM_WORDS]);

    const ZERO: Digests = ([0; 4 * PV_DIGEST_NUM_WORDS], [0; POSEIDON_NUM_WORDS]);

    fn some_digests() -> Digests {
        (array::from_fn(|i| i as u32 + 1), array::from_fn(|i| i as u32 + 1000))
    }

    /// Runs the rule on a child that ends with the digests `child`, after
    /// children that ended with `before`.
    fn run_rule(contains_execution: bool, before: Digests, child: Digests) {
        let mut builder = Builder::<InnerConfig>::default();
        let mut felt =
            |value: u32| -> Felt<InnerVal> { builder.constant(InnerVal::from_u32(value)) };
        let [before, child] = [before, child].map(|(committed, deferred)| {
            let committed: [Word<Felt<InnerVal>>; PV_DIGEST_NUM_WORDS] = array::from_fn(|word| {
                Word(array::from_fn(|byte| felt(committed[4 * word + byte])))
            });
            (committed, deferred.map(&mut felt))
        });
        let contains_execution = felt(u32::from(contains_execution));
        assert_digests_kept_without_execution(
            &mut builder,
            contains_execution,
            &before.0,
            &before.1,
            &child.0,
            &child.1,
        );
        run_test_recursion(builder.into_operations(), std::iter::empty());
    }

    #[test]
    fn a_child_keeps_the_digests_or_has_an_execution_shard() {
        run_rule(false, ZERO, ZERO);
        run_rule(false, some_digests(), some_digests());
        run_rule(true, ZERO, some_digests());
    }

    #[test]
    #[should_panic]
    fn a_child_without_execution_sets_no_committed_value_digest() {
        run_rule(false, ZERO, (some_digests().0, ZERO.1));
    }

    #[test]
    #[should_panic]
    fn a_child_without_execution_sets_no_deferred_proofs_digest() {
        run_rule(false, ZERO, (ZERO.0, some_digests().1));
    }

    /// One element, the last one, is enough.
    #[test]
    #[should_panic]
    fn a_child_without_execution_changes_no_element() {
        let mut child = some_digests();
        child.1[POSEIDON_NUM_WORDS - 1] += 1;
        run_rule(false, some_digests(), child);
    }
}
