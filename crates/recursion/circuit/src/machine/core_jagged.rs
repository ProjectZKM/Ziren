//! WHIR call site for the core recursion stage.
//!
//! Consumes
//! [`zkm_pcs::shard_level::shard_proof::JaggedShardProof`]
//! and dispatches to
//! [`crate::shard::JaggedShardVerifier::verify_shard`].
//!
//! Verifies every shard via the whir shard verifier, then asserts
//! the shard-to-shard consistency chain (shard index,
//! execution shard, pc, memory init/finalize address bits, committed
//! value digest, deferred proofs digest, exit code), and finally commits
//! the aggregated [`RecursionPublicValues`] to the output stream.

use std::{
    array,
    borrow::{Borrow, BorrowMut},
};

use itertools::Itertools;
use p3_field::PrimeCharacteristicRing;
use serde::{Deserialize, Serialize};
use zkm_core_machine::mips::MAX_LOG_NUMBER_OF_SHARDS;
use zkm_pcs::air::MachineAir;
use zkm_pcs::{
    air::{PublicValues, POSEIDON_NUM_WORDS},
    shard_level::shard_proof::JaggedShardProof,
    InnerChallenge, InnerVal, StarkVerifyingKey, Word,
};
use zkm_recursion_compiler::{
    circuit::CircuitV2Builder,
    ir::{Builder, Ext, Felt, SymbolicFelt},
};
use zkm_recursion_core::{
    air::{RecursionPublicValues, PV_DIGEST_NUM_WORDS, RECURSIVE_PROOF_NUM_PV_ELTS},
    DIGEST_SIZE,
};

use crate::{
    machine::{assert_complete, recursion_public_values_digest},
    CircuitConfig, KoalaBearFriParametersVariable, VerifyingKeyVariable,
};

/// Witness values — host-side input the Normalize program consumes.
///
/// Carries the core vk + per-shard [`JaggedShardProof`]s and the
/// completeness/first-shard flags the Normalize program reads.
#[derive(Clone, Serialize, Deserialize)]
#[serde(bound(
    serialize = "StarkVerifyingKey<SC>: Serialize",
    deserialize = "StarkVerifyingKey<SC>: for<'d> Deserialize<'d>"
))]
pub struct ZKMCoreWitnessValues<SC: zkm_pcs::StarkGenericConfig> {
    pub vk: StarkVerifyingKey<SC>,
    pub shard_proofs: Vec<JaggedShardProof<InnerVal, InnerChallenge>>,
    pub is_complete: bool,
    pub is_first_shard: bool,
    pub vk_root: [SC::Val; DIGEST_SIZE],
    /// The lane heads of the global hash chain before the first shard.
    pub global_chain_heads: zkm_pcs::logup_gkr::GlobalChainHeads<SC::Val>,
    /// For each shard, the lane its global round extends. The entry of a
    /// shard without a round is not read.
    pub global_round_lanes: Vec<u8>,
}

/// In-circuit variable form — the `shard_proof_tuples` field carries
/// per-shard tuples in the shape returned by [`crate::shard_level_witness`].
pub struct ZKMCoreWitnessVariable<
    C: CircuitConfig<F = p3_koala_bear::KoalaBear>,
    SC: KoalaBearFriParametersVariable<C>,
> {
    pub vk: VerifyingKeyVariable<C, SC>,
    /// Per shard: its verifying key and the witnessed proof tuple. The
    /// openings are those at the zerocheck point z* carried by the proof —
    /// the values the prover reduced to, not the LogUp-GKR openings at ζ —
    /// followed by the preprocessed round's inputs.
    pub shard_proof_tuples: Vec<(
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
    )>,
    pub is_complete: Felt<C::F>,
    pub is_first_shard: Felt<C::F>,
    pub vk_root: [Felt<C::F>; DIGEST_SIZE],
    pub global_chain_heads: crate::global_challenge::GlobalChainHeadsVariable<C>,
    /// For each shard with a global round, one bit for each lane: the lane
    /// the round extends. [`verify_core_jagged`] constrains the bits.
    pub global_round_lanes: Vec<Option<[Felt<C::F>; zkm_pcs::logup_gkr::GLOBAL_CHAIN_LANE_COUNT]>>,
}

/// Verify a list of whir shard proofs, asserting the
/// shard-to-shard consistency chain, and commit the aggregated
/// [`RecursionPublicValues`] to the recursion-public-values stream.
///
/// Direct port of [`super::core::ZKMRecursiveVerifier::verify`]
/// (lines 118-568 of `core.rs`) with the following substitutions:
///
///   * `ShardProofVariable` → per-shard tuple from [`crate::shard_level_witness`]
///   * `StarkVerifier::verify_shard` → [`JaggedShardVerifier::verify_shard`]
///   * `shard_proof.chip_ordering`/`.contains_cpu()` etc. → chip-name
///     list from `logup_gkr_proof.logup_evaluations.chip_openings`
///   * `opened_values` reconstructed via
///     [`crate::shard_proof_variable_lift::build_opened_values_from_chip_openings`]
pub fn verify_core_jagged<C, SC, A>(
    builder: &mut Builder<C>,
    input: ZKMCoreWitnessVariable<C, SC>,
    machine: &zkm_pcs::StarkMachine<SC, A>,
    max_log_row_count: usize,
) where
    SC: KoalaBearFriParametersVariable<
        C,
        FriChallengerVariable = crate::challenger::DuplexChallengerVariable<C>,
        DigestVariable = [Felt<p3_koala_bear::KoalaBear>; DIGEST_SIZE],
        Val = InnerVal,
    >,
    C: CircuitConfig<F = InnerVal, EF = InnerChallenge, Bit = Felt<p3_koala_bear::KoalaBear>>,
    A: MachineAir<SC::Val>
        + for<'b> p3_air::Air<crate::constraint_folder::ShardConstraintFolder<'b, C>>,
{
    assert_eq!(
        max_log_row_count,
        machine.max_log_row_count(),
        "a child proof is verified at the row cube of the machine that proved it"
    );
    let ZKMCoreWitnessVariable {
        vk: vk_legacy,
        shard_proof_tuples,
        is_complete,
        is_first_shard,
        vk_root,
        global_chain_heads,
        global_round_lanes,
    } = input;
    assert!(
        !machine.defers_global_lookups()
            || <SC as crate::KoalaBearFriParameters>::WHIR_PROFILE.unique_decoding(),
        "a global proof reopens the shard's global round, which binds one table only under a \
         unique-decoding schedule",
    );
    let jagged_vk = crate::shard_proof_variable_lift::build_verifying_key_variable::<C, SC>(
        builder, &vk_legacy,
    );

    let mut initial_shard: Felt<_> = builder.uninit();
    let mut current_shard: Felt<_> = builder.uninit();

    let mut initial_execution_shard: Felt<_> = builder.uninit();
    let mut current_execution_shard: Felt<_> = builder.uninit();

    let mut start_pc: Felt<_> = builder.uninit();
    let mut current_pc: Felt<_> = builder.uninit();

    let mut initial_previous_init_addr_bits: [Felt<_>; 32] = array::from_fn(|_| builder.uninit());
    let mut initial_previous_finalize_addr_bits: [Felt<_>; 32] =
        array::from_fn(|_| builder.uninit());
    let mut current_init_addr_bits: [Felt<_>; 32] = array::from_fn(|_| builder.uninit());
    let mut current_finalize_addr_bits: [Felt<_>; 32] = array::from_fn(|_| builder.uninit());

    let mut exit_code: Felt<_> = builder.uninit();

    let mut committed_value_digest: [Word<Felt<_>>; PV_DIGEST_NUM_WORDS] =
        array::from_fn(|_| Word(array::from_fn(|_| builder.uninit())));
    let mut deferred_proofs_digest: [Felt<_>; POSEIDON_NUM_WORDS] =
        array::from_fn(|_| builder.uninit());

    let mut cpu_shard_seen = false;

    let global_sum: [Felt<C::F>; zkm_recursion_core::air::GLOBAL_SUM_NUM_ELTS];
    let global_chain_end: [Felt<C::F>; DIGEST_SIZE];

    assert_eq!(
        shard_proof_tuples.len(),
        1,
        "normalize is single-shard: verify_core_jagged expects exactly \
         one shard proof per normalize, got {}",
        shard_proof_tuples.len()
    );

    use zkm_recursion_compiler::ir::IrIter;
    let per_shard_chip_names: Vec<Vec<String>> = shard_proof_tuples
        .iter()
        .map(|t| t.2.logup_evaluations.chip_openings.keys().cloned().collect())
        .collect();
    let per_shard_contains: Vec<(bool, bool, bool)> = per_shard_chip_names
        .iter()
        .map(|names| {
            let cc = |n: &str| names.iter().any(|s| s.as_str() == n);
            (
                zkm_pcs::EXECUTION_CHIP_NAMES.iter().any(|n| cc(n)),
                cc("MemoryGlobalInit"),
                cc("MemoryGlobalFinalize"),
            )
        })
        .collect();

    let jagged_vk_ref = &jagged_vk;

    let global_round = machine.global_round();
    assert!(
        !machine.has_global_lookups(),
        "the shards of a normalize program prove no global lookups: the machine defers them"
    );
    let has_global_lookups = machine.has_cross_shard_lookups();

    assert_eq!(
        global_round_lanes.len(),
        shard_proof_tuples.len(),
        "the witness holds the lane of each shard's global round"
    );
    let verify_outputs: Vec<(
        Vec<Felt<C::F>>,
        [Felt<C::F>; zkm_recursion_core::air::GLOBAL_SUM_NUM_ELTS],
        Option<([Felt<C::F>; DIGEST_SIZE], Vec<(String, Felt<C::F>)>)>,
    )> = shard_proof_tuples.into_iter().ir_par_map_collect::<Vec<_>, _, _>(
        builder,
        |builder, proof_tuple| {
            let shard = verify_shard_tuple(
                builder,
                machine.config(),
                &vk_legacy,
                jagged_vk_ref,
                machine.chips(),
                global_round.as_slice(),
                machine.num_pv_elts(),
                true,
                None,
                proof_tuple,
                max_log_row_count,
            );
            assert!(
                shard.preceding_commitments.len() <= 1,
                "a shard commits at most one round, its global round, before its main round"
            );
            let round = shard
                .preceding_commitments
                .first()
                .map(|commitment| (*commitment, shard.round_chips[0].clone()));

            (shard.public_values, shard.global_sum, round)
        },
    );

    let global_chain_start = crate::global_challenge::global_chain_heads_digest_variable(
        builder,
        machine.config(),
        &global_chain_heads,
    );
    let mut lanes_end = global_chain_heads;
    let mut chain_moves = false;
    for ((_, _, round), lane) in verify_outputs.iter().zip_eq(global_round_lanes) {
        let Some((commitment, chips)) = round else {
            continue;
        };
        let lane = crate::global_challenge::GlobalChainLaneSelectorVariable::constrain(
            builder,
            lane.expect("the witness holds the lane of a shard's global round"),
        );
        let head = lane.head(builder, &lanes_end);
        let head = crate::global_challenge::extend_global_chain_head_variable(
            builder,
            machine.config(),
            head,
            Some(&crate::global_challenge::GlobalRoundBindingVariable {
                commitment: *commitment,
                chips,
            }),
        );
        lanes_end = lane.with_head(builder, &lanes_end, head);
        chain_moves = true;
    }
    let shards_chain_end = if chain_moves {
        crate::global_challenge::global_chain_heads_digest_variable(
            builder,
            machine.config(),
            &lanes_end,
        )
    } else {
        global_chain_start
    };

    builder.cycle_tracker_v2_enter("leaf_seq_chain".to_string());
    {
        let i = 0usize;
        let (public_values_raw, shard_global_sum, _) = verify_outputs
            .into_iter()
            .next()
            .expect("single-shard normalize has exactly one verify output");
        global_sum = shard_global_sum;
        global_chain_end = shards_chain_end;
        let public_values: &PublicValues<Word<Felt<C::F>>, Felt<C::F>> =
            public_values_raw.as_slice().borrow();
        let chip_names = &per_shard_chip_names[i];
        let (contains_cpu, contains_memory_init, contains_memory_finalize) = per_shard_contains[i];
        let _ = chip_names;

        if i == 0 {
            initial_shard = public_values.shard;
            current_shard = public_values.shard;

            initial_execution_shard = public_values.execution_shard;
            current_execution_shard = public_values.execution_shard;

            start_pc = public_values.start_pc;
            current_pc = public_values.start_pc;

            for ((bit, pub_bit), first_bit) in current_init_addr_bits
                .iter_mut()
                .zip(public_values.previous_init_addr_bits.iter())
                .zip(initial_previous_init_addr_bits.iter_mut())
            {
                *bit = *pub_bit;
                *first_bit = *pub_bit;
            }
            for ((bit, pub_bit), first_bit) in current_finalize_addr_bits
                .iter_mut()
                .zip(public_values.previous_finalize_addr_bits.iter())
                .zip(initial_previous_finalize_addr_bits.iter_mut())
            {
                *bit = *pub_bit;
                *first_bit = *pub_bit;
            }

            exit_code = public_values.exit_code;

            for (word, first_word) in committed_value_digest
                .iter_mut()
                .zip_eq(public_values.committed_value_digest.iter())
            {
                for (byte, first_byte) in word.0.iter_mut().zip_eq(first_word.0.iter()) {
                    *byte = *first_byte;
                }
            }
            for (digest, first_digest) in deferred_proofs_digest
                .iter_mut()
                .zip_eq(public_values.deferred_proofs_digest.iter())
            {
                *digest = *first_digest;
            }

            builder.assert_felt_eq(is_first_shard * (is_first_shard - C::F::ONE), C::F::ZERO);
            builder.assert_felt_eq(is_first_shard * (initial_shard - C::F::ONE), C::F::ZERO);
            builder.assert_felt_ne((SymbolicFelt::ONE - is_first_shard) * initial_shard, C::F::ONE);

            builder.assert_felt_eq(is_first_shard * (start_pc - vk_legacy.pc_start), C::F::ZERO);

            if has_global_lookups {
                let lane_origin = crate::global_challenge::global_digest_variable(
                    builder,
                    machine.config(),
                    &vk_legacy,
                );
                for head in global_chain_heads.iter() {
                    for (start, origin) in head.iter().zip(lane_origin) {
                        builder.assert_felt_eq(is_first_shard * (*start - origin), C::F::ZERO);
                    }
                }
            }

            for bit in current_init_addr_bits.iter() {
                builder.assert_felt_eq(is_first_shard * *bit, C::F::ZERO);
            }
            for bit in current_finalize_addr_bits.iter() {
                builder.assert_felt_eq(is_first_shard * *bit, C::F::ZERO);
            }
        }

        if !contains_cpu {
            builder.assert_felt_ne(current_shard, C::F::ONE);
        }

        builder.assert_felt_eq(current_shard, public_values.shard);
        current_shard = builder.eval(current_shard + C::F::ONE);

        if contains_cpu {
            if !cpu_shard_seen {
                initial_execution_shard = public_values.execution_shard;
                current_execution_shard = initial_execution_shard;
                cpu_shard_seen = true;
            }
            builder.assert_felt_eq(current_execution_shard, public_values.execution_shard);
            current_execution_shard = builder.eval(current_execution_shard + C::F::ONE);
        }

        builder.assert_felt_eq(current_pc, public_values.start_pc);
        if !contains_cpu {
            builder.assert_felt_eq(public_values.start_pc, public_values.next_pc);
        } else {
            builder.assert_felt_ne(public_values.start_pc, C::F::ZERO);
        }
        current_pc = public_values.next_pc;

        let four = C::F::from_u32(4);
        if contains_cpu {
            builder.assert_felt_eq(public_values.start_next_pc, public_values.start_pc + four);
            builder.assert_felt_eq(public_values.next_next_pc, public_values.next_pc + four);
        } else {
            builder.assert_felt_eq(public_values.start_next_pc, public_values.next_next_pc);
        }

        builder.assert_felt_eq(exit_code, C::F::ZERO);

        for (bit, current_bit) in
            current_init_addr_bits.iter().zip_eq(public_values.previous_init_addr_bits.iter())
        {
            builder.assert_felt_eq(*bit, *current_bit);
        }
        for (bit, current_bit) in current_finalize_addr_bits
            .iter()
            .zip_eq(public_values.previous_finalize_addr_bits.iter())
        {
            builder.assert_felt_eq(*bit, *current_bit);
        }
        if !contains_memory_init {
            for (prev_bit, last_bit) in public_values
                .previous_init_addr_bits
                .iter()
                .zip_eq(public_values.last_init_addr_bits.iter())
            {
                builder.assert_felt_eq(*prev_bit, *last_bit);
            }
        }
        if !contains_memory_finalize {
            for (prev_bit, last_bit) in public_values
                .previous_finalize_addr_bits
                .iter()
                .zip_eq(public_values.last_finalize_addr_bits.iter())
            {
                builder.assert_felt_eq(*prev_bit, *last_bit);
            }
        }
        for (bit, pub_bit) in
            current_init_addr_bits.iter_mut().zip(public_values.last_init_addr_bits.iter())
        {
            *bit = *pub_bit;
        }
        for (bit, pub_bit) in
            current_finalize_addr_bits.iter_mut().zip(public_values.last_finalize_addr_bits.iter())
        {
            *bit = *pub_bit;
        }

        // The program verifies one shard and took both digests from it above,
        // so the comparisons below hold for every shard. The compose programs
        // compare the digests of different shards.
        {
            let mut is_non_zero_flags = vec![];
            for word in committed_value_digest {
                for byte in word {
                    is_non_zero_flags.push(byte);
                }
            }
            for is_non_zero in is_non_zero_flags {
                for (word_current, word_public) in
                    committed_value_digest.into_iter().zip(public_values.committed_value_digest)
                {
                    for (byte_current, byte_public) in word_current.into_iter().zip(word_public) {
                        builder
                            .assert_felt_eq(is_non_zero * (byte_current - byte_public), C::F::ZERO);
                    }
                }
            }
            if !contains_cpu {
                for (word_d, pub_word_d) in
                    committed_value_digest.iter().zip(public_values.committed_value_digest.iter())
                {
                    for (d, pub_d) in word_d.0.iter().zip(pub_word_d.0.iter()) {
                        builder.assert_felt_eq(*d, *pub_d);
                    }
                }
            }
            for (word_d, pub_word_d) in
                committed_value_digest.iter_mut().zip(public_values.committed_value_digest.iter())
            {
                for (d, pub_d) in word_d.0.iter_mut().zip(pub_word_d.0.iter()) {
                    *d = *pub_d;
                }
            }

            exit_code = public_values.exit_code;

            let mut is_non_zero_flags = vec![];
            for element in deferred_proofs_digest {
                is_non_zero_flags.push(element);
            }
            for is_non_zero in is_non_zero_flags {
                for (deferred_current, deferred_public) in
                    deferred_proofs_digest.iter().zip(public_values.deferred_proofs_digest.iter())
                {
                    builder.assert_felt_eq(
                        is_non_zero * (*deferred_current - *deferred_public),
                        C::F::ZERO,
                    );
                }
            }
            if !contains_cpu {
                for (d, pub_d) in
                    deferred_proofs_digest.iter().zip(public_values.deferred_proofs_digest.iter())
                {
                    builder.assert_felt_eq(*d, *pub_d);
                }
            }
            deferred_proofs_digest.copy_from_slice(&public_values.deferred_proofs_digest);
        }

        C::range_check_felt(builder, public_values.shard, MAX_LOG_NUMBER_OF_SHARDS);
    }

    builder.cycle_tracker_v2_exit();

    builder.assert_felt_eq(exit_code, C::F::ZERO);

    let vk_digest = vk_legacy.hash(builder);
    let zero: Felt<_> = builder.eval(C::F::ZERO);
    let start_deferred_digest = [zero; POSEIDON_NUM_WORDS];
    let end_deferred_digest = [zero; POSEIDON_NUM_WORDS];

    let mut recursion_public_values_stream = [zero; RECURSIVE_PROOF_NUM_PV_ELTS];
    let recursion_public_values: &mut RecursionPublicValues<_> =
        recursion_public_values_stream.as_mut_slice().borrow_mut();
    recursion_public_values.committed_value_digest = committed_value_digest;
    recursion_public_values.deferred_proofs_digest = deferred_proofs_digest;
    recursion_public_values.start_pc = start_pc;
    recursion_public_values.next_pc = current_pc;
    recursion_public_values.start_shard = initial_shard;
    recursion_public_values.next_shard = current_shard;
    recursion_public_values.start_execution_shard = initial_execution_shard;
    recursion_public_values.next_execution_shard = current_execution_shard;
    recursion_public_values.previous_init_addr_bits = initial_previous_init_addr_bits;
    recursion_public_values.last_init_addr_bits = current_init_addr_bits;
    recursion_public_values.previous_finalize_addr_bits = initial_previous_finalize_addr_bits;
    recursion_public_values.last_finalize_addr_bits = current_finalize_addr_bits;
    recursion_public_values.zkm_vk_digest = vk_digest;
    recursion_public_values.global_chain_start = global_chain_start;
    recursion_public_values.global_chain_end = global_chain_end;
    recursion_public_values.global_sum = global_sum;
    recursion_public_values.start_reconstruct_deferred_digest = start_deferred_digest;
    recursion_public_values.end_reconstruct_deferred_digest = end_deferred_digest;
    recursion_public_values.exit_code = exit_code;
    recursion_public_values.is_complete = is_complete;
    recursion_public_values.contains_execution_shard =
        builder.eval(C::F::from_bool(cpu_shard_seen));
    recursion_public_values.vk_root = vk_root;

    recursion_public_values.digest =
        recursion_public_values_digest::<C, SC>(builder, recursion_public_values);

    assert_complete(builder, recursion_public_values, is_complete);

    SC::commit_recursion_public_values(builder, *recursion_public_values);
}

/// One witnessed shard proof: its main commitment, public values, LogUp-GKR
/// and zerocheck proofs, evaluation proof, opened values and round witness.
pub type ShardProofTuple<C> = (
    [Felt<<C as zkm_recursion_compiler::ir::Config>::F>; 8],
    Vec<Felt<<C as zkm_recursion_compiler::ir::Config>::F>>,
    zkm_pcs::shard_level::types::LogupGkrProof<
        Felt<<C as zkm_recursion_compiler::ir::Config>::F>,
        Ext<
            <C as zkm_recursion_compiler::ir::Config>::F,
            <C as zkm_recursion_compiler::ir::Config>::EF,
        >,
    >,
    zkm_pcs::shard_level::types::PartialSumcheckProof<
        Ext<
            <C as zkm_recursion_compiler::ir::Config>::F,
            <C as zkm_recursion_compiler::ir::Config>::EF,
        >,
    >,
    crate::shard_level_witness::LiftedEvalProof<C>,
    crate::chip_opened_values::JaggedShardOpenedValuesVariable<C>,
    crate::shard_level_witness::ShardRoundsWitness<C>,
);

/// What a verified shard proof fixes for the program around it.
pub struct VerifiedShard<C: CircuitConfig> {
    /// The proof's public values.
    pub public_values: Vec<Felt<C::F>>,
    /// The sum of the proof's global lookups.
    pub global_sum: [Felt<C::F>; zkm_recursion_core::air::GLOBAL_SUM_NUM_ELTS],
    /// The commitment of the main round.
    pub main_commitment: [Felt<C::F>; DIGEST_SIZE],
    /// The commitment of each trace round committed before the main round,
    /// in the order the transcript observes them.
    pub preceding_commitments: Vec<[Felt<C::F>; DIGEST_SIZE]>,
    /// `(name, height)` of the chips of each trace round, in name order: the
    /// rounds before the main round, in order, then the main round.
    pub round_chips: Vec<Vec<(String, Felt<C::F>)>>,
    /// The cells each trace round commits, its padding included, in the
    /// order of [`Self::round_chips`]. The program fixes them.
    pub round_areas: Vec<usize>,
    /// `(name, height)` of every chip of the shard, in name order.
    pub chip_heights: Vec<(String, Felt<C::F>)>,
}

/// Asserts that the trace rounds hold fewer than `2^MAX_ROUND_LOG_AREA` cells
/// without their padding, the bound the native verifier puts on them.
///
/// The lookup argument relies on it. It adds the multiplicities of equal
/// lookups in the field, so a shard has to hold fewer of them than the field
/// order. Below this area it does, whatever its chips, which the test
/// `lookups_of_a_shard_stay_below_the_field_order` of `zkm-prover` checks;
/// the widths of the chips and the row cube alone allow more.
///
/// `round_areas` are the cells the rounds commit, constants of the program,
/// and `padding_heights` the heights of each round's padding columns. The
/// jagged verifier asserts that a round's columns and padding fill its area as
/// integers, so the rounds hold `area - pad` cells. When the area is below the
/// bound there is nothing to assert. Otherwise the padding has to exceed
/// `area - 2^MAX_ROUND_LOG_AREA`: the excess less one is between 0 and
/// `2^MAX_ROUND_LOG_AREA - 1` exactly then. A negative one is at least
/// `2^MAX_ROUND_LOG_AREA - area - 1`, and it is asserted here that the field
/// puts it above `2^MAX_ROUND_LOG_AREA`, where it has no such decomposition.
fn assert_trace_area_bound<C: CircuitConfig<F = InnerVal>>(
    builder: &mut Builder<C>,
    round_areas: &[usize],
    padding_heights: &[Vec<Felt<C::F>>],
) {
    use p3_field::PrimeField32;
    const LOG_BOUND: usize = zkm_pcs::jagged::MAX_ROUND_LOG_AREA as usize;
    assert_eq!(round_areas.len(), padding_heights.len(), "every trace round has its padding");
    let area: usize = round_areas.iter().sum();
    let Some(over) = area.checked_sub(1 << LOG_BOUND) else { return };
    assert!(
        over + 1 + (1 << LOG_BOUND) < InnerVal::ORDER_U32 as usize,
        "the trace rounds commit {area} cells, too many to bound in the field"
    );
    let padding: SymbolicFelt<C::F> =
        padding_heights.iter().flatten().map(|h| SymbolicFelt::from(*h)).sum();
    let excess: Felt<C::F> = builder.eval(padding - C::F::from_usize(over + 1));
    C::num2bits(builder, excess, LOG_BOUND);
}

/// Verifies one shard proof of the chips of `chips` it names, under the key
/// `vk_legacy`: the transcript starts from the key and the public values.
/// `preceding_rounds` are the chip sets of the trace rounds before the main
/// round, in order: the proof commits the chips it names of each set in a
/// round of their own, and commits no round for a set it names no chip of.
/// `global` is the cross-shard challenge of the proof's global lookups, and
/// `with_public_values` adds the lookups of the core public values.
///
/// Every round before the main round is verified as the main round is: its
/// commitment enters the transcript, in round order, ahead of the main one,
/// its column offsets come from the heights the transcript binds, the
/// commitment is checked to bind the round's raw root to those heights, and
/// the cells the round commits are those the program fixes.
#[allow(clippy::too_many_arguments)]
pub fn verify_shard_tuple<C, SC, A>(
    builder: &mut Builder<C>,
    config: &SC,
    vk_legacy: &VerifyingKeyVariable<C, SC>,
    jagged_vk: &crate::shard::ShardVerifyingKeyVariable<C>,
    chips: &[zkm_pcs::MachineChip<SC, A>],
    preceding_rounds: &[&std::collections::BTreeSet<String>],
    num_pv_elts: usize,
    with_public_values: bool,
    global: Option<&crate::global_challenge::GlobalChallengeVariable<C>>,
    proof_tuple: ShardProofTuple<C>,
    max_log_row_count: usize,
) -> VerifiedShard<C>
where
    SC: KoalaBearFriParametersVariable<
        C,
        FriChallengerVariable = crate::challenger::DuplexChallengerVariable<C>,
        DigestVariable = [Felt<p3_koala_bear::KoalaBear>; DIGEST_SIZE],
        Val = InnerVal,
    >,
    C: CircuitConfig<F = InnerVal, EF = InnerChallenge, Bit = Felt<p3_koala_bear::KoalaBear>>,
    A: MachineAir<SC::Val>
        + for<'b> p3_air::Air<crate::constraint_folder::ShardConstraintFolder<'b, C>>,
{
    let (
        main_commit,
        public_values_raw,
        logup_gkr_proof,
        zerocheck_proof,
        evaluation_proof,
        proof_opened_values,
        rounds_witness,
    ) = proof_tuple;
    builder.cycle_tracker_v2_enter("leaf_lift".to_string());
    let chip_names: Vec<String> =
        logup_gkr_proof.logup_evaluations.chip_openings.keys().cloned().collect();

    let mut shard_chips_pre: Vec<&zkm_pcs::MachineChip<SC, A>> =
        chips.iter().filter(|c| chip_names.iter().any(|n| n.as_str() == c.name())).collect();
    shard_chips_pre.sort_by(|a, b| {
        MachineAir::<<SC as zkm_pcs::StarkGenericConfig>::Val>::name(*a)
            .cmp(&MachineAir::<<SC as zkm_pcs::StarkGenericConfig>::Val>::name(*b))
    });
    let layout = zkm_pcs::shard_level::round_layout::TraceRoundLayout::for_rounds(
        &shard_chips_pre,
        preceding_rounds,
    );
    assert_eq!(
        rounds_witness.preceding.len(),
        layout.preceding().len(),
        "a proof carries one commitment for each trace round its chips commit before the main \
         round"
    );
    let round_widths = |indices: &[usize]| -> Vec<usize> {
        indices.iter().map(|&i| p3_air::BaseAir::<InnerVal>::width(shard_chips_pre[i])).collect()
    };
    let prep_widths_pre: Vec<usize> = {
        let mut dims: Vec<(String, usize)> = chips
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
    let mut column_counts_by_round_pre: Vec<Vec<usize>> = Vec::new();
    if !prep_widths_pre.is_empty() {
        column_counts_by_round_pre.push(prep_widths_pre.clone());
    }
    column_counts_by_round_pre.extend(layout.rounds().into_iter().map(round_widths));

    let main_heights = crate::shard_proof_variable_lift::chip_height_felts_from_opened_degrees::<C>(
        builder,
        &chip_names,
        &proof_opened_values,
    );
    assert_eq!(main_heights.len(), layout.membership().len());
    crate::shard_proof_variable_lift::bind_main_heights_to_preprocessed::<C>(
        builder,
        &{
            let mut names: Vec<String> = chips
                .iter()
                .filter(|c| {
                    p3_air::BaseAir::<<SC as zkm_pcs::StarkGenericConfig>::Val>::preprocessed_width(
                        *c,
                    ) > 0
                })
                .map(MachineAir::<<SC as zkm_pcs::StarkGenericConfig>::Val>::name)
                .collect();
            names.sort();
            names
        },
        &rounds_witness.preprocessed_row_counts,
        &chip_names,
        &main_heights,
        <SC as crate::hash::FieldHasherVariable<C>>::jagged_hash_bind_in_circuit(),
    );
    let round_chips: Vec<Vec<(String, Felt<C::F>)>> = layout
        .rounds()
        .into_iter()
        .map(|indices| indices.iter().map(|&i| (chip_names[i].clone(), main_heights[i])).collect())
        .collect();
    let chip_height_felts_pre: Option<Vec<Felt<C::F>>> = Some({
        let mut heights = rounds_witness.preprocessed_row_counts.clone();
        for indices in layout.rounds() {
            heights.extend(indices.iter().map(|&i| main_heights[i]));
        }
        heights
    });
    let cps_heights: Option<&[Felt<C::F>]> = chip_height_felts_pre.as_deref();
    let mut preceding_commitments: Vec<([Felt<C::F>; 8], [Felt<C::F>; 8])> = Vec::new();
    if !prep_widths_pre.is_empty() {
        preceding_commitments
            .push((rounds_witness.preprocessed_raw_commit, jagged_vk.preprocessed_commit));
    }
    preceding_commitments
        .extend(rounds_witness.preceding.iter().map(|round| (round.raw, round.hash_bound)));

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
            let lifted = crate::shard_level_witness::lift_jagged_bundle_generic::<C, SC, _>(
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
            );
            (lifted, pack_info)
        }
        LiftedEvalProof::OuterBundle { .. } => {
            unreachable!("core path never carries an OUTER (gnark) bundle")
        }
    };
    let chip_height_bits = crate::shard_proof_variable_lift::chip_height_bits_from_opened_degrees::<
        C,
    >(builder, &chip_names, &proof_opened_values, max_log_row_count);
    let mut shard_chips: Vec<&zkm_pcs::MachineChip<SC, A>> =
        chips.iter().filter(|c| chip_names.iter().any(|n| n.as_str() == c.name())).collect();
    shard_chips.sort_by(|a, b| {
        MachineAir::<<SC as zkm_pcs::StarkGenericConfig>::Val>::name(*a)
            .cmp(&MachineAir::<<SC as zkm_pcs::StarkGenericConfig>::Val>::name(*b))
    });
    use p3_air::BaseAir;
    let _preprocessed_widths: Vec<usize> = shard_chips
        .iter()
        .map(|c| {
            p3_air::BaseAir::<<SC as zkm_pcs::StarkGenericConfig>::Val>::preprocessed_width(*c)
        })
        .collect();
    let main_widths: Vec<usize> = shard_chips
        .iter()
        .map(|c| BaseAir::<<SC as zkm_pcs::StarkGenericConfig>::Val>::width(*c))
        .collect();
    let _ = main_widths;
    let column_counts_by_round: Vec<Vec<usize>> = column_counts_by_round_pre.clone();
    let chip_metadata = crate::shard::JaggedShardVerifier::<
        crate::whir_circuit::RecursiveStackedWhirVerifier<SC>,
    >::chip_metadata_from_chips::<SC, A>(&shard_chips);
    let insertion_points = crate::shard::JaggedShardVerifier::<
        crate::whir_circuit::RecursiveStackedWhirVerifier<SC>,
    >::insertion_points_from_column_counts(&column_counts_by_round);
    let whir_pv = crate::shard_proof_variable_lift::assemble_jagged_shard_proof_variable::<C, SC, _>(
        main_commit,
        rounds_witness.preceding.iter().map(|round| round.hash_bound).collect(),
        public_values_raw.clone(),
        &logup_gkr_proof,
        &zerocheck_proof,
        whir_evaluation_proof_var,
        chip_height_bits,
    );
    let opened_values = proof_opened_values;
    let eval_public_values_fn =
        |folder: &mut crate::public_values_folder::RecursivePublicValuesConstraintFolder<C>| {
            if with_public_values {
                zkm_pcs::air::eval_public_values(folder);
            }
        };
    let jagged_evaluator_fn = super::compress_jagged::real_jagged_evaluator_fn::<
        C,
        SC::FriChallengerVariable,
    >(builder, {
        let widths: usize = column_counts_by_round.iter().flatten().sum::<usize>();
        let witness_pads: usize =
            rounds_witness.padding_heights.iter().map(|p| p.len()).sum::<usize>();
        let (total_cols, packing_pads) = pack_info;
        zkm_pcs::jagged_pcs::jagged_column_count(
            total_cols,
            widths,
            packing_pads,
            Some(witness_pads),
            "core",
        )
    });
    let mut challenger = config.challenger_variable(builder);

    {
        use crate::challenger::CanObserveVariable;
        let num_pv = num_pv_elts;
        vk_legacy.observe_into(builder, &mut challenger);
        for &pv in public_values_raw[0..num_pv].iter() {
            CanObserveVariable::observe(&mut challenger, builder, pv);
        }
    }

    let (lsh, round_areas) = match &evaluation_proof {
        LiftedEvalProof::WhirBundle { host, whir_proof, .. } => {
            let lsh = host.commit.log_stacking_height;
            let stripes = &whir_proof.batch_evaluations;
            let trace_rounds = layout.rounds().len();
            assert!(
                trace_rounds <= stripes.len(),
                "the opening covers every trace round of the proof"
            );
            let areas = stripes[stripes.len() - trace_rounds..]
                .iter()
                .map(|round| round.len() << lsh)
                .collect::<Vec<usize>>();
            (lsh, areas)
        }
        _ => unreachable!("whir proof variable implies a WhirBundle"),
    };
    let padding_heights = &rounds_witness.padding_heights;
    let first_trace_round = padding_heights.len() - round_areas.len();
    assert_trace_area_bound::<C>(builder, &round_areas, &padding_heights[first_trace_round..]);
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
    builder.cycle_tracker_v2_exit();
    let global_sum = whir_verifier.verify_shard::<C, SC, A, SC::FriChallengerVariable, SC, _, _>(
        builder,
        jagged_vk,
        &whir_pv,
        &shard_chips,
        &chip_metadata,
        &opened_values,
        &insertion_points,
        &mut challenger,
        num_pv_elts,
        eval_public_values_fn,
        jagged_evaluator_fn,
        global,
        &layout,
    );
    let global_sum: Ext<C::F, C::EF> = builder.eval(global_sum);
    let global_sum = builder.ext2felt_v2(global_sum);
    let chip_heights = chip_names.iter().cloned().zip(main_heights.iter().copied()).collect();
    VerifiedShard {
        public_values: public_values_raw,
        global_sum,
        main_commitment: main_commit,
        preceding_commitments: rounds_witness
            .preceding
            .iter()
            .map(|round| round.hash_bound)
            .collect(),
        round_chips,
        round_areas,
        chip_heights,
    }
}

/// Domain tag hashed first into
/// [`ZKMCoreWitnessValues::shape_key`], the normalize program's
/// cache key.
///
/// It keeps a core key distinct from a compress or wrap key even when the
/// fields hashed after it coincide; those keys open with
/// `COMPRESS_SHAPE_KEY_DOMAIN` and `WRAP_SHAPE_KEY_DOMAIN`.  The value is
/// arbitrary and only has to differ from theirs.  Changing it changes every
/// core key, including the names of normalize programs in the on-disk
/// program cache.
const CORE_SHAPE_KEY_DOMAIN: u32 = 0xC0_FE_BA_12;

impl ZKMCoreWitnessValues<zkm_pcs::koala_bear_poseidon2::KoalaBearPoseidon2> {
    /// Construct a dummy witness for a given recursion shape.
    /// Drives the multi-chip whir dummy helper for each shard
    /// in `shape.proof_shapes`, producing a witness whose
    /// `chip_heights` cardinality matches a real proof
    /// shard-by-shard.
    ///
    /// Sole dummy constructor for the whir recursion pipeline.
    /// Used by `program_from_shape` to build whir recursion
    /// programs from cached shapes.
    pub fn dummy(
        machine: &zkm_pcs::StarkMachine<
            zkm_pcs::koala_bear_poseidon2::KoalaBearPoseidon2,
            zkm_core_machine::mips::MipsAir<p3_koala_bear::KoalaBear>,
        >,
        shape: &super::core::ZKMRecursionShape,
    ) -> Self {
        assert_eq!(
            shape.proof_shapes.len(),
            1,
            "normalize is single-shard: ZKMCoreWitnessValues::dummy \
             expects exactly one proof shape, got {}",
            shape.proof_shapes.len()
        );
        let rows: Vec<(String, usize)> = shape.proof_shapes[0]
            .inner
            .iter()
            .map(|(name, log_h)| (name.clone(), 1usize << *log_h))
            .collect();
        Self::dummy_rows(machine, &rows, shape.is_complete)
    }

    /// [`Self::dummy`] for a shard whose chips sit at exactly `rows`
    /// (name, row count) — any row count, not only a power of two, so a real
    /// shard's heights can be replayed through the dummy path and its
    /// normalize program compared with an enumerated representative's.
    pub fn dummy_rows(
        machine: &zkm_pcs::StarkMachine<
            zkm_pcs::koala_bear_poseidon2::KoalaBearPoseidon2,
            zkm_core_machine::mips::MipsAir<p3_koala_bear::KoalaBear>,
        >,
        rows: &[(String, usize)],
        is_complete: bool,
    ) -> Self {
        let (vk0, proof0) = crate::stark::dummy_vk_and_shard_proof_rows::<
            _,
            zkm_core_machine::mips::MipsAir<p3_koala_bear::KoalaBear>,
        >(machine, rows);
        let vks = [vk0];
        let shard_proofs = vec![proof0];
        use std::collections::BTreeMap;
        let mut prep_by_name: BTreeMap<
            String,
            (zkm_pcs::SerializableDomain<p3_koala_bear::KoalaBear>, (usize, usize)),
        > = BTreeMap::new();
        for vk in vks.iter() {
            for (name, ser_domain, dims) in vk.chip_information.iter() {
                prep_by_name
                    .entry(name.clone())
                    .and_modify(|(d, m)| {
                        if ser_domain.log_size > d.log_size {
                            *d = *ser_domain;
                            *m = *dims;
                        }
                    })
                    .or_insert_with(|| (*ser_domain, *dims));
            }
        }
        let mut chip_information: Vec<(
            String,
            zkm_pcs::SerializableDomain<p3_koala_bear::KoalaBear>,
            (usize, usize),
        )> = prep_by_name.into_iter().map(|(name, (dom, dims))| (name, dom, dims)).collect();
        chip_information.sort_by(|a, b| a.0.cmp(&b.0));
        let chip_ordering = chip_information
            .iter()
            .enumerate()
            .map(|(i, (name, _, _))| (name.clone(), i))
            .collect::<hashbrown::HashMap<_, _>>();
        let vk = StarkVerifyingKey {
            commit: crate::fri::dummy_commit(),
            pc_start: p3_koala_bear::KoalaBear::ZERO,
            chip_information,
            chip_ordering,
        };
        Self {
            vk,
            shard_proofs,
            is_complete,
            is_first_shard: true,
            vk_root: [p3_koala_bear::KoalaBear::ZERO; DIGEST_SIZE],
            global_chain_heads: [[p3_koala_bear::KoalaBear::ZERO; DIGEST_SIZE];
                zkm_pcs::logup_gkr::GLOBAL_CHAIN_LANE_COUNT],
            global_round_lanes: vec![0],
        }
    }

    /// Structural signature of the witness layout — the normalize program
    /// cache key.
    ///
    /// `shape_key(a) == shape_key(b)  ⟹  normalize_program(a) == normalize_program(b)`
    /// bytewise.  The walk hashes every variable-length collection the
    /// `Witnessable::write` traversal meets, in write order, plus the two
    /// host-side (compile-time) projections `build_normalize_program`
    /// feeds the builder alongside the witness:
    ///
    ///   * the per-shard `chip_heights` KEY SET — `verify_core_jagged`
    ///     filters the machine's chips by these names and derives
    ///     `column_counts_by_round` from the survivors.  The height VALUES are
    ///     not baked: both consumers
    ///     (`chip_height_bits_from_opened_degrees`,
    ///     `finalize_carried_opened_values`) derive the height bits from the
    ///     WITNESSED per-chip `degree`, whose width is the fixed
    ///     `max_log_row_count + 1`.
    ///   * `vk.chip_information.len()` — the recursion vk hash folds one
    ///     `[name_digest, prep_width]` pair per preprocessed chip, i.e. two
    ///     witness reads per entry, so the prep-chip COUNT is structural.
    ///
    /// Walk order MUST mirror the core-level `Witnessable::<C>::write` impl in
    /// `crates/recursion/circuit/src/machine/witness.rs` and the per-shard
    /// `JaggedShardProof` one in
    /// `crates/recursion/circuit/src/shard_level_witness.rs` (delegated to
    /// [`crate::machine::shape_signature::hash_shard_proof_structure`]).
    pub fn shape_key(&self) -> u64 {
        use std::hash::{Hash, Hasher};
        let mut h = std::collections::hash_map::DefaultHasher::new();

        CORE_SHAPE_KEY_DOMAIN.hash(&mut h);

        self.vk.chip_information.len().hash(&mut h);
        self.vk.chip_ordering.len().hash(&mut h);

        self.shard_proofs.len().hash(&mut h);
        for sp in self.shard_proofs.iter() {
            crate::machine::shape_signature::hash_shard_proof_structure(sp, &mut h);
            sp.chip_heights.len().hash(&mut h);
            for name in sp.chip_heights.keys() {
                name.hash(&mut h);
            }
        }

        self.is_complete.hash(&mut h);
        self.is_first_shard.hash(&mut h);

        h.finish()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::utils::tests::run_test_recursion;
    use zkm_recursion_compiler::config::InnerConfig;

    const STRIPE: usize = 1 << 21;
    const BOUND: usize = 1 << zkm_pcs::jagged::MAX_ROUND_LOG_AREA;

    /// Runs the trace-area bound on two rounds that commit `areas` cells, with
    /// the padding `padding`.
    fn run_trace_area_bound(areas: [usize; 2], padding: [&[usize]; 2]) {
        let mut builder = Builder::<InnerConfig>::default();
        let padding = padding.map(|round| {
            round.iter().map(|h| builder.constant(InnerVal::from_usize(*h))).collect::<Vec<_>>()
        });
        assert_trace_area_bound::<InnerConfig>(&mut builder, &areas, &padding);
        run_test_recursion(builder.into_operations(), std::iter::empty());
    }

    /// Rounds that commit `2^30` cells or more pass with one cell less than
    /// that besides the padding, and with no cell.
    #[test]
    fn trace_area_bound_accepts_areas_below_the_bound() {
        run_trace_area_bound([BOUND / 2, BOUND / 2], [&[1], &[0, 0]]);
        run_trace_area_bound([BOUND / 2, BOUND / 2 + STRIPE], [&[STRIPE], &[1, 0]]);
        run_trace_area_bound([BOUND / 2, BOUND], [&[BOUND / 2], &[BOUND]]);
    }

    #[test]
    #[should_panic]
    fn trace_area_bound_rejects_the_bound() {
        run_trace_area_bound([BOUND / 2, BOUND / 2 + STRIPE], [&[STRIPE], &[0, 0]]);
    }

    #[test]
    #[should_panic]
    fn trace_area_bound_rejects_rounds_without_padding() {
        run_trace_area_bound([BOUND / 2, BOUND], [&[0], &[0]]);
    }
}
