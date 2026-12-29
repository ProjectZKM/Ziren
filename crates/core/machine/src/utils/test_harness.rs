//! Prove/verify harnesses that only tests, examples and benches call.
//!
//! Nothing on a proving path reaches them; they live apart from `prove.rs`
//! (`prove`, `prove_with_context`, `trace_checkpoint` — what the CPU and CUDA
//! provers actually drive) so the split is visible at the module level.
//!
//! `run_test`, `run_test_io` and `run_test_core` stay `pub` here rather than
//! joining the recursion crates' harness in `zkm_pcs::test_harness`, for two
//! reasons that both have to hold:
//!
//!  * this crate's own `examples/playground.rs` and
//!    `tests/mipstest_instruction_suites.rs` are separate compilation units,
//!    so they cannot see `#[cfg(test)]` items; and
//!  * their signatures carry this crate's own concrete types (`ZKMStdin`),
//!    which `zkm-pcs` cannot name without depending on
//!    this crate, and that dependency runs the wrong way.
//!
//! Everything below the `run_test*` group is `#[cfg(test)]`: only this crate's
//! own unit tests reach it, so it never enters a shipped build.

#[cfg(test)]
use p3_air::Air;
use p3_koala_bear::KoalaBear;
use zkm_core_executor::{Executor, Program, ZKMContext};
use zkm_pcs::{
    koala_bear_poseidon2::KoalaBearPoseidon2, MachineProof, MachineProver,
    MachineVerificationError, StarkGenericConfig, ZKMCoreOpts,
};
use zkm_primitives::io::ZKMPublicValues;

use crate::io::ZKMStdin;
use crate::mips::MipsAir;
use crate::utils::prove_with_context;

/// Runs a program and returns the public values stream.
pub fn run_test_io<P: MachineProver<KoalaBearPoseidon2, MipsAir<KoalaBear>>>(
    program: Program,
    inputs: ZKMStdin,
) -> Result<ZKMPublicValues, MachineVerificationError<KoalaBearPoseidon2>> {
    let runtime = tracing::debug_span!("runtime.run(...)").in_scope(|| {
        let mut runtime = Executor::new(program, ZKMCoreOpts::default());
        runtime.write_vecs(&inputs.buffer);
        runtime.run().unwrap();
        runtime
    });
    let public_values = ZKMPublicValues::from(&runtime.state.public_values_stream);

    let _ = run_test_core::<P>(runtime, inputs)?;
    Ok(public_values)
}

pub fn run_test<P: MachineProver<KoalaBearPoseidon2, MipsAir<KoalaBear>>>(
    program: Program,
) -> Result<MachineProof<KoalaBearPoseidon2>, MachineVerificationError<KoalaBearPoseidon2>> {
    run_test_with_stdin::<P>(program, ZKMStdin::new())
}

/// [`run_test`] for a program that READS its input.
///
/// A guest that reads more than the caller wrote fails execution with
/// `InvalidSyscallArgs`, before any proving happens — so the input has to reach
/// the executor, not only the prover. `run_test` is this with an empty stdin,
/// which is correct only for a guest that reads nothing.
pub fn run_test_with_stdin<P: MachineProver<KoalaBearPoseidon2, MipsAir<KoalaBear>>>(
    program: Program,
    inputs: ZKMStdin,
) -> Result<MachineProof<KoalaBearPoseidon2>, MachineVerificationError<KoalaBearPoseidon2>> {
    let runtime = tracing::debug_span!("runtime.run(...)").in_scope(|| {
        let mut runtime = Executor::new(program, ZKMCoreOpts::default());
        runtime.write_vecs(&inputs.buffer);
        runtime.run().unwrap();
        runtime
    });
    run_test_core::<P>(runtime, inputs)
}

#[allow(unused_variables)]
pub fn run_test_core<P: MachineProver<KoalaBearPoseidon2, MipsAir<KoalaBear>>>(
    runtime: Executor,
    inputs: ZKMStdin,
) -> Result<MachineProof<KoalaBearPoseidon2>, MachineVerificationError<KoalaBearPoseidon2>> {
    let config = KoalaBearPoseidon2::new();
    let machine = MipsAir::machine(config);
    let prover = P::new(machine);

    let (pk, _) = prover.setup(runtime.program.as_ref());
    let (proof, output, _) = prove_with_context(
        &prover,
        &pk,
        Program::clone(&runtime.program),
        &inputs,
        ZKMCoreOpts::default(),
        ZKMContext::default(),
    )
    .unwrap();

    let config = KoalaBearPoseidon2::new();
    let machine = MipsAir::machine(config);
    let (pk, vk) = machine.setup(runtime.program.as_ref());
    let mut challenger = machine.config().challenger();
    machine.verify(&vk, &proof, &mut challenger).unwrap();

    Ok(proof)
}

#[cfg(test)]
use p3_matrix::dense::RowMajorMatrix;
#[cfg(test)]
use p3_uni_stark::Proof;
#[cfg(test)]
use zkm_pcs::UniConfig;

/// `p3_uni_stark::prove` over a single hand-built AIR fixture.
///
/// The `DebugConstraintBuilder` bound is unconditional: `p3_uni_stark` requires
/// it only under `debug_assertions`, a `where` clause cannot be `cfg_attr`-gated,
/// and every chip AIR is generic over its builder.
///
/// `_challenger` is unread -- `p3_uni_stark` builds its own transcript -- and kept
/// only because the fixtures pass one.
#[cfg(test)]
pub fn uni_stark_prove<SC, A>(
    config: &SC,
    air: &A,
    _challenger: &mut SC::Challenger,
    trace: RowMajorMatrix<SC::Val>,
) -> Proof<UniConfig<SC>>
where
    SC: StarkGenericConfig<Val = p3_koala_bear::KoalaBear>,
    SC::Pcs: p3_commit::UnivariateStarkPcs<SC::Challenge, SC::Challenger>,
    A: Air<p3_uni_stark::SymbolicAirBuilder<SC::Val>>
        + for<'a> Air<p3_uni_stark::ProverConstraintFolder<'a, UniConfig<SC>>>
        + for<'a> Air<p3_air::DebugConstraintBuilder<'a, SC::Val>>
        + p3_uni_stark::QuotientAir<UniConfig<SC>>,
{
    p3_uni_stark::prove(&UniConfig(config.clone()), air, trace, &[]).unwrap()
}

/// `p3_uni_stark::verify` over a single hand-built AIR fixture.
///
/// See [`uni_stark_prove`].
#[cfg(test)]
pub fn uni_stark_verify<SC, A>(
    config: &SC,
    air: &A,
    _challenger: &mut SC::Challenger,
    proof: &Proof<UniConfig<SC>>,
) -> Result<(), p3_uni_stark::VerificationError<p3_uni_stark::PcsError<UniConfig<SC>>>>
where
    SC: StarkGenericConfig<Val = p3_koala_bear::KoalaBear>,
    SC::Pcs: p3_commit::UnivariateStarkPcs<SC::Challenge, SC::Challenger>,
    A: Air<p3_uni_stark::SymbolicAirBuilder<SC::Val>>
        + for<'a> Air<p3_uni_stark::VerifierConstraintFolder<'a, UniConfig<SC>>>
        + for<'a> Air<p3_air::DebugConstraintBuilder<'a, SC::Val>>,
{
    p3_uni_stark::verify(&UniConfig(config.clone()), air, proof, &[])
}

/// Pad a row-major buffer of `N`-wide rows out to a power-of-two height (at
/// least 16 rows) with `T::default()`.
///
/// Production chips pad with [`crate::utils::next_multiple_of_32`]; this is the
/// power-of-two variant the hand-built single-chip AIR fixtures need, because
/// `p3_uni_stark` only proves power-of-two trace heights.
#[cfg(test)]
pub fn pad_to_power_of_two<const N: usize, T: Clone + Default>(values: &mut Vec<T>) {
    debug_assert!(values.len().is_multiple_of(N));
    let mut n_real_rows = values.len() / N;
    if n_real_rows < 16 {
        n_real_rows = 16;
    }
    values.resize(n_real_rows.next_power_of_two() * N, T::default());
}

/// The raw traces of one shard's chips, by chip name, before they are padded
/// and committed.
#[cfg(test)]
pub type RawTraces = std::collections::BTreeMap<String, RowMajorMatrix<KoalaBear>>;

/// The challenge a global proof of the core machine is made under.
#[cfg(test)]
pub type CoreGlobalChallenge = zkm_pcs::logup_gkr::GlobalChallenge<
    KoalaBear,
    <KoalaBearPoseidon2 as StarkGenericConfig>::Challenge,
>;

/// A core proof of `program` on `stdin` from a prover that deviates from the
/// protocol. It traces the shards as [`prove_with_context`] does, then `edit`
/// changes the shards' raw traces and records, in shard order, before
/// anything is committed: the records hold the public values a shard is
/// proven with. The edited global rounds are bound into the hash chain, and
/// each global proof opens up to `rounds_per_proof` consecutive rounds under
/// the challenge `challenge` returns for the shard of its first round, given
/// the one the chain fixes.
#[cfg(test)]
pub fn prove_edited(
    prover: &zkm_pcs::CpuProver<KoalaBearPoseidon2, MipsAir<KoalaBear>>,
    program: &Program,
    stdin: &ZKMStdin,
    opts: ZKMCoreOpts,
    edit: impl FnOnce(&mut [RawTraces], &mut [zkm_core_executor::ExecutionRecord]),
    challenge: impl Fn(usize, &CoreGlobalChallenge) -> CoreGlobalChallenge,
    rounds_per_proof: usize,
) -> MachineProof<KoalaBearPoseidon2> {
    let mut records =
        crate::utils::shard_records::<KoalaBearPoseidon2, _>(prover, program, stdin, opts).unwrap();
    let mut raw: Vec<RawTraces> = records.iter().map(|record| raw_traces(prover, record)).collect();
    edit(&mut raw, &mut records);
    prove_raw(prover, program, raw, &records, challenge, rounds_per_proof)
}

/// The traces of the chips the honest prover puts in the shard of `record`.
#[cfg(test)]
pub fn raw_traces(
    prover: &zkm_pcs::CpuProver<KoalaBearPoseidon2, MipsAir<KoalaBear>>,
    record: &zkm_core_executor::ExecutionRecord,
) -> RawTraces {
    use zkm_pcs::air::MachineAir;

    prover
        .machine()
        .shard_chips(record)
        .map(|chip| {
            let trace = chip
                .generate_trace(record, &mut zkm_core_executor::ExecutionRecord::default())
                .unwrap();
            (chip.name(), trace)
        })
        .collect()
}

/// A core proof under the key of `program` whose shards hold the tables `raw`
/// and the public values of `records`. The global proofs are made as
/// [`prove_edited`] makes them.
#[cfg(test)]
pub fn prove_raw(
    prover: &zkm_pcs::CpuProver<KoalaBearPoseidon2, MipsAir<KoalaBear>>,
    program: &Program,
    raw: Vec<RawTraces>,
    records: &[zkm_core_executor::ExecutionRecord],
    challenge: impl Fn(usize, &CoreGlobalChallenge) -> CoreGlobalChallenge,
    rounds_per_proof: usize,
) -> MachineProof<KoalaBearPoseidon2> {
    let (pk, _) = prover.setup(program);
    let cube = zkm_pcs::shard_level::verifier::JaggedShardVerifier::production_default()
        .max_log_row_count as u32;
    let traces: Vec<zkm_pcs::Traces<KoalaBear>> = raw
        .into_iter()
        .map(|shard| zkm_pcs::Traces {
            named_traces: shard
                .into_iter()
                .map(|(name, trace)| (name, zkm_pcs::into_padded(trace, cube, None)))
                .collect(),
        })
        .collect();

    let mut challenger = prover.machine().config().challenger();
    zkm_pcs::MachineProvingKey::observe_into(&pk, &mut challenger);
    let (mut shard_proofs, tables): (Vec<_>, Vec<_>) = records
        .iter()
        .zip(traces)
        .map(|(record, traces)| {
            let data = prover.commit(record, traces, None);
            let tables = prover.global_round_tables(&data);
            (prover.open(&pk, data, &mut challenger.clone()).unwrap(), tables)
        })
        .unzip();
    prover.machine().assign_global_chain_lanes(&mut shard_proofs);
    let rounds = shard_proofs
        .iter()
        .map(|proof| prover.machine().global_round_binding(proof))
        .collect::<Vec<_>>();
    let global = prover
        .machine()
        .global_challenge(
            &challenger,
            rounds.iter().map(Option::as_ref),
            shard_proofs.iter().map(|proof| proof.global_chain_lane),
        )
        .expect("the core machine has global lookups");

    let (shards, committed): (Vec<_>, Vec<_>) = rounds
        .iter()
        .zip(tables)
        .enumerate()
        .filter_map(|(i, (round, tables))| Some((i, (round.as_ref()?, tables?))))
        .unzip();
    let global_proofs = prover
        .machine()
        .global_proof_groups(committed.iter().map(|(round, _)| *round), rounds_per_proof)
        .into_iter()
        .map(|group| {
            let global = challenge(shards[group.start], &global);
            prover.prove_global_rounds(&pk, &committed[group], &global, &challenger).unwrap()
        })
        .collect();
    MachineProof { shard_proofs, global_proofs }
}

/// The honest verifier's result on `proof` as a proof of `program`.
#[cfg(test)]
pub fn verify_core_proof(
    program: &Program,
    proof: &MachineProof<KoalaBearPoseidon2>,
) -> Result<(), MachineVerificationError<KoalaBearPoseidon2>> {
    let machine = MipsAir::machine(KoalaBearPoseidon2::new());
    let (_, vk) = machine.setup(program);
    machine.verify(&vk, proof, &mut machine.config().challenger())
}

/// The input the fibonacci test program reads: the number of rounds.
#[cfg(test)]
pub fn fibonacci_stdin() -> ZKMStdin {
    let mut stdin = ZKMStdin::new();
    stdin.write(&10u32);
    stdin
}

/// Options that cut the fibonacci test program into several shards.
#[cfg(test)]
pub fn multi_shard_opts() -> ZKMCoreOpts {
    ZKMCoreOpts { shard_size: 1 << 10, ..ZKMCoreOpts::default() }
}

/// The verifier's reason for rejecting a proof: the shard verifier's own
/// message for a shard proof, the error otherwise.
#[cfg(test)]
pub fn rejection(error: &MachineVerificationError<KoalaBearPoseidon2>) -> String {
    match error {
        MachineVerificationError::InvalidShardProof(inner) => inner.to_string(),
        other => format!("{other:?}"),
    }
}
