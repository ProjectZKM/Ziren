//! Tests of the prover that use its crate-private parts, with the harness the
//! topic files share.

use std::{
    collections::BTreeSet,
    fs::File,
    io::{Read, Write},
};

use super::*;

use crate::build::try_build_plonk_bn254_artifacts_dev;
use anyhow::Result;

use build::{build_constraints_and_witness, try_build_groth16_bn254_artifacts_dev};
use p3_field::PrimeField32;

use zkm_recursion_circuit::machine::ZKMRecursionShape;
use zkm_recursion_core::air::RecursionPublicValues;

#[cfg(test)]
use serial_test::serial;
use utils::zkm_vkey_digest_koalabear;
#[cfg(test)]
use zkm_core_machine::utils::setup_logger;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Test {
    Core,
    Compress,
    Shrink,
    Wrap,
    CircuitTest,
    All,
}

pub fn test_e2e_prover<C: ZKMProverComponents>(
    prover: &ZKMProver<C>,
    elf: &[u8],
    stdin: ZKMStdin,
    opts: ZKMProverOpts,
    test_kind: Test,
) -> Result<()> {
    run_e2e_prover_with_options(prover, elf, stdin, opts, test_kind, true)
}

pub fn bench_e2e_prover<C: ZKMProverComponents>(
    prover: &ZKMProver<C>,
    elf: &[u8],
    stdin: ZKMStdin,
    opts: ZKMProverOpts,
    test_kind: Test,
) -> Result<()> {
    run_e2e_prover_with_options(prover, elf, stdin, opts, test_kind, false)
}

pub fn run_e2e_prover_with_options<C: ZKMProverComponents>(
    prover: &ZKMProver<C>,
    elf: &[u8],
    stdin: ZKMStdin,
    opts: ZKMProverOpts,
    test_kind: Test,
    verify: bool,
) -> Result<()> {
    tracing::info!("initializing prover");
    let context = ZKMContext::default();

    tracing::info!("setup elf");
    let (_, pk_d, program, vk) = prover.setup(elf);

    tracing::info!("prove core");
    let core_proof = prover.prove_core(&pk_d, program, &stdin, opts, context)?;
    let public_values = core_proof.public_values.clone();

    if verify {
        tracing::info!("verify core");
        prover.verify(&core_proof.proof, &vk)?;
    }

    if test_kind == Test::Core {
        return Ok(());
    }

    let core_bytes = bincode::serialize(&core_proof.proof).unwrap();
    tracing::info!("core proof size: {} bytes", core_bytes.len());
    tracing::info!("compress");
    let compress_span = tracing::debug_span!("compress").entered();
    let compressed_proof = prover.compress(&vk, core_proof, vec![], opts)?;
    compress_span.exit();
    let compressed_bytes = bincode::serialize(&compressed_proof).unwrap();
    tracing::info!("compressed proof size: {} bytes", compressed_bytes.len());
    if let Ok(dir) = std::env::var("ZIREN_SAVE_PROOFS") {
        std::fs::create_dir_all(&dir)?;
        std::fs::write(format!("{dir}/compressed_proof.bin"), &compressed_bytes)?;
        std::fs::write(format!("{dir}/vk.bin"), bincode::serialize(&vk).unwrap())?;
        tracing::info!("compressed proof and vk saved under {dir}");
    }

    if verify {
        tracing::info!("verify compressed");
        prover.verify_compressed(&compressed_proof, &vk)?;
    }

    if test_kind == Test::Compress {
        return Ok(());
    }

    tracing::info!("shrink");
    let shrink_proof = prover.shrink(compressed_proof, opts)?;
    tracing::info!("shrink proof size: {} bytes", bincode::serialize(&shrink_proof).unwrap().len());

    if verify {
        tracing::info!("verify shrink");
        prover.verify_shrink(&shrink_proof, &vk)?;
    }

    if test_kind == Test::Shrink {
        return Ok(());
    }

    tracing::info!("wrap bn254");
    let wrapped_bn254_proof = prover.wrap_bn254(shrink_proof, opts)?;
    let bytes = bincode::serialize(&wrapped_bn254_proof).unwrap();
    tracing::info!("wrap_bn254 proof size: {} bytes", bytes.len());

    let mut file = File::create("proof-with-pis.bin").unwrap();
    file.write_all(bytes.as_slice()).unwrap();

    let mut file = File::open("proof-with-pis.bin").unwrap();
    let mut bytes = Vec::new();
    file.read_to_end(&mut bytes).unwrap();

    let wrapped_bn254_proof = bincode::deserialize(&bytes).unwrap();

    if verify {
        tracing::info!("verify wrap bn254");
        prover.verify_wrap_bn254(&wrapped_bn254_proof, &vk).unwrap();
    }

    if test_kind == Test::Wrap {
        return Ok(());
    }

    tracing::info!("checking vkey hash koalabear");
    let vk_digest_koalabear = zkm_vkey_digest_koalabear(&wrapped_bn254_proof);
    assert_eq!(vk_digest_koalabear, vk.hash_koalabear());

    tracing::info!("checking vkey hash bn254");
    let vk_digest_bn254 = zkm_vkey_digest_bn254(&wrapped_bn254_proof);
    assert_eq!(vk_digest_bn254, vk.hash_bn254());

    tracing::info!("Test the outer circuit");
    let (constraints, witness) =
        build_constraints_and_witness(&wrapped_bn254_proof.vk, &wrapped_bn254_proof.proof);
    PlonkBn254Prover::test(constraints.clone(), witness.clone());
    tracing::info!("Circuit PLONK test succeeded");
    Groth16Bn254Prover::test(constraints, witness);
    tracing::info!("Circuit GROTH16 test succeeded");

    if test_kind == Test::CircuitTest {
        return Ok(());
    }

    tracing::info!("generate plonk bn254 proof");
    let artifacts_dir =
        try_build_plonk_bn254_artifacts_dev(&wrapped_bn254_proof.vk, &wrapped_bn254_proof.proof);
    let plonk_bn254_proof = prover.wrap_plonk_bn254(wrapped_bn254_proof.clone(), &artifacts_dir);
    println!("{plonk_bn254_proof:?}");

    prover.verify_plonk_bn254(&plonk_bn254_proof, &vk, &public_values, &artifacts_dir)?;

    tracing::info!("generate groth16 bn254 proof");
    let artifacts_dir =
        try_build_groth16_bn254_artifacts_dev(&wrapped_bn254_proof.vk, &wrapped_bn254_proof.proof);
    let groth16_bn254_proof = prover.wrap_groth16_bn254(wrapped_bn254_proof, &artifacts_dir);
    println!("{groth16_bn254_proof:?}");

    if verify {
        prover.verify_groth16_bn254(&groth16_bn254_proof, &vk, &public_values, &artifacts_dir)?;
    }

    Ok(())
}

pub fn test_e2e_with_deferred_proofs_prover<C: ZKMProverComponents>(
    opts: ZKMProverOpts,
) -> Result<()> {
    let keccak_elf = test_artifacts::KECCAK_SPONGE_ELF;

    let verify_elf = test_artifacts::VERIFY_PROOF_ELF;

    tracing::info!("initializing prover");
    let prover = ZKMProver::<C>::new();

    tracing::info!("setup keccak elf");
    let (_, keccak_pk_d, keccak_program, keccak_vk) = prover.setup(keccak_elf);

    tracing::info!("setup verify elf");
    let (_, verify_pk_d, verify_program, verify_vk) = prover.setup(verify_elf);

    tracing::info!("prove subproof 1");
    let mut stdin = ZKMStdin::new();
    stdin.write(&1usize);
    stdin.write(&vec![0u8, 0, 0]);
    let deferred_proof_1 = prover.prove_core(
        &keccak_pk_d,
        keccak_program.clone(),
        &stdin,
        opts,
        Default::default(),
    )?;
    let pv_1 = deferred_proof_1.public_values.as_slice().to_vec().clone();

    tracing::info!("prove subproof 2");
    let mut stdin = ZKMStdin::new();
    stdin.write(&3usize);
    stdin.write(&vec![0u8, 1, 2]);
    stdin.write(&vec![2, 3, 4]);
    stdin.write(&vec![5, 6, 7]);
    let deferred_proof_2 =
        prover.prove_core(&keccak_pk_d, keccak_program, &stdin, opts, Default::default())?;
    let pv_2 = deferred_proof_2.public_values.as_slice().to_vec().clone();

    tracing::info!("compress subproof 1");
    let deferred_reduce_1 = prover.compress(&keccak_vk, deferred_proof_1, vec![], opts)?;

    tracing::info!("compress subproof 2");
    let deferred_reduce_2 = prover.compress(&keccak_vk, deferred_proof_2, vec![], opts)?;

    let mut stdin = ZKMStdin::new();
    let vkey_digest = keccak_vk.hash_koalabear();
    let vkey_digest: [u32; 8] =
        vkey_digest.iter().map(|n| n.as_canonical_u32()).collect::<Vec<_>>().try_into().unwrap();
    stdin.write(&vkey_digest);
    stdin.write(&vec![pv_1.clone(), pv_2.clone(), pv_2.clone()]);
    stdin.write_proof(deferred_reduce_1.clone(), keccak_vk.vk.clone());
    stdin.write_proof(deferred_reduce_2.clone(), keccak_vk.vk.clone());
    stdin.write_proof(deferred_reduce_2.clone(), keccak_vk.vk.clone());

    tracing::info!("proving verify program (core)");
    let verify_proof =
        prover.prove_core(&verify_pk_d, verify_program, &stdin, opts, Default::default())?;

    tracing::info!("compress verify program");
    let verify_reduce = prover.compress(
        &verify_vk,
        verify_proof,
        vec![deferred_reduce_1, deferred_reduce_2.clone(), deferred_reduce_2],
        opts,
    )?;
    let reduce_pv: &RecursionPublicValues<_> =
        verify_reduce.proof.public_values.as_slice().borrow();
    println!("deferred_hash: {:?}", reduce_pv.deferred_proofs_digest);
    println!("complete: {:?}", reduce_pv.is_complete);

    tracing::info!("verify verify program");
    prover.verify_compressed(&verify_reduce, &verify_vk)?;

    let shrink_proof = prover.shrink(verify_reduce, opts)?;

    tracing::info!("verify shrink");
    prover.verify_shrink(&shrink_proof, &verify_vk)?;

    tracing::info!("wrap bn254");
    let wrapped_bn254_proof = prover.wrap_bn254(shrink_proof, opts)?;

    tracing::info!("verify wrap bn254");
    println!("verify wrap bn254 {:#?}", wrapped_bn254_proof.vk.commit);
    prover.verify_wrap_bn254(&wrapped_bn254_proof, &verify_vk).unwrap();

    Ok(())
}

/// The fibonacci test guest reads its `n` from standard input (as
/// `examples/fibonacci` does), so every caller has to supply one. Ten keeps
/// the cycle count the tests were tuned against.
fn fib_stdin(n: u32) -> ZKMStdin {
    let mut stdin = ZKMStdin::new();
    stdin.write(&n);
    stdin
}

/// The shards of the fibonacci guest on the input `n`, cut small, each
/// proven on its own with its global round on the lane `lane_of` gives it
/// by its position among the global rounds: the shard proofs, each global
/// round with its lane and tables in shard order, the global challenge,
/// and the core machine's challenger after the verifying key.
#[allow(clippy::type_complexity)]
fn prove_shards_on_chain_lanes(
    prover: &ZKMProver<DefaultProverComponents>,
    pk: &DeviceProvingKey<DefaultProverComponents>,
    program: &Program,
    n: u32,
    lane_of: impl Fn(usize) -> u8,
) -> Result<(
    Vec<ShardProof<CoreSC>>,
    Vec<(u8, zkm_pcs::logup_gkr::GlobalRoundBinding<KoalaBear>, zkm_pcs::Traces<KoalaBear>)>,
    zkm_pcs::logup_gkr::GlobalChallenge<KoalaBear, Challenge<CoreSC>>,
    <CoreSC as StarkGenericConfig>::Challenger,
)> {
    let opts = ZKMCoreOpts { shard_size: 1 << 10, ..ZKMCoreOpts::default() };
    prove_records_on_chain_lanes(prover, pk, program, &fib_stdin(n), opts, |_| true, lane_of)
}

/// [`prove_shards_on_chain_lanes`] for any guest: the shards of `program` on
/// `stdin` under `opts` that `keep` takes, the global challenge drawn
/// over their global rounds alone.
#[allow(clippy::type_complexity)]
fn prove_records_on_chain_lanes(
    prover: &ZKMProver<DefaultProverComponents>,
    pk: &DeviceProvingKey<DefaultProverComponents>,
    program: &Program,
    stdin: &ZKMStdin,
    opts: ZKMCoreOpts,
    keep: impl Fn(&zkm_core_executor::ExecutionRecord) -> bool,
    lane_of: impl Fn(usize) -> u8,
) -> Result<(
    Vec<ShardProof<CoreSC>>,
    Vec<(u8, zkm_pcs::logup_gkr::GlobalRoundBinding<KoalaBear>, zkm_pcs::Traces<KoalaBear>)>,
    zkm_pcs::logup_gkr::GlobalChallenge<KoalaBear, Challenge<CoreSC>>,
    <CoreSC as StarkGenericConfig>::Challenger,
)> {
    let core = &prover.core_prover;
    let machine = core.machine();
    let records = zkm_core_machine::utils::shard_records::<CoreSC, _>(core, program, stdin, opts)?;
    let mut challenger = machine.config().challenger();
    pk.observe_into(&mut challenger);
    let mut shard_proofs = Vec::new();
    let mut committed = Vec::new();
    for record in records.iter().filter(|record| keep(record)) {
        let traces = core.generate_traces(record).expect("the shard's traces");
        let data = core.commit(record, traces, None);
        let tables = core.global_round_tables(&data);
        let mut proof = core.open(pk, data, &mut challenger.clone()).expect("the shard proof");
        if let (Some(round), Some(tables)) = (machine.global_round_binding(&proof), tables) {
            proof.global_chain_lane = lane_of(committed.len());
            committed.push((proof.global_chain_lane, round, tables));
        }
        shard_proofs.push(proof);
    }
    let rounds =
        shard_proofs.iter().map(|proof| machine.global_round_binding(proof)).collect::<Vec<_>>();
    let global = machine
        .global_challenge(
            &challenger,
            rounds.iter().map(Option::as_ref),
            shard_proofs.iter().map(|proof| proof.global_chain_lane),
        )
        .expect("the core machine has global lookups");
    Ok((shard_proofs, committed, global, challenger))
}

/// Runs the global-round program of `input`, proves the run with the
/// compress prover and verifies the proof.
fn prove_global_leaf(
    prover: &ZKMProver<DefaultProverComponents>,
    input: &zkm_recursion_circuit::machine::ZKMGlobalRoundWitnessValues<CoreSC>,
) {
    let compress_machine = prover.compress_prover.machine();
    let (leaf_program, _) = prover.global_round_program(input);
    let mut ws = Vec::new();
    Witnessable::<InnerConfig>::write(input, &mut ws);
    let mut runtime = RecursionRuntime::<Val<InnerSC>, Challenge<InnerSC>, _>::new(
        leaf_program.clone(),
        compress_machine.config().perm.clone(),
    );
    runtime.witness_stream = ws.into();
    runtime.run().expect("the honest global proof is rejected");
    let mut records = vec![runtime.record];
    compress_machine
        .generate_dependencies(&mut records, &ZKMProverOpts::default().recursion_opts, None)
        .expect("the leaf's dependencies");
    let record = records.pop().unwrap();
    let traces = prover.compress_prover.generate_traces(&record).expect("the leaf's traces");
    let (leaf_pk, leaf_vk) = prover.compress_prover.setup(&leaf_program);
    let mut leaf_challenger = compress_machine.config().challenger();
    leaf_pk.observe_into(&mut leaf_challenger);
    let data = prover.compress_prover.commit(&record, traces, None);
    let leaf_proof = prover
        .compress_prover
        .open(&leaf_pk, data, &mut leaf_challenger)
        .expect("the proof of the leaf");
    compress_machine
        .verify(
            &leaf_vk,
            &zkm_pcs::MachineProof::from_shards(vec![leaf_proof]),
            &mut compress_machine.config().challenger(),
        )
        .expect("the proof of the leaf is rejected");
}

/// The shape of the global proof of `rounds`, rounds of one family at
/// one class.
fn global_round_shape(
    prover: &ZKMProver<DefaultProverComponents>,
    rounds: &[&zkm_pcs::logup_gkr::GlobalRoundBinding<KoalaBear>],
) -> zkm_recursion_circuit::machine::ZKMGlobalRoundShape {
    let machine = prover.core_prover.machine();
    let shape = |round: &zkm_pcs::logup_gkr::GlobalRoundBinding<KoalaBear>| {
        zkm_recursion_circuit::machine::ZKMGlobalRoundShape {
            chips: round.chips.iter().map(|(name, _)| name.clone()).collect(),
            blocks: machine.global_round_blocks(round),
            rounds: rounds.len(),
        }
    };
    let first = shape(rounds[0]);
    assert!(
        rounds.iter().all(|round| shape(round) == first),
        "the rounds of a global proof have one shape"
    );
    first
}

/// The program built from the placeholder of `shape` is the program of
/// the real input `real`: the two inputs have one cache key, and their
/// programs, each built on its own, one verifying key.
fn placeholder_builds_the_program_of(
    prover: &ZKMProver<DefaultProverComponents>,
    shape: &zkm_recursion_circuit::machine::ZKMGlobalRoundShape,
    real: &zkm_recursion_circuit::machine::ZKMGlobalRoundWitnessValues<CoreSC>,
) {
    let machine = prover.core_prover.machine();
    let placeholder =
        zkm_recursion_circuit::machine::ZKMGlobalRoundWitnessValues::dummy(machine, shape);
    assert_eq!(
        placeholder.shape_key(),
        real.shape_key(),
        "the placeholder of {shape:?} has another cache key than a proof of that shape"
    );
    let vk_of = |input: &zkm_recursion_circuit::machine::ZKMGlobalRoundWitnessValues<CoreSC>| {
        let program = prover.build_global_round_program_uncached(input);
        prover.compress_prover.setup(&program).1.hash_koalabear()
    };
    assert_eq!(
        vk_of(&placeholder),
        vk_of(real),
        "the placeholder of {shape:?} builds another program than a proof of that shape"
    );
    assert!(
        crate::shapes::ZKMProofShape::generate_global_rounds(machine)
            .contains(&crate::shapes::ZKMProofShape::GlobalRound(shape.clone())),
        "{shape:?} is not among the enumerated global-round shapes"
    );
}

/// Runs the global-round program of `input`: its public values, or
/// `None` when the program rejects the input.
fn run_global_leaf(
    prover: &ZKMProver<DefaultProverComponents>,
    input: &zkm_recursion_circuit::machine::ZKMGlobalRoundWitnessValues<CoreSC>,
) -> Option<RecursionPublicValues<KoalaBear>> {
    use std::panic::{catch_unwind, AssertUnwindSafe};
    let mut ws = Vec::new();
    Witnessable::<InnerConfig>::write(input, &mut ws);
    let mut runtime = RecursionRuntime::<Val<InnerSC>, Challenge<InnerSC>, _>::new(
        prover.global_round_program(input).0,
        prover.compress_prover.machine().config().perm.clone(),
    );
    runtime.witness_stream = ws.into();
    match catch_unwind(AssertUnwindSafe(|| runtime.run())) {
        Ok(Ok(())) => Some(runtime.record.public_values),
        _ => None,
    }
}

mod e2e;
mod global_round;
mod program_cache;
mod shapes_vk;
mod soundness;
mod wrap_circuit;
