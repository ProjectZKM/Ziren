use super::*;

/// Tests an end-to-end workflow of proving a program across the entire proof generation
/// pipeline.
///
/// Add `FRI_QUERIES`=1 to your environment for faster execution. This test always rebuilds
/// the plonk bn254 artifacts, so setting ZKM_DEV is not needed.
#[test]
#[serial]
#[ignore]
fn test_e2e() -> Result<()> {
    let elf = test_artifacts::FIBONACCI_ELF;
    setup_logger();
    let opts = ZKMProverOpts::default();
    let prover = ZKMProver::<DefaultProverComponents>::new();
    test_e2e_prover::<DefaultProverComponents>(&prover, elf, fib_stdin(10), opts, Test::All)
}

/// Tests an end-to-end workflow of proving a program across the entire proof generation
/// pipeline.
///
/// Add `FRI_QUERIES`=1 to your environment for faster execution. This test always rebuilds
/// the plonk bn254 artifacts, so setting ZKM_DEV is not needed.
#[test]
#[serial]
#[ignore]
fn test_e2e_hello_world() -> Result<()> {
    let elf = test_artifacts::HELLO_WORLD_ELF;

    setup_logger();
    let opts = ZKMProverOpts::default();
    let prover = ZKMProver::<DefaultProverComponents>::new();
    test_e2e_prover::<DefaultProverComponents>(&prover, elf, ZKMStdin::default(), opts, Test::All)
}

/// Core + recursion + compress only.
#[test]
#[serial]
#[ignore]
fn test_e2e_compress_fibonacci() -> Result<()> {
    let elf = test_artifacts::FIBONACCI_ELF;
    setup_logger();
    let opts = ZKMProverOpts::default();
    let prover = ZKMProver::<DefaultProverComponents>::new();
    test_e2e_prover::<DefaultProverComponents>(&prover, elf, fib_stdin(10), opts, Test::Compress)
}

/// Core + compress of an execution cut into several shards, whose global
/// rounds are on several lanes of the global hash chain and share global
/// proofs.
#[test]
#[serial]
#[ignore]
fn test_e2e_compress_on_several_chain_lanes() -> Result<()> {
    setup_logger();
    let prover = ZKMProver::<DefaultProverComponents>::new_with_vk_verification(Some(false));
    let (_, pk_d, program, vk) = prover.setup(test_artifacts::FIBONACCI_ELF);
    let mut opts = ZKMProverOpts::default();
    opts.core_opts.shard_size = 1 << 10;
    let core = prover.prove_core(&pk_d, program, &fib_stdin(1000), opts, ZKMContext::default())?;
    let machine = prover.core_prover.machine();
    let lanes = core
        .proof
        .0
        .iter()
        .filter(|shard| machine.global_round_binding(shard).is_some())
        .map(|shard| shard.global_chain_lane)
        .collect::<std::collections::BTreeSet<_>>();
    assert!(lanes.len() > 2, "the proof's global rounds are on the lanes {lanes:?}");
    let rounds_opened = core
        .proof
        .1
        .iter()
        .map(|proof| proof.jagged_shard_proof.preceding_rounds.len() + 1)
        .collect::<Vec<_>>();
    assert!(
        rounds_opened.iter().any(|rounds| *rounds > 1),
        "the global proofs open {rounds_opened:?} rounds"
    );
    prover.verify(&core.proof, &vk)?;
    let compressed = prover.compress(&vk, core, vec![], opts)?;
    prover.verify_compressed(&compressed, &vk)?;
    Ok(())
}

/// Compress a keccak (precompile + multi-shard) workload with unpadded
/// core shapes: exercises non-core chips (KeccakPermute/precompile/memory)
/// and the multi-shard global cumulative-sum chain through the recursion
/// `assert_complete`, beyond single-shard pure-core fibonacci.
#[test]
#[serial]
#[ignore]
fn test_e2e_compress_keccak() -> Result<()> {
    let elf = test_artifacts::KECCAK_SPONGE_ELF;
    setup_logger();
    let opts = ZKMProverOpts::default();
    let prover = ZKMProver::<DefaultProverComponents>::new();
    test_e2e_prover::<DefaultProverComponents>(
        &prover,
        elf,
        ZKMStdin::default(),
        opts,
        Test::Compress,
    )
}

/// Validates the wrap path end-to-end: compress + shrink +
/// wrap_bn254 + verify_wrap_bn254 — without the heavy PLONK
/// artifact build that follows.
/// Jagged-WHIR e2e: prove the core shards under the stacked-WHIR inner
/// PCS (the core-machine default), then run normalize + compose over
/// them — the LEAF program verifies the core proofs' WHIR openings
/// in-circuit (WhirBundle witness lift + RecursiveStackedWhirVerifier).
#[test]
#[serial]
#[ignore]
fn test_e2e_compress_whir_core() -> Result<()> {
    let elf = test_artifacts::FIBONACCI_ELF;
    setup_logger();
    std::env::set_var("VERIFY_VK", "false");
    let opts = ZKMProverOpts::default();
    let prover = ZKMProver::<DefaultProverComponents>::new();
    let result = test_e2e_prover::<DefaultProverComponents>(
        &prover,
        elf,
        fib_stdin(10),
        opts,
        Test::Compress,
    );
    std::env::remove_var("VERIFY_VK");
    result
}

#[test]
#[serial]
#[ignore]
fn test_e2e_wrap_fibonacci() -> Result<()> {
    let elf = test_artifacts::FIBONACCI_ELF;
    setup_logger();
    let opts = ZKMProverOpts::default();
    let prover = ZKMProver::<DefaultProverComponents>::new();
    test_e2e_prover::<DefaultProverComponents>(&prover, elf, fib_stdin(10), opts, Test::Wrap)
}

/// Runs through Test::CircuitTest — wrap_bn254 + the in-circuit
/// PlonkBn254/Groth16Bn254 checks against gnark, but without the
/// multi-hour SRS regen + full proof artifact build.  Cheap gate
/// before committing to the full Test::All run.
#[test]
#[serial]
#[ignore]
fn test_e2e_circuit_fibonacci() -> Result<()> {
    let elf = test_artifacts::FIBONACCI_ELF;
    setup_logger();
    let opts = ZKMProverOpts::default();
    let prover = ZKMProver::<DefaultProverComponents>::new();
    test_e2e_prover::<DefaultProverComponents>(&prover, elf, fib_stdin(10), opts, Test::CircuitTest)
}

/// Tests an end-to-end workflow of proving a program across the entire proof generation
/// pipeline in addition to verifying deferred proofs.
#[test]
#[serial]
#[ignore]
fn test_e2e_with_deferred_proofs() -> Result<()> {
    setup_logger();
    test_e2e_with_deferred_proofs_prover::<DefaultProverComponents>(ZKMProverOpts::default())
}

/// Perf-comparison fixture: prove_core only (Test::Core) on
/// keccak-sponge ELF.  Multi-shard sha-cluster workload — exercises
/// the jagged shard prover in `prove_shard_with_data` without invoking
/// the compose tree.
/// Use to capture per-shard whir prove perf for keccak vs fib-1k.
#[test]
#[serial]
#[ignore]
fn test_e2e_core_keccak() -> Result<()> {
    let elf = test_artifacts::KECCAK_SPONGE_ELF;
    setup_logger();
    let opts = ZKMProverOpts::default();
    let prover = ZKMProver::<DefaultProverComponents>::new();
    test_e2e_prover::<DefaultProverComponents>(&prover, elf, ZKMStdin::default(), opts, Test::Core)
}

/// Fast Test::Core fib (prove_core + host verify) — runs the host
/// verify (verify_jagged_inner) on the fib core shape without
/// the 40-min compress.
#[test]
#[serial]
#[ignore]
fn test_e2e_core_fib() -> Result<()> {
    let elf = test_artifacts::FIBONACCI_ELF;
    setup_logger();
    let opts = ZKMProverOpts::default();
    let prover = ZKMProver::<DefaultProverComponents>::new();
    test_e2e_prover::<DefaultProverComponents>(&prover, elf, fib_stdin(10), opts, Test::Core)
}

// SHA2_RUST_ELF requires stdin input (ZKMStdin::default() → "insufficient
// input data" syscall error).  Removed; fib + keccak already
// characterize the per-cycle vs per-MLE-size cost.

/// Perf-comparison fixture: prove_core only on
/// sha2-test ELF (hashes "hello world" literal — needs no stdin).
/// Third workload to triangulate per-MLE-size cost.
#[test]
#[serial]
#[ignore]
fn test_e2e_core_sha2_lit() -> Result<()> {
    let elf = test_artifacts::SHA2_ELF;
    setup_logger();
    let opts = ZKMProverOpts::default();
    let prover = ZKMProver::<DefaultProverComponents>::new();
    test_e2e_prover::<DefaultProverComponents>(&prover, elf, ZKMStdin::default(), opts, Test::Core)
}
