use super::*;

/// The wrap proves ONE program — the verifier of the shrink proof at the
/// frozen shrink shape — so the stripes its two rounds commit are a
/// constant of the tree, and the soundness model's wrap batch
/// cardinality (the batching over both rounds) is pinned rather than
/// bounded. Wrap pins the legacy power-of-two table heights, and cells
/// stack at `2^21` per stripe:
/// under the compress schedule the shrink proof's verifier packs into
/// 8 preprocessed and 8 main stripes, batch 16.
#[test]
#[serial]
fn wrap_committed_stripes_are_pinned() {
    use p3_air::BaseAir;
    use p3_matrix::Matrix;
    use zkm_pcs::air::MachineAir;
    use zkm_pcs::shape::OrderedShape;
    use zkm_recursion_circuit::machine::{
        ZKMCompressShape, ZKMCompressWithVkeyShape, ZKMWrapWitnessValues,
    };

    let prover = ZKMProver::<DefaultProverComponents>::new();
    let shrink_rows: Vec<(String, usize)> = ZKMProver::<DefaultProverComponents>::shrink_shape()
        .clone_into_hash_map()
        .into_iter()
        .collect();
    let compress_shape = ZKMCompressShape::from(vec![OrderedShape::from_rows(&shrink_rows)]);
    let shape =
        ZKMCompressWithVkeyShape { compress_shape, merkle_tree_height: VK_MERKLE_TREE_HEIGHT };
    let input = ZKMWrapWitnessValues::<ShrinkSC>::dummy(prover.shrink_prover.machine(), &shape);
    let program = prover.wrap_program(&input);

    let wrap_machine = prover.wrap_prover.machine();
    let log_stack = zkm_pcs::jagged_pcs::DEFAULT_LOG_STACKING_HEIGHT as usize;
    let (mut main, mut prep) = (0usize, 0usize);
    for chip in wrap_machine.chips() {
        let rows = program.fixed_rows(chip).expect("wrap must pin its legacy table heights");
        assert!(rows.is_power_of_two(), "wrap chip {} has {rows} rows", chip.name());
        let trace = chip.generate_preprocessed_trace(&program).unwrap();
        assert_eq!(trace.height(), rows, "wrap preprocessed height for {}", chip.name());
        main += rows * <_ as BaseAir<KoalaBear>>::width(chip);
        prep += rows * <_ as p3_air::BaseAir<KoalaBear>>::preprocessed_width(chip);
    }
    let stripes =
        |cells: usize| zkm_pcs::jagged::committed_dense_len(cells, log_stack) >> log_stack;
    let (prep_stripes, main_stripes) = (stripes(prep), stripes(main));
    tracing::info!(
        "[STRIPES] wrap prep {prep} cells -> {prep_stripes}, main {main} cells -> {main_stripes}, batch {}",
        prep_stripes + main_stripes
    );
    assert_eq!(
        (prep_stripes, main_stripes),
        (8, 8),
        "the wrap geometry moved to ({prep_stripes}, {main_stripes}); update the pin and the \
         soundness model's wrap batch cardinality to {}",
        prep_stripes + main_stripes
    );
}

/// GROTH16-ONLY CIRCUIT GATE.
///
/// [`test_e2e_circuit_fibonacci`] runs the PLONK test engine first, and that
/// needs a KZG SRS sized to the outer circuit (2^26 for this workload); on a
/// host without the headroom the process is killed there, before either
/// circuit is actually checked.  Groth16's test engine needs no SRS, so this
/// gate reaches the satisfiability check on machines the PLONK one cannot.
///
/// It is the gate for anything that changes the outer circuit's shape --- a
/// new public input, a new constraint opcode --- because it is the only cheap
/// test that both emits the constraint stream and solves it.
#[test]
#[serial]
#[ignore]
fn test_circuit_groth16_only() -> Result<()> {
    setup_logger();
    let elf = test_artifacts::FIBONACCI_ELF;
    let opts = ZKMProverOpts::default();
    let prover = ZKMProver::<DefaultProverComponents>::new();
    let (_, pk_d, program, vk) = prover.setup(elf);

    let stdin = fib_stdin(10);
    let core = prover.prove_core(&pk_d, program, &stdin, opts, ZKMContext::default())?;
    let compressed = prover.compress(&vk, core, vec![], opts)?;
    let shrunk = prover.shrink(compressed, opts)?;
    let wrapped = prover.wrap_bn254(shrunk, opts)?;

    let (constraints, witness) = build_constraints_and_witness(&wrapped.vk, &wrapped.proof);
    Groth16Bn254Prover::test(constraints, witness);
    tracing::info!("Circuit GROTH16 test succeeded");
    Ok(())
}

/// [`test_circuit_groth16_only`] over a wrap proof proved elsewhere: the
/// `(vk, wrap proof)` pair at `ZIREN_WRAP_DUMP`, as the GPU harness writes
/// it under `ZIREN_WRAP_VK_OUT`.  The circuit is built from the wrap
/// schedule this process reads, so the `ZIREN_WRAP_*` variables must be the
/// ones the proof was made with.
#[test]
#[serial]
#[ignore]
fn test_circuit_groth16_from_dump() -> Result<()> {
    setup_logger();
    let path = std::env::var("ZIREN_WRAP_DUMP").expect("set ZIREN_WRAP_DUMP");
    let bytes = std::fs::read(&path)?;
    let (_, wrapped): (ZKMVerifyingKey, ZKMReduceProof<OuterSC>) = bincode::deserialize(&bytes)?;
    let (constraints, witness) = build_constraints_and_witness(&wrapped.vk, &wrapped.proof);
    Groth16Bn254Prover::test(constraints, witness);
    tracing::info!("Circuit GROTH16 test succeeded");
    Ok(())
}

/// VALUE-INDEPENDENCE GATE: build the gnark outer circuit (R1CS
/// constraints) from wrap proof A, then SOLVE it with the witness built
/// from a DIFFERENT fresh wrap proof B.  If the outer lift BAKED proof-A's
/// q_at_z / jagged-eval / sumcheck as `builder.constant`, B's witness would
/// trip `assertIsEqual`.  Those values are WITNESS inputs, so the A-shaped
/// circuit accepts B's witness — the gnark verifier verifies ANY fresh
/// proof.
///
/// Reuses the same shrink proof for both wraps (the grind `find_any` nonce
/// re-rolls per wrap, so the two wrap proofs carry DIFFERENT q_at_z /
/// sumcheck / whir values at the SAME shape — exactly the fresh-proof
/// scenario the on-chain verifier faces).
#[test]
#[serial]
#[ignore]
fn test_outer_value_independence() -> Result<()> {
    setup_logger();
    let elf = test_artifacts::FIBONACCI_ELF;
    let opts = ZKMProverOpts::default();
    let prover = ZKMProver::<DefaultProverComponents>::new();
    let (_, pk_d, program, vk) = prover.setup(elf);

    let wrap_for = |n: u32| -> Result<crate::ZKMReduceProof<OuterSC>> {
        let mut stdin = ZKMStdin::new();
        stdin.write(&n);
        let core =
            prover.prove_core(&pk_d, program.clone(), &stdin, opts, ZKMContext::default()).unwrap();
        let compressed = prover.compress(&vk, core, vec![], opts)?;
        let shrink = prover.shrink(compressed, opts)?;
        Ok(prover.wrap_bn254(shrink, opts)?)
    };

    tracing::info!("[VI] wrap A (fib n=100): core→compress→shrink→wrap");
    let wrap_a = wrap_for(100)?;
    tracing::info!("[VI] wrap B (fib n=200): core→compress→shrink→wrap");
    let wrap_b = wrap_for(200)?;

    let a_bytes = bincode::serialize(&wrap_a.proof.jagged_shard_proof).unwrap();
    let b_bytes = bincode::serialize(&wrap_b.proof.jagged_shard_proof).unwrap();
    tracing::info!(
        "[VI] wrap A bundle {} bytes, wrap B bundle {} bytes, identical={}",
        a_bytes.len(),
        b_bytes.len(),
        a_bytes == b_bytes
    );
    assert_ne!(
        a_bytes, b_bytes,
        "[VI] wrap A and B carry IDENTICAL proof bytes — test would be vacuous \
         (need two distinct fresh proofs of the same shape)"
    );

    tracing::info!("[VI] build outer circuit (R1CS) from proof A");
    let (constraints_a, _witness_a) = build_constraints_and_witness(&wrap_a.vk, &wrap_a.proof);
    tracing::info!("[VI] built {} constraints from A", constraints_a.len());

    tracing::info!("[VI] build circuit + witness from proof B");
    let (constraints_b, witness_b) = build_constraints_and_witness(&wrap_b.vk, &wrap_b.proof);
    tracing::info!("[VI] built {} constraints from B", constraints_b.len());

    assert_eq!(
        constraints_a.len(),
        constraints_b.len(),
        "[VI] constraint counts differ between two same-shape proofs \
         ({} vs {}) — circuit is NOT value-independent (still baking?)",
        constraints_a.len(),
        constraints_b.len(),
    );

    tracing::info!("[VI] SOLVE circuit_A with witness_B (the value-independence gate)");
    PlonkBn254Prover::test(constraints_a, witness_b);
    tracing::info!("[VI] PASS — circuit_A solved by witness_B: outer wrap is VALUE-INDEPENDENT");
    Ok(())
}
