//! The leaf program on the shard that holds the Keccak worker chip: it accepts the honest
//! proof and rejects changed ones.

use std::panic::{catch_unwind, AssertUnwindSafe};

use p3_field::PrimeCharacteristicRing;
use p3_koala_bear::KoalaBear;
use p3_matrix::dense::RowMajorMatrix;
use zkm_core_machine::{io::ZKMStdin, utils::setup_logger};
use zkm_pcs::keccak_layers::{CHIP_NAME, COL_OUT, COL_STATE, NUM_VARS, WIDTH};
use zkm_pcs::{
    air::MachineAir, into_padded, ChipOpenedValues, MachineProver, ShardProof, StarkGenericConfig,
    StarkVerifyingKey, Traces, ZKMCoreOpts,
};
use zkm_recursion_circuit::machine::ZKMCoreWitnessValues;

use super::*;
use crate::components::DefaultProverComponents;

type Prover = ZKMProver<DefaultProverComponents>;
type EF = <CoreSC as StarkGenericConfig>::Challenge;

/// Whether the leaf program built for `input` accepts it.
fn leaf_accepts(prover: &Prover, input: &ZKMCoreWitnessValues<CoreSC>) -> bool {
    let run = || {
        let (program, _) = prover.recursion_program(input);
        let mut runtime = RecursionRuntime::<Val<InnerSC>, Challenge<InnerSC>, _>::new(
            program,
            prover.compress_prover.machine().config().perm.clone(),
        );
        let mut witness = Vec::new();
        Witnessable::<InnerConfig>::write(input, &mut witness);
        runtime.witness_stream = witness.into();
        runtime.run().is_ok()
    };
    catch_unwind(AssertUnwindSafe(run)).unwrap_or(false)
}

/// The Keccak test program's core shard proofs, and which of them holds the worker chip,
/// with `edit` applied to the worker's trace before that shard is committed.
fn prove_shards(
    prover: &Prover,
    edit: impl FnOnce(&mut RowMajorMatrix<KoalaBear>),
) -> (StarkVerifyingKey<CoreSC>, Vec<ShardProof<CoreSC>>, usize) {
    let (_, pk, program, vk) = prover.setup(test_artifacts::KECCAK_SPONGE_ELF);
    let opts = ZKMCoreOpts::default();
    let stdin = ZKMStdin::default();
    let core = prover
        .prove_core(
            &pk,
            program.clone(),
            &stdin,
            ZKMProverOpts { core_opts: opts, ..Default::default() },
            ZKMContext::default(),
        )
        .unwrap();
    let mut shards = core.proof.0;
    let holds_worker =
        |shard: &ShardProof<CoreSC>| shard.jagged_shard_proof.chip_heights.contains_key(CHIP_NAME);
    let k = shards.iter().position(holds_worker).expect("a shard with the worker chip");

    let core_prover = &prover.core_prover;
    let record =
        zkm_core_machine::utils::shard_records::<CoreSC, _>(core_prover, &program, &stdin, opts)
            .unwrap()
            .swap_remove(k);
    let mut traces: Vec<(String, RowMajorMatrix<KoalaBear>)> = core_prover
        .machine()
        .shard_chips(&record)
        .map(|chip| (chip.name(), chip.generate_trace(&record, &mut Default::default()).unwrap()))
        .collect();
    let worker = traces.iter_mut().find(|(name, _)| name == CHIP_NAME).unwrap();
    edit(&mut worker.1);
    let cube = core_prover.machine().max_log_row_count() as u32;
    let traces = Traces {
        named_traces: traces
            .into_iter()
            .map(|(name, trace)| (name, into_padded(trace, cube, None)))
            .collect(),
    };
    let mut challenger = core_prover.machine().config().challenger();
    pk.observe_into(&mut challenger);
    let data = core_prover.commit(&record, traces, None);
    let mut shard = core_prover.open(&pk, data, &mut challenger).unwrap();
    shard.global_chain_lane = shards[k].global_chain_lane;
    shards[k] = shard;
    (vk.vk, shards, k)
}

fn leaf_input(
    prover: &Prover,
    (vk, shards, k): &(StarkVerifyingKey<CoreSC>, Vec<ShardProof<CoreSC>>, usize),
) -> ZKMCoreWitnessValues<CoreSC> {
    let chain = prover.global_chain_context(vk, shards);
    prover.get_recursion_core_inputs(vk, shards, &chain, false).swap_remove(*k)
}

#[test]
#[serial_test::serial]
#[ignore = "slow: proves the Keccak test program twice"]
fn the_leaf_rejects_changed_keccak_shards() {
    setup_logger();
    std::env::set_var("VERIFY_VK", "false");
    let prover = Prover::new();
    let honest = leaf_input(&prover, &prove_shards(&prover, |_| {}));
    assert!(leaf_accepts(&prover, &honest));

    let heights = &honest.shard_proofs[0].chip_heights;
    let k = heights.keys().position(|name| name == CHIP_NAME).unwrap();
    let rejects = |what: &str, change: &dyn Fn(&mut ChipOpenedValues<EF>)| {
        let mut input = honest.clone();
        change(&mut input.shard_proofs[0].opened_values.chips[k]);
        assert!(!leaf_accepts(&prover, &input), "{what}: accepted");
    };
    rejects("a changed round message", &|c| c.keccak_layers.messages[1000] += EF::ONE);
    rejects("a changed final claim", &|c| {
        *c.keccak_layers.values.last_mut().unwrap() += EF::ONE;
    });
    rejects("a changed opened state bit", &|c| c.main.local[COL_STATE + 300] += EF::ONE);
    rejects("no sub-proof", &|c| c.keccak_layers = Default::default());

    let mut limb = honest.clone();
    let evaluations = &mut limb.shard_proofs[0].logup_gkr_proof.logup_evaluations;
    let worker = evaluations.chip_openings.get_mut(CHIP_NAME).unwrap();
    worker.main_trace_evaluations_full.as_mut().unwrap()[COL_OUT + 3] += EF::ONE;
    assert!(!leaf_accepts(&prover, &limb), "a changed output limb: accepted");

    let mut tall = honest.clone();
    *tall.shard_proofs[0].chip_heights.get_mut(CHIP_NAME).unwrap() = 1 << NUM_VARS;
    let bits = &mut tall.shard_proofs[0].opened_values.chips[k].quotient[0];
    let n = bits.len();
    bits.iter_mut().enumerate().for_each(|(i, bit)| *bit = EF::from_bool(i + NUM_VARS + 1 == n));
    assert!(!leaf_accepts(&prover, &tall), "a worker chip too tall for the layers: accepted");

    let state_bit = prove_shards(&prover, |trace| {
        let (row, limb, b) = (2, 13, 5);
        let bit = &mut trace.values[row * WIDTH + COL_STATE + 16 * limb + b];
        let up = *bit == KoalaBear::ZERO;
        *bit = KoalaBear::from_bool(up);
        let step = KoalaBear::from_u32(1 << b);
        trace.values[(row - 1) * WIDTH + COL_OUT + limb] += if up { step } else { -step };
    });
    let input = leaf_input(&prover, &state_bit);
    assert!(!leaf_accepts(&prover, &input), "a changed state bit: accepted");
}

/// A prover runs the program on an initial memory other than its image
/// and proves against the image's verifying key: it sets up on the
/// altered image and replaces the proving key's preprocessed commitment
/// with the honest one, so the transcript matches the honest key while
/// the preprocessed tables it opens carry the altered image.  Returns the
/// forged core proof and the honest image's verifying key.
fn forge_core_proof_over_altered_image(
    prover: &ZKMProver<DefaultProverComponents>,
    opts: ZKMProverOpts,
) -> Result<(ZKMCoreProof, ZKMVerifyingKey)> {
    let elf = test_artifacts::FIBONACCI_ELF;
    let (_, _, program, vk) = prover.setup(elf);

    let text = program.pc_base..program.pc_base + 4 * program.instructions.len() as u32;
    let (&addr, &word) = program
        .image
        .iter()
        .rev()
        .find(|(addr, _)| !text.contains(addr))
        .expect("an image word outside the text segment");
    let mut altered = program.clone();
    altered.image.insert(addr, word ^ 1);

    let (altered_pk_d, altered_vk) = prover.core_prover.setup(&altered);
    assert_ne!(vk.vk.commit, altered_vk.commit, "the altered word must move the commitment");
    let mut pk = prover.core_prover.pk_to_host(&altered_pk_d);
    pk.commit = vk.vk.commit.clone();
    let pk_d = prover.core_prover.pk_to_device(&pk);

    let core = prover.prove_core(&pk_d, altered, &fib_stdin(10), opts, ZKMContext::default())?;
    tracing::info!("altered image word {addr:#x}: {word:#x} -> {:#x}", word ^ 1);
    Ok((core, vk))
}

/// The recursion verifier opens the preprocessed tables against the
/// verifying key's commitment, so the tree over the proof of
/// [`forge_core_proof_over_altered_image`] cannot close.
///
/// `cargo test -r -p zkm-prover compress_rejects_a_proof_over_a_different_initial_memory -- --ignored --nocapture`
#[test]
#[serial]
#[ignore]
fn compress_rejects_a_proof_over_a_different_initial_memory() -> Result<()> {
    use std::panic::{catch_unwind, AssertUnwindSafe};

    setup_logger();
    let opts = ZKMProverOpts::default();
    let prover = ZKMProver::<DefaultProverComponents>::new();
    let (core, vk) = forge_core_proof_over_altered_image(&prover, opts)?;

    let outcome = catch_unwind(AssertUnwindSafe(|| -> Result<()> {
        let compressed = prover.compress(&vk, core, vec![], opts)?;
        prover.verify_compressed(&compressed, &vk)?;
        Ok(())
    }));
    tracing::info!(
        "outcome: {}",
        match &outcome {
            Ok(Ok(())) => "ACCEPTED".to_string(),
            Ok(Err(e)) => format!("rejected: {e}"),
            Err(_) => "rejected: the recursion program panicked".to_string(),
        }
    );
    assert!(
        !matches!(outcome, Ok(Ok(()))),
        "a proof over an altered initial memory verified against the image's key"
    );
    Ok(())
}

/// The core machine's verifier opens the preprocessed tables against the
/// verifying key's commitment, so it rejects the proof of
/// [`forge_core_proof_over_altered_image`] on its own, without recursion and
/// without any check outside `StarkMachine::verify`.
///
/// `cargo test -r -p zkm-prover core_verify_rejects_a_proof_over_a_different_initial_memory -- --ignored --nocapture`
#[test]
#[serial]
#[ignore]
fn core_verify_rejects_a_proof_over_a_different_initial_memory() -> Result<()> {
    use zkm_pcs::MachineProof;

    setup_logger();
    let opts = ZKMProverOpts::default();
    let prover = ZKMProver::<DefaultProverComponents>::new();
    let (core, vk) = forge_core_proof_over_altered_image(&prover, opts)?;

    let machine = prover.core_prover.machine();
    let mut challenger = machine.config().challenger();
    let machine_proof =
        MachineProof { shard_proofs: core.proof.0.clone(), global_proofs: core.proof.1.clone() };
    let machine_result = machine.verify(&vk.vk, &machine_proof, &mut challenger);
    tracing::info!("StarkMachine::verify: {machine_result:?}");
    assert!(
        machine_result.is_err(),
        "the core machine verifier must reject a proof over an altered initial memory"
    );

    let prover_result = prover.verify(&core.proof, &vk);
    tracing::info!("ZKMProver::verify: {prover_result:?}");
    assert!(
        prover_result.is_err(),
        "ZKMProver::verify must reject a proof over an altered initial memory"
    );
    Ok(())
}

/// The MIPS 2-pc state `(pc, next_pc)` rides the State bus, and the bus's
/// entry endpoint is the public-value pair `(start_pc, start_next_pc)`.
/// `start_pc` is chained across shards; `start_next_pc` must be pinned too,
/// or row 0 continues wherever the prover says.  No shard boundary falls
/// inside a delay slot, so an execution shard enters and exits with the
/// sequential lookahead `pc + 4`, the halting row included -- which the
/// honest proof here exercises as the positive control.
#[test]
#[serial]
fn two_pc_lookahead_is_pinned_per_shard() -> Result<()> {
    use std::borrow::BorrowMut;
    use std::panic::{catch_unwind, AssertUnwindSafe};
    setup_logger();
    let elf = test_artifacts::FIBONACCI_ELF;
    let opts = ZKMProverOpts::default();
    let prover = ZKMProver::<DefaultProverComponents>::new();
    let (_, pk_d, program, vk) = prover.setup(elf);
    let core = prover.prove_core(&pk_d, program, &fib_stdin(10), opts, ZKMContext::default())?;
    let n = core.proof.0.len();

    prover.verify(&core.proof, &vk)?;

    let forge = |idx: usize, f: &dyn Fn(&mut PublicValues<Word<KoalaBear>, KoalaBear>)| {
        let mut p = core.proof.clone();
        let outer: &mut PublicValues<Word<KoalaBear>, KoalaBear> =
            p.0[idx].public_values.as_mut_slice().borrow_mut();
        f(outer);
        let inner: &mut PublicValues<Word<KoalaBear>, KoalaBear> =
            p.0[idx].jagged_shard_proof.public_values.as_mut_slice().borrow_mut();
        f(inner);
        p
    };
    let eight = KoalaBear::from_u32(8);

    let entry = forge(0, &|pv| pv.start_next_pc = pv.start_pc + eight);
    assert!(prover.verify(&entry, &vk).is_err(), "host verifier accepted a forged start_next_pc");
    let exit = forge(n - 1, &|pv| pv.next_next_pc = pv.next_pc + eight);
    assert!(prover.verify(&exit, &vk).is_err(), "host verifier accepted a forged next_next_pc");

    let outer_only = {
        let mut p = core.proof.clone();
        let pv: &mut PublicValues<Word<KoalaBear>, KoalaBear> =
            p.0[0].public_values.as_mut_slice().borrow_mut();
        pv.initial_timestamp += KoalaBear::ONE;
        p
    };
    let err = prover.verify(&outer_only, &vk).expect_err("divergent public-value copies accepted");
    assert!(
        format!("{err:?}").contains("public values mismatch"),
        "rejected for another reason: {err:?}"
    );

    let accepts = |proof: &ZKMCoreProofData| -> bool {
        let input = prover
            .get_recursion_core_inputs(
                &vk.vk,
                &proof.0[..1],
                &prover.global_chain_context(&vk.vk, &proof.0[..1]),
                false,
            )
            .into_iter()
            .next()
            .unwrap();
        let (program, _) = prover.recursion_program(&input);
        let mut runtime = RecursionRuntime::<Val<InnerSC>, Challenge<InnerSC>, _>::new(
            program,
            prover.compress_prover.machine().config().perm.clone(),
        );
        let mut ws = Vec::new();
        Witnessable::<InnerConfig>::write(&input, &mut ws);
        runtime.witness_stream = ws.into();
        matches!(catch_unwind(AssertUnwindSafe(|| runtime.run())), Ok(Ok(())))
    };
    assert!(accepts(&core.proof), "the normalize program rejected the honest first shard");
    assert!(!accepts(&entry), "the normalize program accepted a forged start_next_pc");
    Ok(())
}

/// The memory tables chain their addresses across shards through the
/// public values: a shard's previous address, 32 elements for each table,
/// is the last address of the shard before it, and zero for the first
/// shard. The tables read the elements as two sums of 16; the verifier
/// equates every element, which equates both sums, and rejects a proof
/// with one element moved, in either half, before it looks at a shard
/// proof. The execution is cut so that its memory events fill several
/// shards after the execution shard.
#[test]
#[serial]
fn previous_memory_addresses_are_chained_across_shards() -> Result<()> {
    use std::borrow::{Borrow, BorrowMut};
    setup_logger();
    let elf = test_artifacts::FIBONACCI_ELF;
    let prover = ZKMProver::<DefaultProverComponents>::new();
    let (_, pk_d, program, vk) = prover.setup(elf);
    let mut opts = ZKMProverOpts::default();
    opts.core_opts.split_opts.memory = 1 << 12;
    opts.core_opts.split_opts.combine_memory_threshold = 0;
    let core = prover.prove_core(&pk_d, program, &fib_stdin(10), opts, ZKMContext::default())?;
    prover.verify(&core.proof, &vk)?;

    let last = core.proof.0.len() - 1;
    assert!(last >= 2, "the memory events are in {last} shards");
    let chained: &PublicValues<Word<KoalaBear>, KoalaBear> =
        core.proof.0[last].public_values.as_slice().borrow();
    assert!(chained.previous_finalize_addr_bits.contains(&KoalaBear::ONE));

    for (shard, element, finalize) in
        itertools::iproduct!([0, 1, last], [0, 15, 16, 31], [false, true])
    {
        let mut forged = core.proof.clone();
        let proof = &mut forged.0[shard];
        for values in [&mut proof.public_values, &mut proof.jagged_shard_proof.public_values] {
            let pv: &mut PublicValues<Word<KoalaBear>, KoalaBear> =
                values.as_mut_slice().borrow_mut();
            let previous = if finalize {
                &mut pv.previous_finalize_addr_bits
            } else {
                &mut pv.previous_init_addr_bits
            };
            previous[element] += KoalaBear::ONE;
        }
        let err = prover.verify(&forged, &vk).expect_err("a moved previous address accepted");
        assert!(
            matches!(err, zkm_pcs::MachineVerificationError::InvalidPublicValues(_)),
            "shard {shard}, element {element}, finalize {finalize}: rejected by {err:?}"
        );
    }
    Ok(())
}

/// The leaf program accepts the honest proof of a shard whose rounds commit
/// more than `2^29` cells, where its prefix sums have more than 30 bits.
#[test]
#[serial_test::serial]
#[ignore = "proves a full shard; run with --ignored"]
fn the_leaf_accepts_a_shard_above_the_30_bit_prefix_sums() -> Result<()> {
    use zkm_pcs::shard_level::shard_proof::EvaluationProof;
    setup_logger();
    let prover = Prover::new_with_vk_verification(Some(false));
    let (_, pk, program, vk) = prover.setup(test_artifacts::SHA2_RUST_ELF);
    let input = vec![7u8; 600_000];
    let mut stdin = ZKMStdin::new();
    stdin.write(&ZKMPublicValues::from(input.as_slice()).hash().to_vec());
    stdin.write(&input);
    // The first shards of an execution close below the area budget, the
    // fourth at half of it.
    let opts = ZKMCoreOpts { element_threshold: 1_200_000_000, ..Default::default() };
    let is_fourth = |record: &zkm_core_executor::ExecutionRecord| record.public_values.shard == 4;
    let (shards, ..) =
        prove_records_on_chain_lanes(&prover, &pk, &program, &stdin, opts, is_fourth, |_| 0)?;
    let [shard] = shards.as_slice() else { panic!("one shard is the fourth") };
    let EvaluationProof::Bundle(bundle) = &shard.jagged_shard_proof.evaluation_proof else {
        panic!("a core shard carries its opening as a bundle")
    };
    let cells = bundle.packing.total_values;
    tracing::info!("the shard commits {cells} cells");
    assert!(cells > 1 << 29, "the shard commits {cells} cells");
    let heads = prover.global_chain_heads(&vk.vk, &[])[0];
    let input = prover.get_recursion_core_input(&vk.vk, shard, false, false, heads);
    assert!(leaf_accepts(&prover, &input));
    Ok(())
}
