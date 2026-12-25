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
