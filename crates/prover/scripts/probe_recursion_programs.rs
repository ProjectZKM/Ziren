//! Measurements of the recursion programs and keys, without proving.
//!
//! Each subcommand logs numbers and checks nothing:
//!
//! - `program-size`: the compose program's instruction count at arity 1 and
//!   `REDUCE_BATCH_SIZE`, the cost of the vk Merkle path per child.
//! - `preprocessed-round`: whether a recursion proving key carries a
//!   preprocessed opening round, and the padding columns of the real and the
//!   dummy preprocessed rounds.
//! - `compose-vk-heights`: whether the compose vk depends on the exact
//!   per-chip heights of its children or only on their chip set.
//! - `vk-map-counts`: the sizes of `vk_map.bin` and `dummy_vk_map.bin` and
//!   the enumerated shape counts by kind.
//!
//! Usage:
//!   RUST_LOG=info cargo run --release --bin probe_recursion_programs -- program-size

use std::collections::{BTreeMap, BTreeSet};
use std::fs::File;
use std::path::PathBuf;

use clap::{Parser, Subcommand};
use p3_field::PrimeField32;
use p3_koala_bear::KoalaBear;
use zkm_core_machine::utils::setup_logger;
use zkm_pcs::{air::MachineAir, shape::OrderedShape, MachineProver};
use zkm_prover::{
    components::DefaultProverComponents, shapes::ZKMProofShape, CompressAir, HashableKey,
    ZKMProver, REDUCE_BATCH_SIZE, VK_MERKLE_TREE_HEIGHT,
};
use zkm_recursion_circuit::machine::{
    ZKMCompressShape, ZKMCompressWithVkeyShape, ZKMCompressWitnessValues, ZKMCoreWitnessValues,
    ZKMRecursionShape,
};
use zkm_recursion_core::{shape::RecursionShapeConfig, DIGEST_SIZE};

type Prover = ZKMProver<DefaultProverComponents>;

#[derive(Parser, Debug)]
#[clap(about = "Measure the recursion programs and keys")]
struct Args {
    #[clap(subcommand)]
    probe: Probe,
}

#[derive(Subcommand, Debug)]
enum Probe {
    /// Compose program instruction counts.
    ProgramSize,
    /// Preprocessed round of a recursion proving key.
    PreprocessedRound,
    /// Compose vk at natural and at uniform child heights.
    ComposeVkHeights,
    /// vk map sizes and enumerated shape counts.
    VkMapCounts {
        /// The vk map to count.
        #[clap(long, default_value = "crates/prover/vk_map.bin")]
        map: PathBuf,
        /// The dummy vk map to count.
        #[clap(long, default_value = "crates/prover/dummy_vk_map.bin")]
        dummy_map: PathBuf,
    },
}

fn main() {
    setup_logger();
    match Args::parse().probe {
        Probe::ProgramSize => program_size(),
        Probe::PreprocessedRound => preprocessed_round(),
        Probe::ComposeVkHeights => compose_vk_heights(),
        Probe::VkMapCounts { map, dummy_map } => vk_map_counts(&map, &dummy_map),
    }
}

/// The compose program over `arity` children of shape `child` (log heights).
fn compose_program_of(
    prover: &Prover,
    child: &[(&str, usize)],
    arity: usize,
) -> std::sync::Arc<zkm_recursion_core::RecursionProgram<KoalaBear>> {
    let os = OrderedShape::from_rows(
        &child.iter().map(|(n, h)| (n.to_string(), 1usize << *h)).collect::<Vec<_>>(),
    );
    let with_vkey = ZKMCompressWithVkeyShape {
        compress_shape: ZKMCompressShape::from(vec![os; arity]),
        merkle_tree_height: VK_MERKLE_TREE_HEIGHT,
    };
    let d = ZKMCompressWitnessValues::dummy::<CompressAir<KoalaBear>>(
        prover.compress_prover.machine(),
        &with_vkey,
    );
    prover.compose_program(&d).0
}

const NATURAL_CHILD: &[(&str, usize)] = &[
    ("BaseAlu", 18),
    ("ExtAlu", 18),
    ("MemoryConst", 17),
    ("MemoryVar", 18),
    ("Poseidon2WideDeg3", 18),
    ("PublicValues", 4),
    ("Select", 18),
];

fn program_size() {
    let prover = Prover::new();
    for arity in [1usize, REDUCE_BATCH_SIZE] {
        let p = compose_program_of(&prover, NATURAL_CHILD, arity);
        tracing::info!(
            "[PROGSIZE] merkle_height={} arity={arity} compose_instructions={}",
            VK_MERKLE_TREE_HEIGHT,
            p.instruction_count(),
        );
    }
}

fn compose_vk_heights() {
    let prover = Prover::new();
    let vk_of = |child: &[(&str, usize)], arity: usize| -> [u32; 8] {
        let p = compose_program_of(&prover, child, arity);
        prover.compress_prover.setup(&p).1.hash_koalabear().map(|x| x.as_canonical_u32())
    };
    let uniform18: Vec<(&str, usize)> = NATURAL_CHILD.iter().map(|(n, _)| (*n, 18usize)).collect();
    for arity in [1usize, 4] {
        let vn = vk_of(NATURAL_CHILD, arity);
        let vu = vk_of(&uniform18, arity);
        tracing::info!(
            "[CSENS] arity={arity} natural_vk={vn:?} uniform18_vk={vu:?} eq={}",
            vn == vu
        );
    }
}

fn preprocessed_round() {
    let prover = Prover::new();
    let core_machine = prover.core_prover.machine();
    let compress_machine = prover.compress_prover.machine();

    for c in compress_machine.chips().iter() {
        tracing::info!(
            "[PREPROBE] compress chip {} preprocessed_width={}",
            <_ as MachineAir<KoalaBear>>::name(c),
            p3_air::BaseAir::<KoalaBear>::preprocessed_width(c),
        );
    }

    let cluster = [
        "AddSub",
        "Bitwise",
        "Branch",
        "Byte",
        "CloClz",
        "Cpu",
        "DivRem",
        "MemoryProgram",
        "Jump",
        "Lt",
        "MemoryGlobalFinalize",
        "MemoryGlobalInit",
        "LoadNarrow",
        "LoadWord",
        "StoreNarrow",
        "StoreWord",
        "MemoryUnaligned",
        "MemoryLocal",
        "MiscInstrs",
        "MovCond",
        "Mul",
        "Program",
        "ShiftLeft",
        "ShiftRight",
        "SyscallCore",
        "SyscallInstrs",
    ];
    let hs: Vec<(String, usize)> =
        cluster.iter().map(|n| ((*n).to_string(), if *n == "Byte" { 16 } else { 18 })).collect();
    let shape = ZKMRecursionShape {
        proof_shapes: vec![OrderedShape::from_log2_heights(&hs)],
        is_complete: true,
    };
    let dummy = ZKMCoreWitnessValues::dummy(core_machine, &shape);
    let prog = prover.recursion_program(&dummy).0;
    let (pk, _vk) = prover.compress_prover.setup(&prog);
    let packing = &pk.preprocessed_data().packing;
    let infos = &packing.chip_infos;
    tracing::info!(
        "[PREPROBE] normalize pk: prep_chip_infos={} pk.traces={} chip_ordering={}",
        infos.len(),
        pk.traces.len(),
        pk.chip_ordering.len(),
    );
    for i in infos.iter() {
        tracing::info!(
            "[PREPROBE]   committed prep chip {} rows={} cols={}",
            i.name,
            i.row_count,
            i.column_count,
        );
    }
    tracing::info!(
        "[PREPROBE] the recursion prove path opens {} round(s)",
        if infos.is_empty() { 1 } else { 2 },
    );

    let cube = 1usize << compress_machine.max_log_row_count();
    let real_cells = packing.total_values;
    let real_area = packing.dense_len;
    let real_pads = real_area.saturating_sub(real_cells).div_ceil(cube).max(1);
    tracing::info!(
        "[PREPROBE] REAL prep round: cells={real_cells} area={real_area} \
         gap={} cube={cube} pad_columns={real_pads}",
        real_area.saturating_sub(real_cells),
    );

    let band = prog.shape.as_ref().map(|sh| sh.clone_into_hash_map()).unwrap_or_default();
    let mut band_sorted: Vec<_> = band.iter().collect();
    band_sorted.sort();
    tracing::info!("[PREPROBE] program band (main heights) = {band_sorted:?}");
    let dummy_cells: usize = compress_machine
        .chips()
        .iter()
        .map(|c| {
            let name = <_ as MachineAir<KoalaBear>>::name(c);
            let rows = band.get(&name).copied().unwrap_or(0);
            p3_air::BaseAir::<KoalaBear>::preprocessed_width(c) * rows
        })
        .sum();
    let dummy_area = zkm_pcs::jagged::committed_dense_len(
        dummy_cells,
        zkm_pcs::jagged_pcs::DEFAULT_LOG_STACKING_HEIGHT as usize,
    );
    let dummy_pads = dummy_area.saturating_sub(dummy_cells).div_ceil(cube).max(1);
    tracing::info!(
        "[PREPROBE] DUMMY prep round: cells={dummy_cells} area={dummy_area} \
         gap={} pad_columns={dummy_pads}",
        dummy_area.saturating_sub(dummy_cells),
    );
    tracing::info!(
        "[PREPROBE] real_pad_columns={real_pads} dummy_pad_columns={dummy_pads} match={}",
        real_pads == dummy_pads,
    );
}

fn vk_map_counts(map: &PathBuf, dummy_map: &PathBuf) {
    let load = |path: &PathBuf| -> BTreeMap<[KoalaBear; DIGEST_SIZE], usize> {
        bincode::deserialize_from(File::open(path).expect("open the vk map"))
            .expect("decode the vk map")
    };
    let (real, dummy) = (load(map), load(dummy_map));
    tracing::info!(
        "[membership] {map:?} = {} entries, {dummy_map:?} = {} entries, capacity 2^{} = {}",
        real.len(),
        dummy.len(),
        VK_MERKLE_TREE_HEIGHT,
        1usize << VK_MERKLE_TREE_HEIGHT,
    );

    let rec_cfg = RecursionShapeConfig::<KoalaBear, CompressAir<KoalaBear>>::default();
    let all: Vec<ZKMProofShape> = ZKMProofShape::generate(&rec_cfg, REDUCE_BATCH_SIZE).collect();
    let mut norm_shapes = BTreeSet::new();
    let mut compose_by_arity: BTreeMap<usize, usize> = BTreeMap::new();
    let (mut deferred, mut shrink) = (0usize, 0usize);
    for s in &all {
        match s {
            ZKMProofShape::Recursion(b) => norm_shapes.extend(b.iter().cloned()),
            ZKMProofShape::Compress(b) | ZKMProofShape::CompressRoot(b) => {
                *compose_by_arity.entry(b.len()).or_default() += 1;
            }
            ZKMProofShape::Deferred(_) => deferred += 1,
            ZKMProofShape::Shrink(_) => shrink += 1,
            ZKMProofShape::Normalize(_) | ZKMProofShape::GlobalRound(_) => {}
        }
    }
    tracing::info!(
        "[membership] enum total shapes = {} | distinct NORMALIZE per-shard shapes = {} \
         | COMPOSE by arity = {:?} | Deferred = {} | Shrink = {}",
        all.len(),
        norm_shapes.len(),
        compose_by_arity,
        deferred,
        shrink
    );
}
