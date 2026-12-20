//! Binary-WHIR and word compression over a Blake3 core proof.
//!
//! Use [`ZKMProver`] here for binary leaves. The crate root exposes the
//! Poseidon2 prover, whose keys and compressed proofs have different types.

pub mod binary_tree;
pub mod components;
pub mod shapes;
pub mod shrink_backend;
pub mod types;
pub mod verify;
pub mod word_tree;

use std::{
    collections::{BTreeMap, BTreeSet},
    env,
    num::NonZeroUsize,
    path::Path,
    sync::{Arc, Mutex, OnceLock},
};

use p3_field::PrimeField;
use p3_koala_bear::KoalaBear;
use tracing::instrument;
use zkm_binary_stark::machine::public_values::PublicValuesAir;
use zkm_binary_stark::machine::RecursionMachine;
use zkm_binary_stark::BinarySchedule;
use zkm_core_executor::{ExecutionError, ExecutionReport, Executor, Program, ZKMContext};
use zkm_core_machine::{
    io::ZKMStdin, mips::MipsAir, reduce::ZKMReduceProof, utils::ZKMCoreProverError,
};
use zkm_pcs::{
    koala_bear_poseidon2::KoalaBearPoseidon2Shrink, Challenge, MachineProver, ShardProof,
    StarkVerifyingKey, Val, ZKMCoreOpts, ZKMProverOpts, DIGEST_SIZE,
};
use zkm_primitives::{io::ZKMPublicValues, types::RecursionProgramType};
use zkm_recursion_circuit::{
    hash::FieldHasher,
    machine::{
        core_jagged::ZKMCoreWitnessValues, programs::build_normalize_program,
        wrap::ZKMWrapWitnessValues, PublicValuesOutputDigest, ZKMMerkleProofWitnessValues,
    },
    merkle_tree::MerkleTree,
    witness::Witnessable,
    WrapConfig,
};
use zkm_recursion_compiler::{
    circuit::AsmCompiler,
    config::InnerConfig,
    ir::{Builder, Witness},
};
use zkm_recursion_core::Instruction;
use zkm_recursion_core::{
    hash_vkey_with_part_vk, machine::RecursionAir, shape::RecursionShapeConfig,
    stark::KoalaBearPoseidon2Outer, RecursionProgram, Runtime as RecursionRuntime,
};
pub use zkm_recursion_gnark_ffi::proof::{DvSnarkBn254Proof, Groth16Bn254Proof, PlonkBn254Proof};
use zkm_recursion_gnark_ffi::{
    groth16_bn254::Groth16Bn254Prover, plonk_bn254::PlonkBn254Prover, DvSnarkBn254Prover,
};

use crate::utils::{zkm_committed_values_digest_bn254, zkm_vk_root_bn254, zkm_vkey_digest_bn254};
pub use types::*;

use components::{DefaultProverComponents, ZKMProverComponents};

pub use zkm_core_machine::ZKM_CIRCUIT_VERSION;

/// The configuration for the core prover: KoalaBear traces committed under
/// Blake3, opened under jagged WHIR, with a Blake3 transcript.
pub type CoreSC = zkm_pcs::KoalaBearBlake3;

/// The configuration for the inner prover: every recursion node below the
/// root (leaves, interior composes, deferred nodes), under the same ring as
/// the core.
pub type InnerSC = zkm_pcs::KoalaBearBlake3;

/// The configuration of the shrink: the Blake3 ring, whose proof the binary
/// stage verifies.
pub type ShrinkSC = zkm_pcs::KoalaBearBlake3;

/// The Poseidon2 shrink ring the BN254 wrap circuit verifies.  The Blake3
/// chain produces no proof under it: the wrap cannot verify a Blake3 proof,
/// so the BN254 wrap is unreachable on this chain and its circuit is kept
/// only so that it builds.
pub type Poseidon2ShrinkSC = KoalaBearPoseidon2Shrink;

/// The configuration of the ROOT, the closing compose whose proof is the
/// compressed proof: the same ring as [`InnerSC`].  The Blake3 ring has one
/// WHIR schedule, so the root is not tuned for proof size separately.  Every
/// consumer of a compressed proof (the shrink, a deferred proof,
/// `verify_compressed`) verifies it under this ring.
pub type CompressedSC = zkm_pcs::KoalaBearBlake3;

/// The configuration for the outer prover (D=4, 100-bit security).
pub type OuterSC = KoalaBearPoseidon2Outer;

/// The ring of the shrink proof the binary stage verifies: the shrink's.
pub type ShrinkBlake3SC = ShrinkSC;

/// The digest a recursion verifying key is known by: the inner ring's.
pub type VkDigest = <InnerSC as FieldHasher<KoalaBear>>::Digest;

pub type DeviceProvingKey<C> = <<C as ZKMProverComponents>::CoreProver as MachineProver<
    CoreSC,
    MipsAir<KoalaBear>,
>>::DeviceProvingKey;

/// The wrap prover's proving and verifying keys, held by [`ZKMProver::wrap_keys_cache`].
pub type WrapKeys<C> = (
    <<C as ZKMProverComponents>::WrapProver as MachineProver<
        OuterSC,
        WrapAir<KoalaBear>,
    >>::DeviceProvingKey,
    StarkVerifyingKey<OuterSC>,
);

/// Fixed height of the allowed-vk Merkle tree (capacity 2^14 = 16,384 vks).
///
/// BOTH the shape enumeration (`ZKMCompressProgramShape::from_proof_shape`,
/// which bakes `merkle_tree_height` into every compose/deferred/shrink
/// program) AND the runtime tree commit (`ZKMProver::new`) use this
/// constant.  If each side instead derived a height from its own
/// cardinality (enumerated-shape count vs vk_map size), the two
/// derivations could diverge and the witnessed merkle paths would desync
/// from the program shape.  A fixed ceiling kills that circularity.
///
/// It has to contain the whole MAP, which is two sources, not one.
///
/// The enumeration is now only the compose/deferred/shrink tail — 29 shapes —
/// because those key on pin classes, which the machine fixes. Normalize keys
/// are COLLECTED from real proofs instead (`ZIREN_VK_COLLECT`): a normalize
/// program is selected by its core shard's chip NAME SET, and which chips a
/// shard carries is a property of the block it executed, so no enumeration over
/// the machine's chips can predict them. Enumerating them produced 7,834 keys
/// that covered 9 of the 57 a real block needed.
///
/// So the occupancy that matters is 29 plus however many distinct normalize
/// keys production has been seen to produce, and it GROWS with traffic rather
/// than being a fixed census. A height that cannot hold them is not "a smaller
/// map" — it is a map that rejects real proofs, which is what 2^11 (2048) did.
/// 2^14 also leaves room because the height is baked into every compose
/// program, so raising it is itself a vk-changing event. Pay for the headroom
/// once.
///
/// `tests::enumeration_size_probe` asserts the enumerated tail fits; it cannot
/// bound the collected half, which is why the headroom is deliberate.
pub use zkm_recursion_core::VK_MERKLE_TREE_HEIGHT;

/// Digest sink for `ZIREN_VK_COLLECT=<path>`.
///
/// The backfill for an enumeration that did not cover its own key space.  With
/// this set, every recursion VK the prover actually touches is recorded and the
/// path is rewritten in `vk_map.bin` wire format, so ONE workload run yields
/// the keys the map is missing.  Merge the result into
/// `crates/prover/vk_map.bin` with the `merge_vk_maps` bin.
///
/// WHY the map was ever short (Sep 2026): the normalize key is a function of
/// `(chip set, prep blocks, main blocks, prep pad columns, main pad columns)`,
/// but `generate` keyed only on the first three and emitted ONE representative
/// per class.  `shape_at_class` packs its fillers up to the class ceiling, so
/// that representative always landed on the FEWEST pad columns; a real shard
/// that only just crossed into the class commits more of them, which is a
/// different program and so a different vk.  MEASURED by
/// `tests::normalize_vk_padding_column_probe`: one chip set, `main_blocks=8`,
/// 1 pad column vs 2 -> the vks differ.  The pad counts are in the key now.
///
/// Collection should therefore be a DIAGNOSTIC, not a dependency: a key that
/// shows up here and is not in an enumerated map is a coverage bug in
/// `generate`, and the fix belongs there.  Keep it until a full enumerated
/// regen has run against production traffic with nothing new collected.
///
/// Collection is independent of `vk_verification`: the digests are identical
/// either way (only the leaf-index lookup differs), so the capture run is a
/// normal `VERIFY_VK=false` prove.
static VK_COLLECT: std::sync::OnceLock<Option<VkCollectSink>> = std::sync::OnceLock::new();

struct VkCollectSink {
    path: std::path::PathBuf,
    seen: std::sync::Mutex<BTreeSet<VkDigest>>,
}

/// Record one recursion VK digest if `ZIREN_VK_COLLECT` is set. Rewrites the
/// file only when the digest is new, so the cost is per distinct key, not per
/// compose node.
pub fn vk_collect_record(digest: &VkDigest) {
    let sink = VK_COLLECT.get_or_init(|| {
        env::var("ZIREN_VK_COLLECT").ok().map(|path| {
            let path: std::path::PathBuf = path.into();
            let seed: BTreeSet<VkDigest> = std::fs::File::open(&path)
                .ok()
                .and_then(|f| bincode::deserialize_from::<_, BTreeMap<VkDigest, usize>>(f).ok())
                .map(|m| m.into_keys().collect())
                .unwrap_or_default();
            tracing::info!("[VK-COLLECT] seeded {} keys from {:?}", seed.len(), path);
            VkCollectSink { path, seen: std::sync::Mutex::new(seed) }
        })
    });
    let Some(sink) = sink.as_ref() else { return };
    let mut seen = sink.seen.lock().unwrap();
    if !seen.insert(*digest) {
        return;
    }
    let map: BTreeMap<VkDigest, usize> =
        seen.iter().copied().enumerate().map(|(i, d)| (d, i)).collect();
    match std::fs::File::create(&sink.path).map(|mut f| bincode::serialize_into(&mut f, &map)) {
        Ok(Ok(())) => tracing::info!("[VK-COLLECT] {} keys -> {:?}", seen.len(), sink.path),
        Ok(Err(e)) => tracing::warn!("[VK-COLLECT] serialize {:?}: {e}", sink.path),
        Err(e) => tracing::warn!("[VK-COLLECT] create {:?}: {e}", sink.path),
    }
}

const COMPRESS_DEGREE: usize = 3;
const SHRINK_DEGREE: usize = 3;
const WRAP_DEGREE: usize = 9;

const CORE_CACHE_SIZE: usize = 5;

pub type CompressAir<F> = RecursionAir<F, COMPRESS_DEGREE>;
pub type ShrinkAir<F> = RecursionAir<F, SHRINK_DEGREE>;
pub type WrapAir<F> = RecursionAir<F, WRAP_DEGREE>;

/// An end-to-end prover implementation for the Ziren zkVM.
pub struct ZKMProver<C: ZKMProverComponents = DefaultProverComponents> {
    /// The machine used for proving the core step.
    pub core_prover: C::CoreProver,

    /// The machine used for proving the wrapping step.
    pub wrap_prover: C::WrapProver,

    /// The root of the allowed recursion verification keys.
    pub recursion_vk_root: <InnerSC as FieldHasher<KoalaBear>>::Digest,

    /// The allowed VKs and their corresponding indices.
    pub recursion_vk_map: BTreeMap<<InnerSC as FieldHasher<KoalaBear>>::Digest, usize>,

    /// The Merkle tree for the allowed VKs.
    pub recursion_vk_tree: MerkleTree<KoalaBear, InnerSC>,

    /// The recursion shape configuration.
    pub compress_shape_config: Option<RecursionShapeConfig<KoalaBear, CompressAir<KoalaBear>>>,

    /// The verifying key for wrapping.
    pub wrap_vk: OnceLock<StarkVerifyingKey<OuterSC>>,

    /// The wrap's `(pk, vk)`, with the setup digest of the program they were
    /// built from.
    ///
    /// The outer circuit pins the wrap verifying key, so every wrap builds
    /// the same program and one entry serves the whole process: a long-lived
    /// prover (the server, a multi-block run) pays the wrap setup once rather
    /// than per proof.  A program with another digest replaces the entry.
    pub wrap_keys_cache: Mutex<Option<([u8; 32], Arc<WrapKeys<C>>)>>,

    /// Cache for the wrap program, keyed by
    /// [`ZKMWrapWitnessValues::shape_key`].  The shrink proof's shape
    /// is frozen, so a process reaches one entry.
    pub wrap_programs_cache: Mutex<RecursionProgramCache>,

    /// Whether to verify verification keys.
    pub vk_verification: bool,

    /// Per-shape cache for the basefold Normalize recursion program — the
    /// leaf stage, one node per core shard.
    ///
    /// **Key**: [`ZKMCoreWitnessValues::shape_key`].
    pub normalize_programs_cache: Mutex<RecursionProgramCache>,

    /// Built-but-unsnapped Normalize programs, keyed by input shape.
    pub normalize_programs_unsnapped_cache: Mutex<UnsnappedProgramCache>,

    /// Per-shape cache for global-round leaf recursion programs.
    pub global_round_programs_cache: Mutex<RecursionProgramCache>,
}

/// Built-but-unsnapped recursion programs, keyed by input shape.
///
/// A program's INSTRUCTIONS do not depend on which band it is snapped onto —
/// `fix_shape` only sets `program.shape`.  So the expensive half (the build)
/// can be shared across bands, and choosing a band later costs a clone rather
/// than a rebuild.  That is what lets a node's band be decided by its SIBLINGS,
/// which is knowable only after the program exists.
///
/// No `setup_digest` here: it describes the bytes of a SHAPED program, and
/// hashing one is ~291 ms.
#[derive(Default)]
pub struct UnsnappedProgramCache {
    entries: BTreeMap<u64, Arc<RecursionProgram<KoalaBear>>>,
    order: std::collections::VecDeque<u64>,
}

impl UnsnappedProgramCache {
    fn capacity() -> usize {
        16
    }

    fn get(&self, key: u64) -> Option<Arc<RecursionProgram<KoalaBear>>> {
        self.entries.get(&key).map(Arc::clone)
    }

    fn insert(
        &mut self,
        key: u64,
        program: Arc<RecursionProgram<KoalaBear>>,
    ) -> Arc<RecursionProgram<KoalaBear>> {
        if let Some(v) = self.entries.get(&key) {
            return Arc::clone(v);
        }
        self.entries.insert(key, Arc::clone(&program));
        self.order.push_back(key);
        while self.order.len() > Self::capacity() {
            if let Some(old) = self.order.pop_front() {
                self.entries.remove(&old);
            }
        }
        program
    }
}

#[derive(Default)]
pub struct RecursionProgramCache {
    /// The cached program AND its `setup_digest`.  Hashing a program is not
    /// cheap -- SHA-256 over the whole serialized instruction stream, ~291 ms
    /// for a 7.1M-instruction node, 73.7 s summed over a reth compress tree --
    /// and the digest is a pure function of the bytes, so a cache HIT already
    /// knows it.  Computed once at insert, beside the `Arc` it describes.
    entries: BTreeMap<u64, (Arc<RecursionProgram<KoalaBear>>, [u8; 32])>,
    order: std::collections::VecDeque<u64>,
    pub hits: u64,
    pub misses: u64,
    /// Builds thrown away because another thread finished the SAME shape first.
    ///
    /// `cached_program` releases the cache lock before calling `build()`, so
    /// concurrent nodes of one shape each construct a full program and all but
    /// one discard it in [`Self::insert`].  That is pure waste, and its size
    /// decides whether a single-flight gate is worth the nested-blocking risk
    /// of holding a lock across the build — so count it before building one.
    pub dup_builds: u64,
}

impl RecursionProgramCache {
    /// How many distinct programs to retain.  A layer contributes a handful
    /// of distinct shapes, so a small cap still holds a whole layer; set it
    /// to 0 to hold nothing, which recovers the build-per-node behaviour for
    /// measurement.
    ///
    /// Default 128 (`ZIREN_RECURSION_PROGRAM_CACHE_SIZE` overrides).  The pk
    /// cache is sized separately, to a block's working set (see
    /// [`RecursionPkCache::capacity`]).  A cache cannot change what is proven:
    /// the cached program is the one a rebuild would produce.
    ///
    /// Eviction is insertion-ordered, not LRU: a tree walks its layers in
    /// order, so the access pattern is cyclic over more distinct shapes than
    /// the cache holds, and for a cyclic pattern LRU evicts exactly the entry
    /// wanted next.  (The pk cache is LRU because its cap exceeds the
    /// per-block working set.)
    fn capacity() -> usize {
        std::env::var("ZIREN_RECURSION_PROGRAM_CACHE_SIZE")
            .ok()
            .and_then(|v| v.trim().parse::<usize>().ok())
            .unwrap_or(128)
    }

    fn get(&mut self, key: u64) -> Option<(Arc<RecursionProgram<KoalaBear>>, [u8; 32])> {
        match self.entries.get(&key) {
            Some((v, d)) => {
                self.hits += 1;
                Some((Arc::clone(v), *d))
            }
            None => {
                self.misses += 1;
                None
            }
        }
    }

    /// First writer wins: a racing builder for the same shape discards its
    /// own copy rather than replacing one other nodes already hold.
    fn insert(
        &mut self,
        key: u64,
        program: Arc<RecursionProgram<KoalaBear>>,
    ) -> (Arc<RecursionProgram<KoalaBear>>, [u8; 32]) {
        if let Some((v, d)) = self.entries.get(&key) {
            self.dup_builds += 1;
            return (Arc::clone(v), *d);
        }
        let digest = zkm_recursion_core::setup_digest(&*program);
        self.entries.insert(key, (Arc::clone(&program), digest));
        self.order.push_back(key);
        while self.order.len() > Self::capacity() {
            if let Some(old) = self.order.pop_front() {
                self.entries.remove(&old);
            }
        }
        (program, digest)
    }
}

impl<C: ZKMProverComponents> ZKMProver<C> {
    /// Initializes a new [ZKMProver].
    #[instrument(name = "initialize prover", level = "debug", skip_all)]
    pub fn new() -> Self {
        Self::uninitialized()
    }

    /// [`Self::new`] with the child-vk membership check fixed by the caller
    /// (`Some`) instead of read from `VERIFY_VK`.
    pub fn new_with_vk_verification(vk_verification: Option<bool>) -> Self {
        Self::uninitialized_with(vk_verification)
    }

    /// Creates a new [ZKMProver].  Programs are built on first use.
    pub fn uninitialized() -> Self {
        Self::uninitialized_with(None)
    }

    /// [`Self::uninitialized`] with the child-vk membership check fixed by
    /// the caller (`Some`) instead of read from `VERIFY_VK`.
    pub fn uninitialized_with(vk_verification: Option<bool>) -> Self {
        let core_machine = MipsAir::machine(CoreSC::default());
        let core_prover = C::CoreProver::new(core_machine);

        let wrap_machine = WrapAir::wrap_machine(OuterSC::default());
        let wrap_prover = C::WrapProver::new(wrap_machine);

        let core_cache_size = NonZeroUsize::new(
            env::var("PROVER_CORE_CACHE_SIZE")
                .unwrap_or_else(|_| CORE_CACHE_SIZE.to_string())
                .parse()
                .unwrap_or(CORE_CACHE_SIZE),
        )
        .expect("PROVER_CORE_CACHE_SIZE must be a non-zero usize");

        let recursion_shape_config = env::var("FIX_RECURSION_SHAPES")
            .map(|v| v.eq_ignore_ascii_case("true"))
            .unwrap_or(true)
            .then(RecursionShapeConfig::blake3);

        let vk_verification = vk_verification.unwrap_or_else(|| {
            env::var("VERIFY_VK").map(|v| v.eq_ignore_ascii_case("true")).unwrap_or(true)
        });

        tracing::debug!("vk verification: {}", vk_verification);

        let allowed_vk_map: BTreeMap<VkDigest, usize> = if vk_verification {
            let map_profile = include_str!("../../vk_map_profile.txt").trim();
            if let Err(mismatch) = zkm_pcs::profile::check_binary_profile(map_profile) {
                panic!(
                    "vk_map.bin was generated for a different protocol.\n  \
                     this build: {}\n  the map:    {}\n\
                     Every recursion verifying key moves with the transcript, so no \
                     key in the map can match a program this build produces. Regenerate \
                     the map and record the new digest in crates/prover/vk_map_profile.txt, \
                     or set VERIFY_VK=false.",
                    mismatch.ours, mismatch.theirs,
                );
            }
            bincode::deserialize(include_bytes!("../../vk_map.bin"))
                .expect("vk_map.bin does not decode as a map of this ring's key digests")
        } else {
            let dummy = crate::binary::shapes::ZKMProofShape::dummy_vk_map(core_prover.machine());
            dummy.into_iter().take(1 << VK_MERKLE_TREE_HEIGHT).collect()
        };

        assert!(
            allowed_vk_map.len() <= (1 << VK_MERKLE_TREE_HEIGHT),
            "vk_map ({}) exceeds fixed merkle capacity 2^{}",
            allowed_vk_map.len(),
            VK_MERKLE_TREE_HEIGHT
        );
        let mut leaves: Vec<VkDigest> = allowed_vk_map.keys().copied().collect();
        leaves.resize(1 << VK_MERKLE_TREE_HEIGHT, VkDigest::default());
        let (root, merkle_tree) = MerkleTree::commit(leaves);

        let _ = core_cache_size;

        Self {
            core_prover,
            wrap_prover,
            recursion_vk_root: root,
            recursion_vk_tree: merkle_tree,
            recursion_vk_map: allowed_vk_map,
            compress_shape_config: recursion_shape_config,
            vk_verification,
            wrap_vk: OnceLock::new(),
            wrap_keys_cache: Mutex::new(None),
            wrap_programs_cache: Mutex::new(RecursionProgramCache::default()),
            normalize_programs_cache: Mutex::new(RecursionProgramCache::default()),
            normalize_programs_unsnapped_cache: Mutex::new(UnsnappedProgramCache::default()),
            global_round_programs_cache: Mutex::new(RecursionProgramCache::default()),
        }
    }

    /// Creates a proving key and a verifying key for a given MIPS ELF.
    #[instrument(name = "setup", level = "debug", skip_all)]
    pub fn setup(
        &self,
        elf: &[u8],
    ) -> (ZKMProvingKey, DeviceProvingKey<C>, Program, ZKMVerifyingKey) {
        let program = self.get_program(elf).unwrap();
        let (pk, vk) = self.core_prover.setup(&program);
        let vk = ZKMVerifyingKey { vk };
        let pk = ZKMProvingKey {
            pk: self.core_prover.pk_to_host(&pk),
            elf: elf.to_vec(),
            vk: vk.clone(),
        };
        let pk_d = self.core_prover.pk_to_device(&pk.pk);
        (pk, pk_d, program, vk)
    }

    /// Get a program with an allowed preprocessed shape.
    pub fn get_program(&self, elf: &[u8]) -> eyre::Result<Program> {
        let program = Program::from(elf).unwrap();
        Ok(program)
    }

    /// Generate a proof of a Ziren program with the specified inputs.
    #[instrument(name = "execute", level = "info", skip_all)]
    pub fn execute<'a>(
        &'a self,
        elf: &[u8],
        stdin: &ZKMStdin,
        mut context: ZKMContext<'a>,
    ) -> Result<(ZKMPublicValues, ExecutionReport), ExecutionError> {
        context.subproof_verifier = Some(self);
        let program = self.get_program(elf).unwrap();
        let opts = ZKMCoreOpts::default();
        let mut runtime = Executor::with_context(program, opts, context);
        runtime.write_vecs(&stdin.buffer);
        for (proof, vkey) in stdin.proofs.iter() {
            runtime.write_proof(proof.clone(), vkey.clone());
        }
        runtime.run_fast()?;
        Ok((ZKMPublicValues::from(&runtime.state.public_values_stream), runtime.report))
    }

    /// Generate shard proofs which split up and prove the valid execution of a MIPS program with
    /// the core prover. Uses the provided context.
    #[instrument(name = "prove_core", level = "info", skip_all)]
    pub fn prove_core<'a>(
        &'a self,
        pk_d: &<<C as ZKMProverComponents>::CoreProver as MachineProver<
            CoreSC,
            MipsAir<KoalaBear>,
        >>::DeviceProvingKey,
        program: Program,
        stdin: &ZKMStdin,
        opts: ZKMProverOpts,
        mut context: ZKMContext<'a>,
    ) -> Result<ZKMCoreProof, ZKMCoreProverError> {
        context.subproof_verifier = Some(self);
        let pk = pk_d;
        let (proof, public_values_stream, cycles) =
            zkm_core_machine::utils::prove_with_context::<_, C::CoreProver>(
                &self.core_prover,
                pk,
                program,
                stdin,
                opts.core_opts,
                context,
            )?;
        Self::check_for_high_cycles(cycles);
        let public_values = ZKMPublicValues::from(&public_values_stream);
        Ok(ZKMCoreProof {
            proof: ZKMCoreProofData(proof.shard_proofs, proof.global_proofs),
            stdin: stdin.clone(),
            public_values,
            cycles,
        })
    }

    /// The FIXED zerocheck cube (= `JaggedShardVerifier`
    /// production default `max_log_row_count`, 22).  EVERY stage builds,
    /// proves, and verifies at this one constant; nothing floats it up
    /// from an input proof's zerocheck dim.  The in-circuit checks bind
    /// the cube against the input proof (`verify_zerocheck` `point.dim ==
    /// pcs_max_log_row_count`; `verify_logup_gkr`
    /// `round_proofs.len()+1 == max_log_row_count`), so a proof produced
    /// at any other cube fails to verify.  Over-tall chip heights cannot
    /// occur: the core executor's `height_split` closes a shard before
    /// any chip reaches `2^cube` rows, and every recursion band is
    /// asserted `<= cube` at shape construction.
    fn pcs_max_log_row_count() -> usize {
        zkm_pcs::shard_level::verifier::JaggedShardVerifier::production_default().max_log_row_count
    }

    /// Settle a recursion program's rows and pin class — see
    /// [`RecursionShapeConfig::fix_shape_kind`].  A no-op without a shape
    /// config (`FIX_RECURSION_SHAPES=false`), which gives up vk enumerability.
    fn fix_recursion_shape_kind(&self, program: &mut RecursionProgram<KoalaBear>, kind: &str) {
        if let Some(config) = self.compress_shape_config.as_ref() {
            config.fix_shape_kind(program, kind);
        }
    }

    /// Build the global-round leaf recursion program and its `setup_digest`.
    pub fn global_round_program(
        &self,
        input: &zkm_recursion_circuit::machine::ZKMGlobalRoundWitnessValues<CoreSC>,
    ) -> (Arc<RecursionProgram<KoalaBear>>, [u8; 32]) {
        self.cached_program(
            &self.global_round_programs_cache,
            self.verification_keyed(input.shape_key()),
            "global_round",
            || {
                let max_log_row_count = Self::pcs_max_log_row_count();
                let mut program =
                    zkm_recursion_circuit::machine::programs::build_global_round_program(
                        self.core_prover.machine(),
                        input,
                        max_log_row_count,
                    );
                self.fix_recursion_shape_kind(&mut program, "global-round");
                Arc::new(program)
            },
        )
    }

    /// Build the leaf recursion program (global-round or core-shard normalize)
    /// and its `setup_digest`.
    pub fn leaf_program(
        &self,
        input: &ZKMLeafWitness,
    ) -> (Arc<RecursionProgram<KoalaBear>>, [u8; 32]) {
        match input {
            ZKMLeafWitness::Global(g) => self.global_round_program(g),
            ZKMLeafWitness::Core(c) => self.recursion_program(c),
        }
    }

    /// Build the Normalize recursion program and its
    /// `setup_digest` (the proving-key cache key).
    ///
    /// The program is snapped through [`Self::fix_recursion_shape`], which
    /// keeps its verifying key inside `ZKMProofShape::generate`'s enumerated
    /// space.  Programs are cached by shape (see
    /// [`Self::normalize_programs_cache`]): many core shards share
    /// one program.  The digest is cached with it, since hashing a
    /// multi-million-instruction program is expensive.
    pub fn recursion_program(
        &self,
        input: &ZKMCoreWitnessValues<CoreSC>,
    ) -> (Arc<RecursionProgram<KoalaBear>>, [u8; 32]) {
        self.recursion_program_at(input, None)
    }

    /// [`Self::recursion_program`], snapped onto a band the caller chooses.
    ///
    /// `None` keeps the program's own choice (the cheapest band it fits).
    /// `Some(i)` overrides it, which is how a node is made to agree with its
    /// siblings: a compose program is traced over its children's proof shapes,
    /// so its verifying key is enumerable only when those shapes agree, and a
    /// child cannot know what its siblings need.
    pub fn recursion_program_at(
        &self,
        input: &ZKMCoreWitnessValues<CoreSC>,
        band: Option<usize>,
    ) -> (Arc<RecursionProgram<KoalaBear>>, [u8; 32]) {
        if normalize_key_census_enabled() {
            let mut names: Vec<&str> = input
                .shard_proofs
                .iter()
                .flat_map(|sp| sp.chip_heights.keys().map(String::as_str))
                .collect();
            names.sort_unstable();
            names.dedup();
            let heights: Vec<String> = input
                .shard_proofs
                .iter()
                .flat_map(|sp| sp.chip_heights.iter().map(|(n, h)| format!("{n}:{h}")))
                .collect();
            let packing: Vec<String> = input
                .shard_proofs
                .iter()
                .map(|sp| match &sp.evaluation_proof {
                    zkm_pcs::shard_level::shard_proof::EvaluationProof::Bundle(b) => format!(
                        "L={} noff={} cc={:?}",
                        b.packing.log_dense_size,
                        b.packing.offsets.len(),
                        b.packing.column_counts,
                    ),
                    other => (if matches!(
                        other,
                        zkm_pcs::shard_level::shard_proof::EvaluationProof::Empty
                    ) {
                        "empty"
                    } else {
                        "bytes"
                    })
                    .to_string(),
                })
                .collect();
            let rounds: Vec<String> = input
                .shard_proofs
                .iter()
                .map(|sp| match &sp.evaluation_proof {
                    zkm_pcs::shard_level::shard_proof::EvaluationProof::Bundle(b) => {
                        format!(
                            "stripes={:?}",
                            b.whir_proof
                                .batch_evaluations
                                .iter()
                                .map(|r| r.len())
                                .collect::<Vec<_>>(),
                        )
                    }
                    _ => "nobundle".to_string(),
                })
                .collect();
            let dims: Vec<String> = input
                .shard_proofs
                .iter()
                .map(|sp| {
                    zkm_recursion_circuit::machine::shape_signature::describe_shard_proof_structure(
                        sp,
                    )
                    .into_iter()
                    .filter(|(n, _)| !n.starts_with("cc") && !n.starts_with("h."))
                    .map(|(n, v)| format!("{n}={v}"))
                    .collect::<Vec<_>>()
                    .join(" ")
                })
                .collect();
            tracing::warn!(
                "NORMALIZE_KEY shape_key={:016x} band={:?} first={} nchips={} chips={} \
                 PACK[{}] STRIPES[{}] DIMS[{}] heights={}",
                input.shape_key(),
                band,
                input.is_first_shard,
                names.len(),
                names.join(","),
                packing.join(" | "),
                rounds.join(" | "),
                dims.join(" | "),
                heights.join(","),
            );
        }
        self.cached_program(
            &self.normalize_programs_cache,
            self.band_keyed(input.shape_key(), band),
            "normalize",
            || {
                let program = self.normalize_program_unsnapped(input);
                self.snapped(
                    &program,
                    band,
                    if input.is_complete { "normalize-root" } else { "normalize" },
                )
            },
        )
    }

    /// A cache key that separates the same program snapped onto different
    /// bands, since they are different programs downstream, and built with
    /// the child-vk membership check on or off: `vk_verification` selects the
    /// instructions the program emits (`value_assertions`), so a program built
    /// under one setting is a different program — and a different verifying
    /// key — from the same shape built under the other.
    fn band_keyed(&self, shape_key: u64, band: Option<usize>) -> u64 {
        let shape_key = self.verification_keyed(shape_key);
        match band {
            None => shape_key,
            Some(b) => {
                shape_key.rotate_left(17) ^ (0x9E37_79B9_7F4A_7C15_u64.wrapping_mul(b as u64 + 1))
            }
        }
    }

    /// `shape_key` with the prover's `vk_verification` folded in, the key
    /// every program cache (snapped, unsnapped and on disk) is addressed by.
    fn verification_keyed(&self, shape_key: u64) -> u64 {
        if self.vk_verification {
            shape_key ^ 0x5851_F42D_4C95_7F2D
        } else {
            shape_key
        }
    }

    /// Clone an unsnapped program and fix its shape.
    fn snapped(
        &self,
        program: &Arc<RecursionProgram<KoalaBear>>,
        band: Option<usize>,
        kind: &str,
    ) -> Arc<RecursionProgram<KoalaBear>> {
        let mut owned = (**program).clone();
        let _ = band;
        self.fix_recursion_shape_kind(&mut owned, kind);
        Arc::new(owned)
    }

    fn normalize_program_unsnapped(
        &self,
        input: &ZKMCoreWitnessValues<CoreSC>,
    ) -> Arc<RecursionProgram<KoalaBear>> {
        let key = self.verification_keyed(input.shape_key());
        if let Some(p) = self.normalize_programs_unsnapped_cache.lock().unwrap().get(key) {
            return p;
        }
        let max_log_row_count = Self::pcs_max_log_row_count();
        let program =
            Arc::new(build_normalize_program(self.core_prover.machine(), input, max_log_row_count));
        self.normalize_programs_unsnapped_cache.lock().unwrap().insert(key, program)
    }

    /// Uncached body of [`Self::recursion_program`] — separate so the
    /// cache audit can rebuild and assert byte-equality.
    #[cfg(test)]
    fn build_normalize_program_uncached(
        &self,
        input: &ZKMCoreWitnessValues<CoreSC>,
    ) -> Arc<RecursionProgram<KoalaBear>> {
        let max_log_row_count = Self::pcs_max_log_row_count();
        let mut program =
            build_normalize_program(self.core_prover.machine(), input, max_log_row_count);
        self.fix_recursion_shape_kind(
            &mut program,
            if input.is_complete { "normalize-root" } else { "normalize" },
        );
        Arc::new(program)
    }

    /// Shared cache wrapper for the shape-keyed recursion program caches.
    ///
    /// Sound exactly when `shape_key` is injective on program bytes; under
    /// `ZIREN_VERIFY_PROGRAM_CACHE=1` every hit rebuilds and bincode
    /// byte-compares, which turns that condition into a checked assertion.
    fn cached_program(
        &self,
        cache: &Mutex<RecursionProgramCache>,
        cache_key: u64,
        stage: &'static str,
        build: impl Fn() -> Arc<RecursionProgram<KoalaBear>>,
    ) -> (Arc<RecursionProgram<KoalaBear>>, [u8; 32]) {
        let audit = crate::program_cache::program_cache_audit_enabled();
        let cached = cache.lock().unwrap().get(cache_key);
        if let Some((cached, digest)) = cached {
            if audit {
                let fresh = build();
                let cached_bytes =
                    bincode::serialize(&*cached).expect("program cache: serialize cached");
                let fresh_bytes =
                    bincode::serialize(&*fresh).expect("program cache: serialize fresh");
                assert_eq!(
                    cached_bytes, fresh_bytes,
                    "{stage} program cache divergence at shape_key={cache_key:#018x}: two \
                     inputs collided in shape_key but produced different programs — extend \
                     shape_key to cover the diverging field",
                );
            }
            return (cached, digest);
        }
        // The two provers can build different programs for the same shape key.
        let disk_stage = format!("binary-{stage}");
        if let Some(program) = crate::program_cache::disk_load::<KoalaBear>(&disk_stage, cache_key)
        {
            let program = Arc::new(program);
            if audit {
                let fresh = build();
                assert_eq!(
                    bincode::serialize(&*program).expect("serialize disk-loaded"),
                    bincode::serialize(&*fresh).expect("serialize fresh"),
                    "{stage} DISK cache divergence at shape_key={cache_key:#018x}: a cached                      file does not match a fresh build — the binary fingerprint should have                      prevented this",
                );
            }
            return cache.lock().unwrap().insert(cache_key, program);
        }
        let program = build();
        crate::program_cache::disk_store(&disk_stage, cache_key, &*program);
        cache.lock().unwrap().insert(cache_key, program)
    }

    /// `(disk_hits, disk_stores)` for the cross-process program cache.
    pub fn recursion_program_disk_counts(&self) -> (u64, u64) {
        use std::sync::atomic::Ordering;
        (
            crate::program_cache::DISK_HITS.load(Ordering::Relaxed),
            crate::program_cache::DISK_STORES.load(Ordering::Relaxed),
        )
    }

    /// Build the bn254-Wrap (basefold) recursion program.
    ///
    /// Compiles with [`WrapConfig`] so the resulting [`RecursionProgram`] is
    /// provable on the OuterSC (BN254-friendly) ring via [`Self::wrap_prover`],
    /// and verifies a proof of the Poseidon2 shrink machine.
    ///
    /// The `verify_wrap_jagged` body is generic over `C: CircuitConfig`
    /// with `F=InnerVal` / `EF=InnerChallenge` / `Bit=Felt<KoalaBear>`,
    /// and `WrapConfig` satisfies these bounds (its `CircuitConfig` impl in
    /// `zkm_recursion_circuit`), so the same verifier function works
    /// unchanged here.
    ///
    /// Not cached: the program is built fresh per call from the real input shape (cumulative-sum
    /// maps, chip names, column counts).  `wrap_bn254` is invoked once
    /// per end-to-end proof, so the per-call build cost is acceptable.
    pub fn wrap_bn254_program_basefold(
        &self,
        input: &ZKMWrapWitnessValues<Poseidon2ShrinkSC>,
    ) -> Arc<RecursionProgram<KoalaBear>> {
        use zkm_pcs::air::MachineAir;
        use zkm_recursion_circuit::machine::wrap::verify_wrap_jagged;

        let max_log_row_count = Self::pcs_max_log_row_count();
        let shrink_machine = ShrinkAir::shrink_machine(Poseidon2ShrinkSC::compressed());

        let builder_span = tracing::debug_span!("build wrap program").entered();
        let mut builder = Builder::<WrapConfig>::new(RecursionProgramType::Wrap);
        let input_var = input.read(&mut builder);

        verify_wrap_jagged::<WrapConfig, Poseidon2ShrinkSC, _>(
            &mut builder,
            input_var,
            &shrink_machine,
            self.vk_verification,
            max_log_row_count,
            PublicValuesOutputDigest::ReduceToRoot,
        );
        let operations = builder.into_operations();
        builder_span.exit();

        let compiler_span = tracing::debug_span!("compile wrap program").entered();
        let mut compiler = AsmCompiler::<WrapConfig>::default();
        let mut program = compiler.compile(operations);
        compiler_span.exit();

        // Preserve the wrap tables used by the published SNARK circuit. Other
        // unshaped recursion programs can use the tighter multiple-of-32 padding.
        let rows = WrapAir::<KoalaBear>::heights(&program)
            .into_iter()
            .filter(|(name, _)| {
                self.wrap_prover.machine().chips().iter().any(|c| c.name() == *name)
            })
            .map(|(name, rows)| {
                let rows = zkm_core_machine::utils::next_power_of_two(rows, None, &name);
                (name, rows)
            })
            .collect::<BTreeMap<_, _>>();
        *program.shape_mut() = Some(rows.into());
        Arc::new(program)
    }

    /// The global hash chain over `shard_proofs` under the core key `vk`: the
    /// lane heads before the first shard, after each shard, and the chain end
    /// `h_star`.
    pub fn global_chain_context(
        &self,
        vk: &StarkVerifyingKey<CoreSC>,
        shard_proofs: &[ShardProof<CoreSC>],
    ) -> (Vec<zkm_pcs::logup_gkr::GlobalChainHeads<KoalaBear>>, [KoalaBear; DIGEST_SIZE]) {
        use zkm_pcs::StarkGenericConfig;
        let machine = self.core_prover.machine();
        let mut challenger = machine.config().challenger();
        vk.observe_into(&mut challenger);
        let rounds: Vec<_> =
            shard_proofs.iter().map(|sp| machine.global_round_binding(sp)).collect();
        let heads = machine.global_chain_heads(
            &challenger,
            rounds.iter().map(Option::as_ref),
            shard_proofs.iter().map(|sp| sp.global_chain_lane),
        );
        let end = heads.last().expect("the chain holds at least its start");
        let h_star = machine.global_chain_value(end);
        (heads, h_star)
    }

    /// The leaves' inputs: runs of consecutive shards of one structure, at most
    /// `batch_size` long, each a `ZKMCoreWitnessValues` over the `JaggedShardProof`s
    /// its shards carry.
    pub fn get_recursion_core_inputs(
        &self,
        vk: &StarkVerifyingKey<CoreSC>,
        shard_proofs: &[ShardProof<CoreSC>],
        batch_size: usize,
        is_complete: bool,
    ) -> Vec<ZKMCoreWitnessValues<CoreSC>> {
        let (lanes, _) = self.global_chain_context(vk, shard_proofs);
        self.get_recursion_core_inputs_with_lanes(vk, shard_proofs, &lanes, batch_size, is_complete)
    }

    /// Batch consecutive shards using the chain snapshot before each batch.
    fn get_recursion_core_inputs_with_lanes(
        &self,
        vk: &StarkVerifyingKey<CoreSC>,
        shard_proofs: &[ShardProof<CoreSC>],
        lanes: &[zkm_pcs::logup_gkr::GlobalChainHeads<KoalaBear>],
        batch_size: usize,
        is_complete: bool,
    ) -> Vec<ZKMCoreWitnessValues<CoreSC>> {
        assert_eq!(
            lanes.len(),
            shard_proofs.len() + 1,
            "the global chain context is of another proof"
        );
        let mut core_inputs = Vec::new();
        let mut start = 0;
        while start < shard_proofs.len() {
            let structure = Self::shard_structure(&shard_proofs[start]);
            let mut end = start + 1;
            while end < shard_proofs.len()
                && end - start < batch_size
                && Self::shard_structure(&shard_proofs[end]) == structure
            {
                end += 1;
            }
            let jagged_proofs = shard_proofs[start..end]
                .iter()
                .map(|sp| (*sp.jagged_shard_proof).clone())
                .collect::<Vec<_>>();
            let global_round_lanes =
                shard_proofs[start..end].iter().map(|sp| sp.global_chain_lane).collect::<Vec<_>>();
            core_inputs.push(ZKMCoreWitnessValues {
                vk: vk.clone(),
                shard_proofs: jagged_proofs,
                is_complete,
                is_first_shard: start == 0,
                vk_root: self.vk_root_felts(),
                global_chain_heads: lanes[start],
                global_round_lanes,
            });
            start = end;
        }

        core_inputs
    }

    /// The inputs of the global-round programs of a core proof, placed before
    /// the core shards in descending lane order and latest-round-first per lane
    /// so each steps the global hash chain backwards from `h_star` to `h_0`.
    pub fn get_recursion_global_round_inputs(
        &self,
        vk: &StarkVerifyingKey<CoreSC>,
        shard_proofs: &[ShardProof<CoreSC>],
        global_proofs: &[ShardProof<CoreSC>],
        lanes: &[zkm_pcs::logup_gkr::GlobalChainHeads<KoalaBear>],
        global_h_star: [KoalaBear; DIGEST_SIZE],
    ) -> Result<
        Vec<zkm_recursion_circuit::machine::ZKMGlobalRoundWitnessValues<CoreSC>>,
        ZKMRecursionProverError,
    > {
        let invalid = |reason: String| {
            ZKMRecursionProverError::RuntimeError(format!("invalid global proofs: {reason}"))
        };
        assert_eq!(
            lanes.len(),
            shard_proofs.len() + 1,
            "the global chain context is of another proof"
        );
        let machine = self.core_prover.machine();
        let end = *lanes.last().expect("the chain holds at least its start");
        assert_eq!(
            global_h_star,
            machine.global_chain_value(&end),
            "the global chain context ends at another digest than its last heads"
        );
        let mut committed: [Vec<_>; zkm_pcs::logup_gkr::GLOBAL_CHAIN_LANE_COUNT] =
            core::array::from_fn(|_| Vec::new());
        for (shard, proof) in shard_proofs.iter().enumerate() {
            let Some(round) = machine.global_round_binding(proof) else {
                continue;
            };
            committed
                .get_mut(usize::from(proof.global_chain_lane))
                .ok_or_else(|| {
                    invalid(format!("shard {shard} is on the lane {}", proof.global_chain_lane))
                })?
                .push((shard, round, false));
        }
        let mut placed = Vec::with_capacity(global_proofs.len());
        for proof in global_proofs {
            let rounds = machine.global_proof_rounds(proof).map_err(invalid)?;
            let place = committed.iter().enumerate().find_map(|(lane, of_lane)| {
                of_lane
                    .windows(rounds.len())
                    .position(|window| {
                        window
                            .iter()
                            .zip(&rounds)
                            .all(|((_, round, opened), opens)| !*opened && round == opens)
                    })
                    .map(|first| (lane, first))
            });
            let Some((lane, first)) = place else {
                return Err(invalid(
                    "a global proof does not open consecutive rounds of one lane, in the lane's \
                     order, that no other global proof opens"
                        .into(),
                ));
            };
            for (_, _, opened) in &mut committed[lane][first..first + rounds.len()] {
                *opened = true;
            }
            placed.push((lane, first, proof));
        }
        let unopened = committed.iter().flatten().filter(|(_, _, opened)| !*opened).count();
        if unopened != 0 {
            return Err(invalid(format!(
                "{unopened} global rounds the shards commit are opened by no global proof"
            )));
        }
        placed.sort_by_key(|(lane, first, _)| std::cmp::Reverse((*lane, *first)));
        let mut heads = end;
        let vk_root = self.vk_root_felts();
        let inputs = placed
            .into_iter()
            .map(|(lane, first, proof)| {
                heads[lane] = lanes[committed[lane][first].0][lane];
                zkm_recursion_circuit::machine::ZKMGlobalRoundWitnessValues {
                    vk: vk.clone(),
                    proofs: vec![(*proof.jagged_shard_proof).clone()],
                    vk_root,
                    global_chain_heads: heads,
                    global_chain_lane: lane as u8,
                    global_h_star,
                    global_pow_witness: proof
                        .jagged_shard_proof
                        .global_pow_witness
                        .unwrap_or(<KoalaBear as p3_field::PrimeCharacteristicRing>::ZERO),
                }
            })
            .collect();
        assert_eq!(
            heads, lanes[0],
            "the global round inputs do not step every lane back to the chain's start"
        );
        Ok(inputs)
    }

    /// All first-layer leaf inputs for compressing `proof`: the global-round
    /// leaves first (stepping the global hash chain from `h_star` back to
    /// `h_0`), followed by the core shard leaves (stepping it forward to
    /// `h_star` again).
    pub fn get_recursion_leaf_inputs(
        &self,
        vk: &StarkVerifyingKey<CoreSC>,
        proof: &ZKMCoreProofData,
        batch_size: usize,
        is_complete: bool,
    ) -> Result<Vec<ZKMLeafWitness>, ZKMRecursionProverError> {
        let (lanes, h_star) = self.global_chain_context(vk, &proof.0);
        let global_inputs =
            self.get_recursion_global_round_inputs(vk, &proof.0, &proof.1, &lanes, h_star)?;
        let core_inputs = self.get_recursion_core_inputs_with_lanes(
            vk,
            &proof.0,
            &lanes,
            batch_size,
            is_complete && global_inputs.is_empty(),
        );
        Ok(global_inputs
            .into_iter()
            .map(ZKMLeafWitness::Global)
            .chain(core_inputs.into_iter().map(ZKMLeafWitness::Core))
            .collect())
    }

    /// What a shard's leaf program is a function of: the structure of its proof and
    /// its chip set.
    fn shard_structure(proof: &ShardProof<CoreSC>) -> u64 {
        use std::hash::{Hash, Hasher};
        let mut hasher = std::collections::hash_map::DefaultHasher::new();
        zkm_recursion_circuit::machine::shape_signature::hash_shard_proof_structure(
            &proof.jagged_shard_proof,
            &mut hasher,
        );
        for name in proof.jagged_shard_proof.chip_heights.keys() {
            name.hash(&mut hasher);
        }
        hasher.finish()
    }

    /// Prove a leaf over bits: the leaf program that verifies `input`, proven
    /// by the recursion machine over `GF(2^128)`.
    #[instrument(name = "leaf_binary", level = "info", skip_all)]
    pub fn leaf_binary(
        &self,
        input: &ZKMCoreWitnessValues<CoreSC>,
    ) -> Result<BinaryLeafProof, ZKMRecursionProverError> {
        self.leaf_binary_with_machine(input).map(|(_, proof)| proof)
    }

    /// [`Self::leaf_binary`] over any [`ZKMLeafWitness`].
    #[instrument(name = "leaf_binary_witness", level = "info", skip_all)]
    pub fn leaf_binary_witness(
        &self,
        input: &ZKMLeafWitness,
    ) -> Result<BinaryLeafProof, ZKMRecursionProverError> {
        self.leaf_binary_witness_with_machine(input).map(|(_, proof)| proof)
    }

    /// [`Self::leaf_binary`], with the machine that verifies the leaf.
    pub fn leaf_binary_with_machine(
        &self,
        input: &ZKMCoreWitnessValues<CoreSC>,
    ) -> Result<(RecursionMachine, BinaryLeafProof), ZKMRecursionProverError> {
        let program = self.recursion_program(input).0;
        let floor = zkm_binary_stark::machine::leaf_floor(&program)
            .map_err(|e| ZKMRecursionProverError::BinaryStage(e.to_string()))?;
        let mut machine = self.binary_machine(&program, floor)?;
        let proof = self.leaf_binary_on(&machine, program, input)?;
        machine.drop_proving_key();
        Ok((machine, proof))
    }

    /// [`Self::leaf_binary_with_machine`] over any [`ZKMLeafWitness`].
    pub fn leaf_binary_witness_with_machine(
        &self,
        input: &ZKMLeafWitness,
    ) -> Result<(RecursionMachine, BinaryLeafProof), ZKMRecursionProverError> {
        let program = self.leaf_program(input).0;
        let floor = zkm_binary_stark::machine::leaf_floor(&program)
            .map_err(|e| ZKMRecursionProverError::BinaryStage(e.to_string()))?;
        let mut machine = self.binary_machine(&program, floor)?;
        let proof = self.leaf_binary_witness_on(&machine, program, input)?;
        machine.drop_proving_key();
        Ok((machine, proof))
    }

    /// Prove a leaf of `program`, the normalize program of `input`, with a
    /// machine already set up for it at its class's floor.
    pub fn leaf_binary_on(
        &self,
        machine: &RecursionMachine,
        program: Arc<RecursionProgram<KoalaBear>>,
        input: &ZKMCoreWitnessValues<CoreSC>,
    ) -> Result<BinaryLeafProof, ZKMRecursionProverError> {
        let mut witness_stream = Vec::new();
        Witnessable::<InnerConfig>::write(input, &mut witness_stream);
        self.leaf_binary_stream_on(machine, program, witness_stream)
    }

    /// [`Self::leaf_binary_on`] over any [`ZKMLeafWitness`].
    pub fn leaf_binary_witness_on(
        &self,
        machine: &RecursionMachine,
        program: Arc<RecursionProgram<KoalaBear>>,
        input: &ZKMLeafWitness,
    ) -> Result<BinaryLeafProof, ZKMRecursionProverError> {
        let mut witness_stream = Vec::new();
        match input {
            ZKMLeafWitness::Global(g) => Witnessable::<InnerConfig>::write(g, &mut witness_stream),
            ZKMLeafWitness::Core(c) => Witnessable::<InnerConfig>::write(c, &mut witness_stream),
        }
        self.leaf_binary_stream_on(machine, program, witness_stream)
    }

    fn leaf_binary_stream_on(
        &self,
        machine: &RecursionMachine,
        program: Arc<RecursionProgram<KoalaBear>>,
        witness_stream: Vec<zkm_recursion_core::air::Block<KoalaBear>>,
    ) -> Result<BinaryLeafProof, ZKMRecursionProverError> {
        let mut runtime = RecursionRuntime::<Val<InnerSC>, Challenge<InnerSC>, _>::new(
            program.clone(),
            zkm_pcs::inner_perm(),
        );
        runtime.witness_stream = witness_stream.into();
        runtime.run().map_err(|e| ZKMRecursionProverError::RuntimeError(e.to_string()))?;
        let record = runtime.record;
        let digest = PublicValuesAir::digest(&record);
        let public_values = PublicValuesAir::public_values(&record);
        let proof = tracing::debug_span!("binary machine prove")
            .in_scope(|| machine.prove(&record))
            .map_err(|e| ZKMRecursionProverError::BinaryStage(e.to_string()))?;
        Ok(BinaryLeafProof { program, digest, public_values, proof })
    }

    /// The leaf of `input` compiled to word relations: its normalize program
    /// run, then lowered with the runtime's memory, which fills the witness
    /// and checks every value the relations compute.
    pub fn leaf_word(
        &self,
        input: &ZKMCoreWitnessValues<CoreSC>,
    ) -> Result<zkm_recursion_r1cs::Lowered, ZKMRecursionProverError> {
        self.leaf_word_values(input).map(|(lowered, _, _)| lowered)
    }

    /// The leaf program of `input` and its digest, run: the memory the runtime left and the
    /// public values it committed, as canonical elements.
    #[allow(clippy::type_complexity)]
    pub fn leaf_word_run(
        &self,
        input: &ZKMCoreWitnessValues<CoreSC>,
    ) -> Result<
        (
            Arc<RecursionProgram<KoalaBear>>,
            [u8; 32],
            Vec<zkm_recursion_core::air::Block<KoalaBear>>,
            Vec<u32>,
        ),
        ZKMRecursionProverError,
    > {
        let (program, digest) =
            tracing::info_span!("leaf program").in_scope(|| self.recursion_program(input));
        let (memory, public_values) = self.leaf_word_execute(&program, input)?;
        Ok((program, digest, memory, public_values))
    }

    /// The memory `program` leaves and the public values it commits to, run on `input`.
    #[allow(clippy::type_complexity)]
    pub fn leaf_word_execute(
        &self,
        program: &Arc<RecursionProgram<KoalaBear>>,
        input: &ZKMCoreWitnessValues<CoreSC>,
    ) -> Result<(Vec<zkm_recursion_core::air::Block<KoalaBear>>, Vec<u32>), ZKMRecursionProverError>
    {
        let mut witness_stream = Vec::new();
        Witnessable::<InnerConfig>::write(input, &mut witness_stream);
        self.leaf_word_stream_execute(program, witness_stream)
    }

    /// [`Self::leaf_word_execute`] over any [`ZKMLeafWitness`].
    #[allow(clippy::type_complexity)]
    pub fn leaf_word_witness_execute(
        &self,
        program: &Arc<RecursionProgram<KoalaBear>>,
        input: &ZKMLeafWitness,
    ) -> Result<(Vec<zkm_recursion_core::air::Block<KoalaBear>>, Vec<u32>), ZKMRecursionProverError>
    {
        let mut witness_stream = Vec::new();
        match input {
            ZKMLeafWitness::Global(g) => Witnessable::<InnerConfig>::write(g, &mut witness_stream),
            ZKMLeafWitness::Core(c) => Witnessable::<InnerConfig>::write(c, &mut witness_stream),
        }
        self.leaf_word_stream_execute(program, witness_stream)
    }

    #[allow(clippy::type_complexity)]
    fn leaf_word_stream_execute(
        &self,
        program: &Arc<RecursionProgram<KoalaBear>>,
        witness_stream: Vec<zkm_recursion_core::air::Block<KoalaBear>>,
    ) -> Result<(Vec<zkm_recursion_core::air::Block<KoalaBear>>, Vec<u32>), ZKMRecursionProverError>
    {
        let _run = tracing::info_span!("leaf run").entered();
        let mut runtime = RecursionRuntime::<Val<InnerSC>, Challenge<InnerSC>, _>::new(
            program.clone(),
            zkm_pcs::inner_perm(),
        );
        runtime.witness_stream = witness_stream.into();
        runtime.run().map_err(|e| ZKMRecursionProverError::RuntimeError(e.to_string()))?;
        let memory: Vec<_> = (0..program.total_memory)
            .map(|addr| {
                runtime
                    .memory
                    .mr(zkm_recursion_core::Address(
                        <KoalaBear as p3_field::PrimeCharacteristicRing>::from_usize(addr),
                    ))
                    .val
            })
            .collect();
        let public_values = PublicValuesAir::public_values(&runtime.record);
        Ok((memory, public_values))
    }

    /// [`Self::leaf_word`], with the public values the program commits to,
    /// as canonical elements, and the memory the runtime left.
    #[allow(clippy::type_complexity)]
    pub fn leaf_word_values(
        &self,
        input: &ZKMCoreWitnessValues<CoreSC>,
    ) -> Result<
        (zkm_recursion_r1cs::Lowered, Vec<u32>, Vec<zkm_recursion_core::air::Block<KoalaBear>>),
        ZKMRecursionProverError,
    > {
        let (program, _, memory, public_values) = self.leaf_word_run(input)?;
        let lowered = tracing::info_span!("leaf lower")
            .in_scope(|| zkm_recursion_r1cs::lower(&program, Some(&memory)))
            .map_err(|e| ZKMRecursionProverError::BinaryStage(e.to_string()))?;
        Ok((lowered, public_values, memory))
    }

    /// The binary machine of `program`, every table at least as tall as
    /// `floor` names, with its tables' shapes and the program's instruction
    /// mix reported.
    pub fn binary_machine(
        &self,
        program: &Arc<RecursionProgram<KoalaBear>>,
        floor: &[(&str, usize)],
    ) -> Result<RecursionMachine, ZKMRecursionProverError> {
        let mut mix = std::collections::BTreeMap::new();
        for instruction in program.iter_instructions() {
            let kind = match instruction {
                Instruction::BaseAlu(_) => "BaseAlu",
                Instruction::ExtAlu(_) => "ExtAlu",
                Instruction::Mem(_) => "Mem",
                Instruction::Poseidon2(_) => "Poseidon2",
                Instruction::Select(_) => "Select",
                Instruction::HintBits(_) => "HintBits",
                Instruction::Print(_) => "Print",
                Instruction::HintExt2Felts(_) => "HintExt2Felts",
                Instruction::Ext2Felts(_) => "Ext2Felts",
                Instruction::CommitPublicValues(_) => "CommitPublicValues",
                Instruction::Hint(_) => "Hint",
                Instruction::Blake3Compress(_) => "Blake3Compress",
                Instruction::FeltLimbs(_) => "FeltLimbs",
                Instruction::PrefixSumChecks(_) => "PrefixSumChecks",
            };
            *mix.entry(kind).or_insert(0usize) += 1;
        }
        tracing::info!("binary stage program mix: {mix:?}");
        let machine = tracing::debug_span!("binary machine setup")
            .in_scope(|| {
                RecursionMachine::new_with_floor(program, &BinarySchedule::default(), floor)
            })
            .map_err(|e| ZKMRecursionProverError::BinaryStage(e.to_string()))?;
        for air in machine.airs() {
            tracing::info!(
                "binary stage table {}: 2^{} rows x {} bits",
                air.name(),
                air.log_height(),
                p3_air::BaseAir::<zkm_binary_stark::F>::width(air)
            );
        }
        Ok(machine)
    }

    /// Verify a leaf over bits against the program it names, its tables at
    /// its class's floor.
    pub fn verify_leaf_binary(
        &self,
        proof: &BinaryLeafProof,
    ) -> Result<(), ZKMRecursionProverError> {
        let floor = zkm_binary_stark::machine::leaf_floor(&proof.program)
            .map_err(|e| ZKMRecursionProverError::BinaryStage(e.to_string()))?;
        let machine = RecursionMachine::verifier_with_floor(
            &proof.program,
            &BinarySchedule::default(),
            floor,
        )
        .map_err(|e| ZKMRecursionProverError::BinaryStage(e.to_string()))?;
        machine
            .verify(&proof.proof, &proof.digest)
            .map_err(|e| ZKMRecursionProverError::BinaryStage(e.to_string()))
    }

    /// Wrap a reduce proof into a STARK proven over a SNARK-friendly field.
    #[instrument(name = "wrap_bn254", level = "info", skip_all)]
    pub fn wrap_bn254(
        &self,
        _shrink_proof: ZKMReduceProof<ShrinkSC>,
        _opts: ZKMProverOpts,
    ) -> Result<ZKMReduceProof<OuterSC>, ZKMRecursionProverError> {
        Err(ZKMRecursionProverError::RuntimeError(
            "the BN254 wrap over the binary compress root is not built yet".to_string(),
        ))
    }

    /// Wrap the STARK proven over a SNARK-friendly field into a PLONK proof.
    #[instrument(name = "wrap_plonk_bn254", level = "info", skip_all)]
    pub fn wrap_plonk_bn254(
        &self,
        proof: ZKMReduceProof<OuterSC>,
        build_dir: &Path,
    ) -> PlonkBn254Proof {
        let jagged_whir_proof = (*proof.proof.jagged_shard_proof).clone();
        let vk_merkle_data = ZKMMerkleProofWitnessValues::<OuterSC>::dummy(1, 1);
        let input = ZKMWrapWitnessValues {
            vks_and_proofs: vec![(proof.vk.clone(), jagged_whir_proof)],
            vk_merkle_data,
        };
        let vkey_hash = zkm_vkey_digest_bn254(&proof);
        let committed_values_digest = zkm_committed_values_digest_bn254(&proof);

        let mut witness = Witness::default();
        input.write(&mut witness);
        witness.write_committed_values_digest(committed_values_digest);
        witness.write_vkey_hash(vkey_hash);
        let vk_root = zkm_vk_root_bn254(&proof);
        witness.write_vk_root(vk_root);

        let prover = PlonkBn254Prover::new();
        let proof = prover.prove(witness, build_dir.to_path_buf());

        prover
            .verify(
                &proof,
                &vkey_hash.as_canonical_biguint(),
                &committed_values_digest.as_canonical_biguint(),
                &vk_root.as_canonical_biguint(),
                build_dir,
            )
            .unwrap();

        proof
    }

    /// Wrap the STARK proven over a SNARK-friendly field into a Groth16 proof.
    #[instrument(name = "wrap_groth16_bn254", level = "info", skip_all)]
    pub fn wrap_groth16_bn254(
        &self,
        proof: ZKMReduceProof<OuterSC>,
        build_dir: &Path,
    ) -> Groth16Bn254Proof {
        let jagged_whir_proof = (*proof.proof.jagged_shard_proof).clone();
        let vk_merkle_data = ZKMMerkleProofWitnessValues::<OuterSC>::dummy(1, 1);
        let input = ZKMWrapWitnessValues {
            vks_and_proofs: vec![(proof.vk.clone(), jagged_whir_proof)],
            vk_merkle_data,
        };
        let mut vkey_hash = zkm_vkey_digest_bn254(&proof);

        if crate::build::zkm_imm_wrap_vk_mode() {
            vkey_hash = hash_vkey_with_part_vk(&proof.vk.part_vk(), vkey_hash);
        }

        let committed_values_digest = zkm_committed_values_digest_bn254(&proof);

        let mut witness = Witness::default();
        input.write(&mut witness);
        witness.write_committed_values_digest(committed_values_digest);
        witness.write_vkey_hash(vkey_hash);
        let vk_root = zkm_vk_root_bn254(&proof);
        witness.write_vk_root(vk_root);

        let prover = Groth16Bn254Prover::new();
        let proof = prover.prove(witness, build_dir.to_path_buf());

        prover
            .verify(
                &proof,
                &vkey_hash.as_canonical_biguint(),
                &committed_values_digest.as_canonical_biguint(),
                &vk_root.as_canonical_biguint(),
                build_dir,
            )
            .unwrap();

        proof
    }

    /// Wrap the STARK proven over a SNARK-friendly field into a DV-SNARK proof.
    #[instrument(name = "wrap_dvsnark_bn254", level = "info", skip_all)]
    pub fn wrap_dvsnark_bn254(
        &self,
        proof: ZKMReduceProof<OuterSC>,
        build_dir: &Path,
        store_dir: &Path,
    ) -> DvSnarkBn254Proof {
        let jagged_whir_proof = (*proof.proof.jagged_shard_proof).clone();
        let vk_merkle_data = ZKMMerkleProofWitnessValues::<OuterSC>::dummy(1, 1);
        let input = ZKMWrapWitnessValues {
            vks_and_proofs: vec![(proof.vk.clone(), jagged_whir_proof)],
            vk_merkle_data,
        };
        let vkey_hash = zkm_vkey_digest_bn254(&proof);
        let committed_values_digest = zkm_committed_values_digest_bn254(&proof);

        let mut witness = Witness::default();
        input.write(&mut witness);
        witness.write_committed_values_digest(committed_values_digest);
        witness.write_vkey_hash(vkey_hash);
        let vk_root = zkm_vk_root_bn254(&proof);
        witness.write_vk_root(vk_root);

        let prover = DvSnarkBn254Prover::new();
        prover.prove(witness, build_dir.to_path_buf(), store_dir.to_path_buf())
    }

    /// The key tree's root as the eight elements the public values carry.
    pub fn vk_root_felts(&self) -> [KoalaBear; DIGEST_SIZE] {
        <InnerSC as crate::binary::types::RingDigests>::public_felts(self.recursion_vk_root)
    }

    fn check_for_high_cycles(cycles: u64) {
        if cycles > 100_000_000 {
            tracing::warn!(
                "high cycle count, consider using the prover network for proof generation"
            );
        }
    }
}

/// Whether to log one `NORMALIZE_KEY` line per normalize program request.
/// Read once; off unless `ZIREN_NORMALIZE_KEY_CENSUS` is `1`/`true`.
fn normalize_key_census_enabled() -> bool {
    static FLAG: std::sync::OnceLock<bool> = std::sync::OnceLock::new();
    *FLAG.get_or_init(|| {
        matches!(
            std::env::var("ZIREN_NORMALIZE_KEY_CENSUS").ok().as_deref(),
            Some("1") | Some("true")
        )
    })
}

#[cfg(test)]
pub mod tests;
