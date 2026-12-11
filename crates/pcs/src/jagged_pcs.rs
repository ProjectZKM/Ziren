//! Per-chip WHIR jagged-PCS adapter.
//!
//! Each chip trace becomes one MLE, interleaved into stripes of
//! `1 << log_stacking_height` rows that the WHIR commit
//! ([`crate::whir::jagged`]) encodes one at a time instead of as one giant
//! dense LDE.  No `Vec<F>` of size `2^(num_vars + log_blowup)` is ever held
//! in memory at once.

use alloc::sync::Arc;
use alloc::vec::Vec;

use p3_dft::Radix2DitParallel;
use p3_field::PrimeCharacteristicRing;
use p3_matrix::dense::RowMajorMatrix;

use crate::kb31_poseidon2::{InnerChallenge, InnerChallenger, InnerValMmcs};
use crate::whir::mle::Mle;

pub type JaggedVal = crate::kb31_poseidon2::InnerVal;
pub type JaggedChallenge = InnerChallenge;
pub type JaggedDft = Radix2DitParallel<JaggedVal>;
pub type JaggedMmcs = InnerValMmcs;
pub type JaggedChallenger = InnerChallenger;

/// The inner ring's WHIR MMCS: Poseidon2-KoalaBear Merkle trees over the
/// shared `poseidon2_init` permutation.
pub fn jagged_mmcs() -> JaggedMmcs {
    let perm: crate::kb31_poseidon2::InnerPerm = zkm_primitives::poseidon2_init();
    let hash = crate::kb31_poseidon2::InnerHash::new(perm.clone());
    let compress = crate::kb31_poseidon2::InnerCompress::new(perm);
    JaggedMmcs::new(hash, compress, 0)
}

/// One committed batch of chip traces, plus the per-chip metadata
/// needed to recompute evaluation points on the verifier side.
///
/// Generic over the MMCS `MT` so the inner (Poseidon2-KoalaBear) and the
/// wrap (OuterSC, Poseidon2-BN254) commit paths share one struct.
/// `Val`/`Challenge` stay KoalaBear / KoalaBear⁴ for both; only the
/// commitment hash varies.  The concrete [`JaggedCommit`] alias below pins
/// `MT = JaggedMmcs` so every existing caller (incl. serde wire-format + the
/// ziren-gpu hooks) compiles unchanged.
#[derive(Clone, serde::Serialize, serde::Deserialize)]
#[serde(bound(
    serialize = "<MT as p3_commit::Mmcs<JaggedVal>>::Commitment: serde::Serialize",
    deserialize = "<MT as p3_commit::Mmcs<JaggedVal>>::Commitment: serde::Deserialize<'de>"
))]
pub struct JaggedCommitGeneric<MT: p3_commit::Mmcs<JaggedVal>> {
    /// The `#[serde(rename = "commitment")]` pins the *serialized* field name
    /// to the historical `commitment` so the (positional) proof wire format
    /// stays byte-identical.
    #[serde(rename = "commitment")]
    pub original_commitment: <MT as p3_commit::Mmcs<JaggedVal>>::Commitment,
    /// Per-chip `(width, log_height_padded)` so the verifier can
    /// reconstruct the same Mle shapes when checking openings.
    pub chip_dims: Vec<(usize, u32)>,
    /// Total `[batch_size << log_stacking_height]` area of the
    /// stacked PCS commit — equals the verifier's `round_areas[0]`.
    pub area: usize,
    /// Actual log_stacking_height used for this commit (clamped down
    /// for tiny commits — see [`pick_log_stacking_height`]).
    pub log_stacking_height: u32,
}

/// Concrete inner (Poseidon2-KoalaBear) commit — the type every current
/// caller uses.  Transparent alias to the generic struct so struct
/// literals / field access compile unchanged.
pub type JaggedCommit = JaggedCommitGeneric<JaggedMmcs>;

/// What the jagged reduction needs of a committed round besides its WHIR
/// data: the interleaved MLEs it rebuilds the dense polynomial from, and the
/// round's geometry.
pub struct JaggedProverData {
    /// The stacked stripes the commit interleaved, in commit order.  Empty on
    /// a device-built commit, whose dense polynomial stays on the device.
    pub interleaved_mles: Vec<Arc<Mle<JaggedVal>>>,
    pub chip_dims: Vec<(usize, u32)>,
    pub area: usize,
    pub log_stacking_height: u32,
}

impl JaggedProverData {
    #[must_use]
    pub fn new(
        interleaved_mles: Vec<Arc<Mle<JaggedVal>>>,
        chip_dims: Vec<(usize, u32)>,
        area: usize,
        log_stacking_height: u32,
    ) -> Self {
        Self { interleaved_mles, chip_dims, area, log_stacking_height }
    }
}

/// Stacking height of the stacked PCS: `2^21` rows per stripe, never clamped for
/// small commits -- an area-dependent height would make the VK area-dependent.
/// See [`pick_log_stacking_height`].
pub const DEFAULT_LOG_STACKING_HEIGHT: u32 = 21;

/// Interleave batch size for the stacked PCS: number of MLE-column
/// streams packed into each stripe.  Purely a packing constant — no
/// soundness implication.
///
/// In particular it is NOT the batch cardinality of the WHIR opening, and the
/// two are easy to conflate because both are called a batch size.  The opening
/// samples one `lambda` and combines every stripe of every commitment round as
///
/// ```text
///     sum_j lambda^j * stripe_j ,    j over all rounds, round-major
/// ```
///
/// (`whir/stacked.rs`), so its cardinality is `sum_r num_stripes[r]` — a
/// function of the committed round areas, not of this constant — and its law is
/// the powers of a single challenge, not independent per-polynomial challenges.
/// A soundness accounting that reads `32` here, or that models independent
/// batching, describes neither quantity.
pub const DEFAULT_BATCH_SIZE: usize = 32;

/// FIXED stacking height: ALWAYS `DEFAULT_LOG_STACKING_HEIGHT`
/// (21), never clamped down for small commits.
///
/// Clamping to `min(21, log2(np2(total))-1)` for tiny commits would make
/// the prover's `log_stacking_height` depend on the trace AREA.  Because the
/// recursion normalize/compress program is rebuilt per-proof from
/// `bundle.commit.log_stacking_height` (the value the prover used), that
/// clamp would make the program — hence its VK — CLAMP-DEPENDENT (the VK
/// varying with chip heights).
///
/// Instead the stacking height is FIXED and each call site rounds the trace
/// AREA up to a multiple of `2^21`
/// (`area = total_entries.next_multiple_of(1 << 21)`), so every commit is
/// honestly 21-round → the per-proof verifier rebuild constant-folds to
/// `num_variables = 21` → clamp-INDEPENDENCE, with no transcript masking and
/// no Fiat-Shamir risk (the unsound verifier-side alternative).  The
/// normalize VK then depends on the chip-SET only.
///
/// `total_entries` is retained for call-site/API symmetry but does not
/// affect the height (the call-site area padding absorbs it).
pub fn pick_log_stacking_height(_total_entries: usize) -> u32 {
    DEFAULT_LOG_STACKING_HEIGHT
}

/// Public for the GPU commit-dispatch hook: the
/// device-side commit path needs to run the same MLE-construction +
/// padding logic as the host before invoking the GPU encoder.
pub fn chips_to_mles_owned(
    chip_traces: Vec<(String, RowMajorMatrix<JaggedVal>)>,
) -> (Vec<Arc<Mle<JaggedVal>>>, Vec<(usize, u32)>) {
    let mut mles = Vec::with_capacity(chip_traces.len());
    let mut dims = Vec::with_capacity(chip_traces.len());
    for (_, trace) in chip_traces.into_iter() {
        let width = trace.width.max(1);
        let raw_height = trace.values.len() / width;
        let padded_height = raw_height.next_multiple_of(1usize << DEFAULT_LOG_STACKING_HEIGHT);
        let log_h = padded_height.max(1).next_power_of_two().trailing_zeros();

        let values = if raw_height == padded_height {
            trace.values
        } else {
            let mut padded = trace.values;
            padded.resize(padded_height * width, JaggedVal::ZERO);
            padded
        };

        mles.push(Arc::new(Mle::from_row_major(RowMajorMatrix::new(values, width))));
        dims.push((width, log_h));
    }
    (mles, dims)
}

/// Extract the 8-felt MMCS digest from a [`JaggedCommit`].
/// The digest is the value the verifier's Phase 1 prologue observes as
/// `main_commitment` in the single-main-commit flow.
///
/// The commitment is a `MerkleCap<KoalaBear, [KoalaBear; 8]>` (the
/// Plonky3 `MerkleTreeMmcs::Commitment` for `InnerValMmcs`).  This
/// helper pulls out the first cap root — the same byte sequence
/// `DuplexChallenger::observe(MerkleCap)` consumes.
/// Extract the 8-felt MerkleCap root from a JaggedMmcs commitment (the
/// inner WhirRing::digest_felts body).
pub fn whir_commit_digest_felts(
    commitment: &<JaggedMmcs as p3_commit::Mmcs<JaggedVal>>::Commitment,
) -> [JaggedVal; 8] {
    let roots = commitment.roots();
    assert!(!roots.is_empty(), "JaggedCommit MerkleCap must have at least one root");
    roots[0]
}

pub fn whir_commit_digest(commit: &JaggedCommit) -> [JaggedVal; 8] {
    let roots = commit.original_commitment.roots();
    assert!(!roots.is_empty(), "JaggedCommit MerkleCap must have at least one root",);
    roots[0]
}

// Jagged "hash-bind" (the count ↔ commitment tie).
//
// Observing only the RAW WHIR root would leave the per-chip
// (row_count, column_count) geometry prover-supplied and (under the
// height-agnostic recursion) forgeable: a prover could witness a different
// geometry than was actually committed and still pass the prefix-sum / area
// consistency checks (which only tie the geometry to itself).
//
// The geometry is therefore hashed and folded into the observed commitment:
//
//     hash = hash_iter( once(len) ++ row_counts ++ column_counts )
//     modified = compress([raw_root, hash])
//
// and re-checked at verify time.  The observed (Fiat-Shamir) commitment is
// `modified`; the WHIR opening still binds against `raw_root` (carried
// as `original_commitment`).
//
// CONVENTION LOCK (host == circuit must be byte-identical):
//   * `len` is `column_counts.len()` (== `row_counts.len()`), used
//     IDENTICALLY in both places to avoid any FS desync.
//   * the geometry is the PER-CHIP `(row_count, column_count)` derived from
//     the SAME `packing.offsets` / `packing.column_counts` the recursion
//     lift reconstructs (`shard_level_witness.rs` `packing_row_counts`),
//     so the in-circuit recompute hashes the identical felt sequence.
//   * felts are `from_canonical_usize` (wraps mod the field order — the
//     in-circuit verifier guards each count `< F::ORDER` so the wrap can
//     never be exploited; see the recursion guards).

/// Derive the per-chip `(row_counts, column_counts)` the hash-bind hashes,
/// from the host jagged `PackingMeta`.  This is the SINGLE source of truth
/// for the hash convention — both the host emit path
/// (`jagged_hash_bind_modified`) and the in-circuit recompute consume the
/// SAME per-chip vectors (the recursion lift's `packing_row_counts` /
/// `packing.column_counts`), so the hashed felt sequence is byte-identical.
///
/// `row_counts[i]` = height of chip `i` = `offsets[col_i+1] - offsets[col_i]`
/// where `col_i` is the first column index of chip `i` (a `column_count==0`
/// chip contributes height `0`).  `column_counts[i] = packing.column_counts[i]`.
#[must_use]
pub fn jagged_counts_from_packing(packing: &jagged::PackingMeta) -> (Vec<usize>, Vec<usize>) {
    let column_counts: Vec<usize> = packing.column_counts.clone();
    let offsets = &packing.offsets;
    let total_values = packing.total_values;
    let mut row_counts: Vec<usize> = Vec::with_capacity(column_counts.len());
    let mut col_idx = 0usize;
    for &cc in column_counts.iter() {
        if cc == 0 {
            row_counts.push(0);
            continue;
        }
        let h = if col_idx + 1 < offsets.len() {
            offsets[col_idx + 1].saturating_sub(offsets[col_idx])
        } else if col_idx < offsets.len() {
            total_values.saturating_sub(offsets[col_idx])
        } else {
            0
        };
        row_counts.push(h);
        col_idx += cc;
    }
    (row_counts, column_counts)
}

/// Compute the geometry hash for ONE round (one commit):
/// `hash_iter( once(len) ++ row_counts ++ column_counts )` where
/// `len = column_counts.len()`.  Uses the inner Poseidon2-KoalaBear sponge
/// (`InnerHash`) — the SAME hasher `SC::hash` resolves to in-circuit.
pub fn jagged_geometry_hash(row_counts: &[usize], column_counts: &[usize]) -> [JaggedVal; 8] {
    use p3_field::PrimeCharacteristicRing;
    use p3_symmetric::CryptographicHasher;
    let perm: crate::kb31_poseidon2::InnerPerm = zkm_primitives::poseidon2_init();
    let hasher = crate::kb31_poseidon2::InnerHash::new(perm);
    let len = column_counts.len();
    let iter = core::iter::once(JaggedVal::from_canonical_usize(len))
        .chain(row_counts.iter().map(|&c| JaggedVal::from_canonical_usize(c)))
        .chain(column_counts.iter().map(|&c| JaggedVal::from_canonical_usize(c)));
    hasher.hash_iter(iter)
}

/// Fold the geometry hash into the raw WHIR root: `compress([raw, hash])`.
/// Uses `InnerCompress` (the SAME compressor `SC::compress` resolves to
/// in-circuit).  Returns the MODIFIED 8-felt digest that the Fiat-Shamir
/// transcript observes as `main_commitment`.
pub fn jagged_hash_bind_modified(
    raw_root: [JaggedVal; 8],
    row_counts: &[usize],
    column_counts: &[usize],
) -> [JaggedVal; 8] {
    use p3_symmetric::PseudoCompressionFunction;
    let perm: crate::kb31_poseidon2::InnerPerm = zkm_primitives::poseidon2_init();
    let compressor = crate::kb31_poseidon2::InnerCompress::new(perm);
    let hash = jagged_geometry_hash(row_counts, column_counts);
    compressor.compress([raw_root, hash])
}

/// Convenience: compute the MODIFIED digest directly from the raw commit +
/// packing — the host emit-site one-liner.
pub fn jagged_hash_bind_from_packing(
    raw_root: [JaggedVal; 8],
    packing: &jagged::PackingMeta,
) -> [JaggedVal; 8] {
    let (row_counts, column_counts) = jagged_counts_from_packing(packing);
    jagged_hash_bind_modified(raw_root, &row_counts, &column_counts)
}

/// Derive the per-chip `(row_counts, column_counts)` from a full
/// [`crate::jagged::JaggedPacking`] (the form the host commit prover holds in
/// `PrecomputedJaggedCommit.packing`).  Uses the OFFSETS-based derivation
/// (NOT `chip_infos[i].row_count`) so it is byte-identical to the recursion
/// lift's `packing_row_counts` (`shard_level_witness.rs`) and to
/// [`jagged_counts_from_packing`]: a `column_count == 0` chip contributes
/// height `0` regardless of its raw trace height.
#[must_use]
pub fn jagged_counts_from_jagged_packing(
    packing: &crate::jagged::JaggedPacking<JaggedVal>,
) -> (Vec<usize>, Vec<usize>) {
    let column_counts: Vec<usize> = packing.chip_infos.iter().map(|ci| ci.column_count).collect();
    let offsets = &packing.offsets;
    let total_values = packing.total_values;
    let mut row_counts: Vec<usize> = Vec::with_capacity(column_counts.len());
    let mut col_idx = 0usize;
    for &cc in column_counts.iter() {
        if cc == 0 {
            row_counts.push(0);
            continue;
        }
        let h = if col_idx + 1 < offsets.len() {
            offsets[col_idx + 1].saturating_sub(offsets[col_idx])
        } else if col_idx < offsets.len() {
            total_values.saturating_sub(offsets[col_idx])
        } else {
            0
        };
        row_counts.push(h);
        col_idx += cc;
    }
    (row_counts, column_counts)
}

/// Host emit-site one-liner: the MODIFIED digest from the raw root + the
/// full `JaggedPacking` the commit prover holds.  This is the value the
/// Fiat-Shamir transcript observes as `main_commitment`.
pub fn jagged_hash_bind_from_jagged_packing(
    raw_root: [JaggedVal; 8],
    packing: &crate::jagged::JaggedPacking<JaggedVal>,
) -> [JaggedVal; 8] {
    let (row_counts, column_counts) = jagged_counts_from_jagged_packing(packing);
    jagged_hash_bind_modified(raw_root, &row_counts, &column_counts)
}

/// Host-side mirror of the in-circuit re-bind: recompute
/// `compress([raw, hash(counts)])` and check it equals the observed
/// `modified` digest.  Used by the host round-trip test to LOCK the
/// convention the circuit consumes.
#[must_use]
pub fn jagged_hash_bind_verify(
    raw_root: [JaggedVal; 8],
    modified: [JaggedVal; 8],
    packing: &jagged::PackingMeta,
) -> bool {
    let recomputed = jagged_hash_bind_from_packing(raw_root, packing);
    recomputed == modified
}

// GPU jagged-reduction sumcheck dispatch hook.
//
// Mirrors the host `crate::jagged_sumcheck::prove_jagged_reduction_owned`
// signature one-for-one — same inputs (owned `dense_q`, packing,
// `r_row_per_chip`, `y_per_chip`, challenger), same output
// (`JaggedReductionProof<InnerChallenge>`).  Wired from the reduction in
// `prove_jagged_linear_core` when the GPU jagged-reduction hook is registered
// (GPU prover only).

/// Borrowed-cells view of an EF row-GKR layer suitable for the GPU
/// init hook.  The four sub-MLEs are passed by slice so the upload
/// stays zero-copy on the host side; the GPU side is responsible for
/// the memcpy / pin + dma into device memory.
///
/// Lifetime borrows from the `LogUpGkrCpuLayer<JaggedChallenge, JaggedChallenge>`
/// the dispatch site holds across the call.
pub struct HostLayerView<'a> {
    pub numerator_0: &'a [crate::shard_level::row_gkr::layer::RowMajorTable<JaggedChallenge>],
    pub denominator_0: &'a [crate::shard_level::row_gkr::layer::RowMajorTable<JaggedChallenge>],
    pub numerator_1: &'a [crate::shard_level::row_gkr::layer::RowMajorTable<JaggedChallenge>],
    pub denominator_1: &'a [crate::shard_level::row_gkr::layer::RowMajorTable<JaggedChallenge>],
    pub num_row_variables: usize,
    pub num_interaction_variables: usize,
}

/// Process-wide monotonic counter for GKR-circuit IDs.  Each
/// `build_gkr_circuit` call that takes the device path allocates a
/// fresh ID via [`allocate_gpu_layer_circuit_id`] and threads it
/// through every device-layer init / transition / pull hook
/// invocation.  The GPU side keys its registry by
/// `(device_id, circuit_id)` so concurrent shards on the same GPU are
/// fully isolated.
// Backing storage uses AtomicUsize, not AtomicU64, so the file
// compiles on the zkvm-elf target (mipsel — no
// `target_has_atomic="64"`).  The GPU registry never executes on the
// zkvm-elf binary, but the symbol still has to type-check in that
// build because `row_gkr/build.rs` imports the helper unconditionally.
// Public API (`u64`) is preserved via cast.  On host (64-bit)
// `usize == u64`; on the 32-bit zkvm-elf the upper bits are always
// zero and circuit IDs grow well within `u32::MAX`.
static NEXT_GPU_LAYER_CIRCUIT_ID: std::sync::atomic::AtomicUsize =
    std::sync::atomic::AtomicUsize::new(1);

/// Allocate a fresh process-unique GKR-circuit ID for use with the
/// GPU layer-state hooks.  Must be called once per
/// `build_gkr_circuit` device-path invocation; the returned ID is
/// passed verbatim to every init/transition/pull hook for that
/// circuit.
///
/// IDs start at 1 (0 reserved as a sentinel) and increment
/// monotonically.  Wraparound is not handled — at u64 capacity that
/// would require ~10^9 circuits/sec for centuries, which is well
/// outside the threat model.
#[must_use]
pub fn allocate_gpu_layer_circuit_id() -> u64 {
    NEXT_GPU_LAYER_CIRCUIT_ID.fetch_add(1, std::sync::atomic::Ordering::Relaxed) as u64
}

// Jagged-sumcheck integration
//
// The dense polynomial is still materialized for the sumcheck reduction (the
// memory win is in the commit phase: WHIR streams stripes through
// dft_batch instead of blowing up the whole dense vector at once).
//
// Built on `jagged.rs` (data structures) and `jagged_sumcheck.rs`
// (PCS-agnostic reduction math).

pub mod jagged {
    use alloc::vec::Vec;

    use p3_challenger::{CanObserve, FieldChallenger};
    use p3_field::PrimeCharacteristicRing;
    use p3_matrix::dense::RowMajorMatrix;

    use super::{
        jagged_mmcs, JaggedChallenger, JaggedDft, JaggedMmcs, JaggedVal,
        DEFAULT_LOG_STACKING_HEIGHT,
    };
    use crate::jagged::{JaggedChipInfo, JaggedPacking};
    use crate::jagged_sumcheck::JaggedReductionProof;
    use crate::kb31_poseidon2::{InnerChallenge, InnerVal};

    /// A named per-chip trace in the form the jagged commit and open consume.
    /// Padding is virtual, so cloning one is an `Arc` bump rather than a
    /// matrix copy, and the Val<->InnerVal relabel stays a zero-copy slice
    /// reinterpret under the caller's TypeId gate.
    ///
    /// Device-resident chips carry a width-0 entry; the host fallback
    /// `rematerialize_chip_traces_via_provider` produces owned side-storage
    /// the caller re-wraps.
    pub type ChipTraceView = (alloc::string::String, crate::multilinear::PaddedMle<InnerVal>);

    /// Wire-format jagged metadata: the per-bundle quantities the verifier needs
    /// to reconstruct the same `JaggedPacking` from chip_infos it receives
    /// separately.
    ///
    /// It carries no dense cells: the dense vector exists only transiently, as
    /// `dense_q` inside the reduction.
    ///
    /// `column_counts`: the column count of every entry in the CONCATENATED
    /// column space, in that order -- the shard's real chips AND the synthetic
    /// `<stacking-pad:N>` entries the round flattening inserts, each of width 1.
    /// It is read off the flattened `chip_infos`, not from
    /// `compute_jagged_metadata`. The verifier reads it instead of
    /// `BaseAir::width(chip)` so the prover can send `trace.width` (the
    /// truly-populated columns) with no `chip.width()` pad.
    /// Empty on the wire: the caller falls back to the chip widths.
    #[derive(Clone, serde::Serialize, serde::Deserialize)]
    pub struct PackingMeta {
        pub offsets: Vec<usize>,
        pub total_values: usize,
        pub log_dense_size: usize,
        #[serde(default)]
        pub column_counts: Vec<usize>,
        /// Per-ROUND `(row_count, column_count)` for the REAL chips of each
        /// committed round, in round order.
        ///
        /// The fields above flatten every round into ONE column space, and that
        /// space also carries the stacking padding between rounds, so a round's
        /// geometry cannot be recovered from them by position.  Each consumer
        /// that speaks about a single round — the hash-bind (which binds the
        /// MAIN round to `main_commitment`) and the preprocessed-round check
        /// (which binds round 0 to `vk.commit`) — reads it from here instead.
        ///
        /// Empty on a single-round bundle (`serde(default)`).
        #[serde(default)]
        pub round_counts: Vec<Vec<(usize, usize)>>,
        /// Each round's stacking-padding column heights, in round order — the gap
        /// between the round's real cells and the area the stacked commitment
        /// covers, split into columns no taller than the row cube (a taller column
        /// has no eq table to be weighed against).
        ///
        /// How the split is made depends on the round's AREA PIN:
        ///
        /// * pinned (the compress machine) → `AreaPin::split_padding(gap, k, cube)`
        ///   gives exactly `k` columns whatever the gap is, which is what keeps the
        ///   column COUNT — and so the program verifying the round — independent of
        ///   the node's row counts;
        /// * unpinned (the core machine) → `jagged::unpinned_pad_columns` gives
        ///   the count the widest gap of the round's committed-block bucket
        ///   needs, at least one, so the count is a function of the bucket and
        ///   the normalize program verifying the round is one per
        ///   `(chip set, bucket)`.
        ///
        /// So the area of a round is `committed_dense_len(total_values)` — a
        /// round that fills its bucket exactly gets zero-height columns — but
        /// the column COUNT cannot be recovered from `round_counts`.
        ///
        /// The recursion lift closes its column space from this, so it has to be
        /// the prover's own value. The circuit calls the same data
        /// `padding_row_heights` and reads only its length, as a column count.
        ///
        /// Empty on a bundle with no padding columns (`serde(default)`).
        #[serde(default)]
        pub padding_heights: Vec<Vec<usize>>,
    }

    // WHIR-over-BN254: generic over the Mmcs so the wrap (OuterSC)
    // bundle holds the BN254 commitment + proof; inner alias below keeps every
    // caller + the rmp wire-format unchanged. serde(bound) mirrors the
    // JaggedCommitGeneric pattern (commitment + proof must serde).
    #[derive(Clone, serde::Serialize, serde::Deserialize)]
    #[serde(bound(
        serialize = "<MT as p3_commit::Mmcs<JaggedVal>>::Commitment: serde::Serialize, <MT as p3_commit::Mmcs<JaggedVal>>::Proof: serde::Serialize",
        deserialize = "<MT as p3_commit::Mmcs<JaggedVal>>::Commitment: serde::Deserialize<'de>, <MT as p3_commit::Mmcs<JaggedVal>>::Proof: serde::Deserialize<'de>"
    ))]
    pub struct JaggedPcsProofGeneric<MT: p3_commit::Mmcs<JaggedVal>> {
        /// The jagged-sumcheck reduction proof.
        pub reduction: JaggedReductionProof<InnerChallenge>,
        /// The WHIR opening of the dense polynomial.
        pub whir_proof: crate::whir::stacked::StackedWhirProof<InnerVal, InnerChallenge, MT>,
        /// Per-chip per-column row-MLE values, in name-sorted chip order.
        pub y_per_chip: Vec<Vec<InnerChallenge>>,
        /// The WHIR commit.
        pub commit: crate::jagged_pcs::JaggedCommitGeneric<MT>,
        /// Packing metadata (offsets / prefix-sums).
        pub packing: PackingMeta,
        /// The jagged-eval sub-protocol proof.
        ///
        /// `serde(default)` so existing wire-format bundles deserialize.
        #[serde(default = "crate::jagged_eval_sumcheck::JaggedSumcheckEvalProof::dummy")]
        pub jagged_eval: crate::jagged_eval_sumcheck::JaggedSumcheckEvalProof<InnerChallenge>,

        /// The RAW WHIR roots of the opening rounds BEFORE the last, in
        /// round order.
        ///
        /// A round's commitment as the VERIFYING KEY holds it is the HASH-BOUND
        /// digest `compress([raw, hash(geometry)])`, but the WHIR open
        /// Merkle-verifies its leaves against the RAW root.  So the proof
        /// carries the raw root and the verifier re-derives the bound form to
        /// check it against the key — which is what pins that round's
        /// geometry.  Empty on a single-round proof.
        #[serde(default)]
        pub preceding_commits: Vec<<MT as p3_commit::Mmcs<JaggedVal>>::Commitment>,
    }

    /// Concrete inner (Poseidon2-KoalaBear) bundle alias -- the type every
    /// current caller + wire-format uses.
    pub type JaggedPcsProof = JaggedPcsProofGeneric<JaggedMmcs>;

    impl<MT: p3_commit::Mmcs<JaggedVal>> JaggedPcsProofGeneric<MT>
    where
        <MT as p3_commit::Mmcs<JaggedVal>>::Commitment:
            serde::Serialize + for<'d> serde::Deserialize<'d>,
        <MT as p3_commit::Mmcs<JaggedVal>>::Proof:
            serde::Serialize + for<'d> serde::Deserialize<'d>,
    {
        /// Wire-format bytes (rmp-serde — matches the existing
        /// jagged-PCS bundle's serializer choice).
        pub fn to_bytes(&self) -> Vec<u8> {
            rmp_serde::to_vec(self).expect("JaggedPcsProof serializes")
        }

        /// Decode a bundle. STRUCTURAL only — this says the bytes parse, not
        /// that the protocol would accept them.
        ///
        /// The recursion lift decodes through here as well as the verifier,
        /// and it consumes a proof that has already been verified upstream.
        /// A protocol-profile rejection in this constructor therefore does not
        /// reject anything: the lift reads `None` as "malformed or empty" and
        /// silently builds an all-zero placeholder instead. Verification-time
        /// policy belongs to [`Self::from_bytes_for_verification`], which is
        /// what the untrusted-input path calls.
        pub fn from_bytes(bytes: &[u8]) -> Option<Self> {
            rmp_serde::from_slice(bytes).ok()
        }

        /// Decode bytes arriving from an untrusted source, rejecting a bundle
        /// that cannot be one of this protocol.
        ///
        /// The stacking height is a protocol constant, not a proof field, and
        /// it feeds shift arithmetic (`area >> h`, `1 << (h + batch_dim)`) the
        /// moment any geometry is derived. Checking it at each use leaves the
        /// window between decode and use open for every future consumer;
        /// checking it here means a bundle the verifier holds already has a
        /// representable height.
        ///
        /// The per-use guards stay: `EvaluationProof::Bundle` carries an
        /// already-structured bundle that never passes through this function.
        pub fn from_bytes_for_verification(bytes: &[u8]) -> Option<Self> {
            let bundle = Self::from_bytes(bytes)?;
            if bundle.commit.log_stacking_height != DEFAULT_LOG_STACKING_HEIGHT {
                tracing::debug!(
                    "jagged bundle decode: log_stacking_height {} is not the protocol's {}",
                    bundle.commit.log_stacking_height,
                    DEFAULT_LOG_STACKING_HEIGHT,
                );
                return None;
            }
            Some(bundle)
        }
    }

    /// Pre-computed jagged-PCS commit bundle for the
    /// single-main-commit flow.  Produced by
    /// [`crate::config::WhirRing::commit_multilinears`] before the shard-level
    /// Phase 1 prologue, then consumed as a [`JaggedOpenRound`] by
    /// [`prove_jagged_rounds`] in Phase 4.
    ///
    /// The 8-felt digest of `commit.original_commitment` (via
    /// [`crate::jagged_pcs::whir_commit_digest`]) is the
    /// `main_commitment` that the prologue + verifier observe.
    pub struct PrecomputedJaggedCommitGeneric<MT: p3_commit::Mmcs<JaggedVal>> {
        pub packing: crate::jagged::JaggedPacking<InnerVal>,
        pub commit: crate::jagged_pcs::JaggedCommitGeneric<MT>,
        pub prover_data: crate::jagged_pcs::JaggedProverData,
        /// The WHIR-committed data the open runs over; `prover_data` carries
        /// the SAME width-1 polynomials as `interleaved_mles` (the reduction
        /// reads them).
        pub whir_data: crate::whir::jagged::JaggedWhirProverDataGeneric<MT>,
        /// `Some(k)` when this round was committed under an
        /// [`crate::jagged::AreaPin`]: its stacking gap is laid out as exactly
        /// `k` padding columns (`prove_jagged_rounds_generic`), so the
        /// column count the recursion program reads is a property of the
        /// machine, not of the node's row counts.  `None` = natural layout.
        pub fixed_pad_columns: Option<usize>,
    }
    /// Concrete inner alias (MT = JaggedMmcs).
    pub type PrecomputedJaggedCommit = PrecomputedJaggedCommitGeneric<JaggedMmcs>;

    // Single shard-wide commit buffer — GPU precompute-commit hook.
    //
    // Device-side build of the precompute commit: resident chips are
    // packed D2D from the per-shard provider, host chips H2D once, the
    // stripes/encode/Merkle all run on device, and the dense buffer is
    // retained device-side (registered handle) for the step-4 jagged
    // reduction.  Output MUST be byte-identical to the host precompute
    // (commit digest, prover_data shapes, interleaved MLE bytes) — the
    // commit is transcript-critical.

    // The device commit is built by the device prover's own `commit()`; its
    // recursion-AREA-PIN + provider-read rev(zeta) semantics match this host
    // path byte-identically.

    // The generic WHIR precompute body now lives as the DEFAULT
    // `WhirRing::commit_multilinears` trait method (no free-fn
    // indirection); each ring commits with its own `whir_mmcs()` /
    // `whir_config()`.

    /// One commitment ROUND's inputs to the jagged open.
    ///
    /// The per-round prover data and evaluation claims are collapsed into one
    /// record (rather than parallel per-round collections), so a round's
    /// commit can never be paired with another round's claims.
    ///
    /// `precomputed` is BORROWED: the preprocessed round opens the proving
    /// key's commit, built once by `setup` and shared by every shard.
    pub struct JaggedOpenRound<'a, MT: p3_commit::Mmcs<JaggedVal>> {
        pub chip_traces: &'a [ChipTraceView],
        pub r_row_per_chip: &'a [Vec<InnerChallenge>],
        /// This round's per-chip column claims.
        pub claims: Vec<Vec<InnerChallenge>>,
        pub precomputed: &'a PrecomputedJaggedCommitGeneric<MT>,
    }

    /// `ChipTraceView`s over a re-materialized trace set
    /// (`rematerialize_chip_traces_via_provider`), borrowed: each chip's
    /// cells are copied once into their `Arc<Mle>`, so `owned` stays usable.
    /// A caller done with its traces takes [`views_over_traces`] instead and
    /// pays no copy; the in-tree callers are the preprocessed-round commits of
    /// both rings (`inner_prep_precompute`, `outer_prep_precompute`), which
    /// borrow because the configuration trait hands them a slice.
    pub fn views_over_owned(
        owned: &[(alloc::string::String, RowMajorMatrix<InnerVal>)],
    ) -> alloc::vec::Vec<ChipTraceView> {
        views_over_traces(owned.to_vec())
    }

    /// [`views_over_owned`] consuming its traces: each chip's name and cells
    /// move into their `Arc<Mle>`, padded to `ceil_log2(h_c)` variables, with
    /// no copy of the trace.
    pub fn views_over_traces(
        owned: alloc::vec::Vec<(alloc::string::String, RowMajorMatrix<InnerVal>)>,
    ) -> alloc::vec::Vec<ChipTraceView> {
        owned
            .into_iter()
            .map(|(name, m)| {
                let h = m.values.len().checked_div(m.width).unwrap_or(0);
                let log_h = if h <= 1 { 0 } else { h.next_power_of_two().ilog2() };
                let mle = alloc::sync::Arc::new(crate::whir::mle::Mle::from_row_major(m));
                (name, crate::multilinear::PaddedMle::padded_with_zeros(mle, log_h))
            })
            .collect()
    }

    /// **Shared linear core** — the path-INDEPENDENT challenger sequence at
    /// the core of every jagged prove, under either inner PCS: sample `z_col`
    /// at the verifier-matching transcript position → jagged-sumcheck
    /// reduction → jagged-eval sub-protocol → point-extension
    /// `log_dense → log2(area)` via extra Fiat-Shamir coords → open.
    ///
    /// The `reduce` and `open` closures are the ONLY per-path variation
    /// (host-owned vs device-hook reduction; concrete vs BN254 open; the
    /// pre-reduce / pre-open device-memory frees) and NEITHER may run any
    /// challenger op outside its documented reduction/open — so every caller
    /// (single-group concrete, per-group multi-group, BN254 generic) lands its
    /// `z_col` / reduction / jagged-eval / point-extend / open challenger ops
    /// in the IDENTICAL order.  This is the de-dup that stops `z_col`'s
    /// transcript position from being path-dependent.
    #[allow(clippy::type_complexity)]
    pub fn prove_jagged_linear_core<Ch, P>(
        offsets: &[usize],
        z_row: &[InnerChallenge],
        area: usize,
        challenger: &mut Ch,
        reduce: impl FnOnce(&[InnerChallenge], &mut Ch) -> JaggedReductionProof<InnerChallenge>,
        open: impl FnOnce(Vec<InnerChallenge>, &mut Ch) -> P,
    ) -> (
        JaggedReductionProof<InnerChallenge>,
        crate::jagged_eval_sumcheck::JaggedSumcheckEvalProof<InnerChallenge>,
        P,
    )
    where
        Ch: FieldChallenger<InnerVal> + 'static,
    {
        let num_cols = offsets.len().saturating_sub(1);
        let num_col_vars = num_cols.next_power_of_two().trailing_zeros() as usize;
        let z_col: Vec<InnerChallenge> =
            (0..num_col_vars).map(|_| challenger.sample_algebra_element()).collect();

        let reduction = reduce(&z_col, challenger);

        let z_trace_be: Vec<InnerChallenge> = reduction.eval_point.iter().rev().copied().collect();
        let jagged_eval = crate::jagged_eval_sumcheck::prove_jagged_evaluation(
            offsets,
            z_row,
            &z_col,
            &z_trace_be,
            challenger,
        );

        assert!(
            area.is_power_of_two(),
            "prove_jagged_linear_core: area {area} is not a power of two",
        );

        let target_dim = area.trailing_zeros() as usize;
        let mut extended_eval_point = reduction.eval_point.clone();
        while extended_eval_point.len() < target_dim {
            let r: InnerChallenge = challenger.sample_algebra_element();
            extended_eval_point.push(r);
        }
        let proof = open(extended_eval_point, challenger);

        (reduction, jagged_eval, proof)
    }

    /// Open every round's WHIR data at one point under the WHIR schedule of
    /// `profile`: ONE batched opening across all rounds.
    ///
    /// `zk`: on the zk configuration, the shard's claims on the mask region and the
    /// jagged reduction's mask claim ([`crate::whir::zk`]); the other
    /// profiles ignore it.
    pub fn open_whir_rounds<Challenger, MT, D>(
        rounds: &[JaggedOpenRound<'_, MT>],
        point: Vec<InnerChallenge>,
        zk: Option<(
            &[crate::zk_mask::ZkCellClaim<InnerChallenge>],
            crate::zk_mask::JaggedMaskClaim<InnerChallenge>,
        )>,
        challenger: &mut Challenger,
        mmcs: MT,
        dft: alloc::sync::Arc<D>,
        profile: crate::whir::jagged::WhirProfile,
    ) -> crate::whir::stacked::StackedWhirProof<InnerVal, InnerChallenge, MT>
    where
        MT: p3_commit::Mmcs<
                JaggedVal,
                Commitment: Clone,
                ProverData<p3_matrix::dense::RowMajorMatrix<JaggedVal>>: 'static,
            > + Clone,
        D: p3_dft::TwoAdicSubgroupDft<JaggedVal> + Send + Sync,
        Challenger: p3_challenger::FieldChallenger<JaggedVal>
            + p3_challenger::GrindingChallenger<Witness = JaggedVal>
            + Clone
            + Sync
            + p3_challenger::CanObserve<<MT as p3_commit::Mmcs<JaggedVal>>::Commitment>
            + 'static,
    {
        let _open_span = tracing::info_span!("jagged_whir_open").entered();
        let wdatas: Vec<&crate::whir::jagged::JaggedWhirProverDataGeneric<MT>> =
            rounds.iter().map(|r| &r.precomputed.whir_data).collect();
        let lsh = wdatas[0].log_stacking_height as usize;
        assert!(
            wdatas.iter().all(|w| w.log_stacking_height as usize == lsh),
            "jagged-WHIR open: rounds disagree on log_stacking_height",
        );
        let cfg = crate::whir::jagged::whir_config_for_profile(profile, lsh);
        let ef_dft = alloc::sync::Arc::new(p3_dft::Radix2DitParallel::<InnerChallenge>::default());
        match profile {
            #[cfg(feature = "zk")]
            crate::whir::jagged::WhirProfile::ZkCompress => {
                crate::whir::zk::open_zk_whir_rounds::<Challenger, MT, D, _>(
                    &wdatas, point, zk, challenger, mmcs, dft, ef_dft, cfg,
                )
            }
            _ => {
                let _ = zk;
                crate::whir::jagged::open_jagged_whir_rounds_generic::<Challenger, MT, D, _>(
                    &wdatas, point, challenger, mmcs, dft, ef_dft, cfg,
                )
            }
        }
    }

    /// The INNER ring's multi-round prove — the ring's own Mmcs and DFT,
    /// forwarded to the generic body below.
    pub fn prove_jagged_rounds(
        rounds: &[JaggedOpenRound<'_, JaggedMmcs>],
        z_row: &[InnerChallenge],
        challenger: &mut JaggedChallenger,
    ) -> JaggedPcsProof {
        prove_jagged_rounds_with_profile(
            rounds,
            z_row,
            challenger,
            crate::whir::jagged::WhirProfile::Core,
        )
    }

    /// [`prove_jagged_rounds`] under the WHIR schedule of `profile`.
    pub fn prove_jagged_rounds_with_profile(
        rounds: &[JaggedOpenRound<'_, JaggedMmcs>],
        z_row: &[InnerChallenge],
        challenger: &mut JaggedChallenger,
        profile: crate::whir::jagged::WhirProfile,
    ) -> JaggedPcsProof {
        prove_jagged_rounds_with_profile_zk(rounds, z_row, challenger, profile, &[])
    }

    /// [`prove_jagged_rounds_with_profile`] with the shard's claims on the
    /// zk mask region, which the zk configuration's opening binds
    /// ([`crate::whir::zk`]); empty on every other configuration.
    pub fn prove_jagged_rounds_with_profile_zk(
        rounds: &[JaggedOpenRound<'_, JaggedMmcs>],
        z_row: &[InnerChallenge],
        challenger: &mut JaggedChallenger,
        profile: crate::whir::jagged::WhirProfile,
        zk_claims: &[crate::zk_mask::ZkCellClaim<InnerChallenge>],
    ) -> JaggedPcsProof {
        let mmcs = jagged_mmcs();
        let dft = alloc::sync::Arc::new(JaggedDft::default());
        prove_jagged_rounds_generic_zk::<JaggedChallenger, JaggedMmcs, JaggedDft>(
            rounds, z_row, challenger, mmcs, dft, profile, zk_claims,
        )
    }

    /// Checks every precondition of a multi-round jagged open before the
    /// transcript is touched, and returns the common `log_stacking_height`.
    ///
    /// Each entry is one round `(precomputed, claims, r_row_per_chip)`, where
    /// `r_row_per_chip` is `None` for a prover that takes every chip's row
    /// point from `z_row` rather than per round, as the BN254 wrap does.  With
    /// `ℓ` the stacking height, `A_r` round `r`'s committed area, `n_r` its
    /// packed cells and `c_i`, `h_i` chip `i`'s column and row counts:
    ///
    /// * the commit, the prover data and (when present) the WHIR data agree on
    ///   `A_r` and `ℓ`, and every round has the same `ℓ`;
    /// * `|claims| = |chips|` (and `|r_row_per_chip| = |chips|` when given),
    ///   `|claims_i| = c_i`, and
    ///   `h_i ≤ 2^{|z_row|}`;
    /// * `0 < A_r`, `2^ℓ | A_r` and `n_r ≤ A_r`;
    /// * `2^{ℓ + ⌈log₂(Σ_r A_r / 2^ℓ)⌉} = next_pow2(Σ_r A_r)`.
    ///
    /// [`prove_jagged_rounds_generic`] runs these checks first; a device
    /// prover that builds the same instance calls this first.
    ///
    /// # Panics
    /// When any of the above fails.
    #[allow(clippy::type_complexity)]
    pub fn validate_jagged_rounds<MT, C>(
        rounds: &[(&PrecomputedJaggedCommitGeneric<MT>, &[Vec<C>], Option<&[Vec<C>]>)],
        z_row_len: usize,
    ) -> usize
    where
        MT: p3_commit::Mmcs<JaggedVal>,
    {
        assert!(!rounds.is_empty(), "prove_jagged_rounds: no rounds");
        let row_cube = 1usize << z_row_len;
        for (ri, (pre, claims, r_row)) in rounds.iter().enumerate() {
            let pd = &pre.prover_data;
            let c = &pre.commit;
            assert_eq!(
                c.area, pd.area,
                "prove_jagged_rounds: round {ri} commit area {} != prover-data area {}",
                c.area, pd.area,
            );
            assert_eq!(
                c.log_stacking_height, pd.log_stacking_height,
                "prove_jagged_rounds: round {ri} commit log_stacking_height {} != prover-data {}",
                c.log_stacking_height, pd.log_stacking_height,
            );
            let wd = &pre.whir_data;
            assert_eq!(
                wd.area, pd.area,
                "prove_jagged_rounds: round {ri} WHIR area {} != prover-data area {}",
                wd.area, pd.area,
            );
            assert_eq!(
                wd.log_stacking_height, pd.log_stacking_height,
                "prove_jagged_rounds: round {ri} WHIR log_stacking_height {} != \
                 prover-data {}",
                wd.log_stacking_height, pd.log_stacking_height,
            );
            let pk = &pre.packing;
            assert_eq!(
                claims.len(),
                pk.chip_infos.len(),
                "prove_jagged_rounds: round {ri} has {} claim groups for {} chips",
                claims.len(),
                pk.chip_infos.len(),
            );
            if let Some(r_row) = r_row {
                assert_eq!(
                    r_row.len(),
                    pk.chip_infos.len(),
                    "prove_jagged_rounds: round {ri} has {} row points for {} chips",
                    r_row.len(),
                    pk.chip_infos.len(),
                );
            }
            for (ci, (claim, info)) in claims.iter().zip(pk.chip_infos.iter()).enumerate() {
                assert!(
                    info.row_count <= row_cube,
                    "prove_jagged_rounds: round {ri} chip {ci} ({}) has {} rows, above \
                     the row cube 2^{z_row_len} the shared eval point spans",
                    info.name,
                    info.row_count,
                );
                assert_eq!(
                    claim.len(),
                    info.column_count,
                    "prove_jagged_rounds: round {ri} chip {ci} ({}) has {} claims for \
                     {} columns",
                    info.name,
                    claim.len(),
                    info.column_count,
                );
            }
            assert!(
                pd.area >= pk.total_values,
                "prove_jagged_rounds: round {ri} committed area {} is below its \
                 packing's {} real cells -- commitment and packing metadata disagree",
                pd.area,
                pk.total_values,
            );
        }

        let log_stacking_height = rounds[0].0.prover_data.log_stacking_height as usize;
        assert!(
            rounds
                .iter()
                .all(|(pre, _, _)| pre.prover_data.log_stacking_height as usize
                    == log_stacking_height),
            "prove_jagged_rounds: rounds disagree on log_stacking_height {:?}; the \
             batched open indexes every round's stripes with round 0's height",
            rounds
                .iter()
                .map(|(pre, _, _)| pre.prover_data.log_stacking_height)
                .collect::<alloc::vec::Vec<_>>(),
        );
        let stripe = 1usize << log_stacking_height;
        for (ri, (pre, _, _)) in rounds.iter().enumerate() {
            let area = pre.prover_data.area;
            assert!(area > 0, "prove_jagged_rounds: round {ri} committed area is zero");
            assert_eq!(
                area % stripe,
                0,
                "prove_jagged_rounds: round {ri} area {area} is not a whole number of \
                 2^{log_stacking_height} stripes",
            );
        }
        let total_stripes: usize =
            rounds.iter().map(|(pre, _, _)| pre.prover_data.area >> log_stacking_height).sum();
        let batch_dim = total_stripes.max(1).next_power_of_two().trailing_zeros() as usize;
        let effective_area = 1usize << (log_stacking_height + batch_dim);
        let sum_areas: usize = rounds.iter().map(|(pre, _, _)| pre.prover_data.area).sum();
        assert_eq!(
            effective_area,
            sum_areas.next_power_of_two(),
            "prove_jagged_rounds: opening area {effective_area} != \
             next_power_of_two(sum of round areas {sum_areas})",
        );
        log_stacking_height
    }

    /// Ring-generic body.  The INNER (Poseidon2-KoalaBear) ring reaches it
    /// through [`prove_jagged_rounds`]; the BN254 wrap ring names its
    /// own commitment family, which is what lets the terminal stage open a
    /// preprocessed round like every other stage.
    #[allow(clippy::type_complexity)]
    pub fn prove_jagged_rounds_generic<Challenger, MT, D>(
        rounds: &[JaggedOpenRound<'_, MT>],
        z_row: &[InnerChallenge],
        challenger: &mut Challenger,
        mmcs: MT,
        dft: alloc::sync::Arc<D>,
        profile: crate::whir::jagged::WhirProfile,
    ) -> JaggedPcsProofGeneric<MT>
    where
        MT: p3_commit::Mmcs<
                JaggedVal,
                Commitment: Clone,
                ProverData<p3_matrix::dense::RowMajorMatrix<JaggedVal>>: 'static,
            > + Clone,
        D: p3_dft::TwoAdicSubgroupDft<JaggedVal> + Send + Sync,
        Challenger: p3_challenger::FieldChallenger<JaggedVal>
            + p3_challenger::GrindingChallenger<Witness = JaggedVal>
            + Clone
            + Sync
            + p3_challenger::CanObserve<<MT as p3_commit::Mmcs<JaggedVal>>::Commitment>
            + 'static,
    {
        prove_jagged_rounds_generic_zk(rounds, z_row, challenger, mmcs, dft, profile, &[])
    }

    /// [`prove_jagged_rounds_generic`] with the shard's claims on the zk
    /// mask region ([`crate::whir::zk`]), empty on every configuration but the zk one.
    #[allow(clippy::type_complexity, clippy::too_many_arguments)]
    pub fn prove_jagged_rounds_generic_zk<Challenger, MT, D>(
        rounds: &[JaggedOpenRound<'_, MT>],
        z_row: &[InnerChallenge],
        challenger: &mut Challenger,
        mmcs: MT,
        dft: alloc::sync::Arc<D>,
        profile: crate::whir::jagged::WhirProfile,
        zk_claims: &[crate::zk_mask::ZkCellClaim<InnerChallenge>],
    ) -> JaggedPcsProofGeneric<MT>
    where
        MT: p3_commit::Mmcs<
                JaggedVal,
                Commitment: Clone,
                ProverData<p3_matrix::dense::RowMajorMatrix<JaggedVal>>: 'static,
            > + Clone,
        D: p3_dft::TwoAdicSubgroupDft<JaggedVal> + Send + Sync,
        Challenger: p3_challenger::FieldChallenger<JaggedVal>
            + p3_challenger::GrindingChallenger<Witness = JaggedVal>
            + Clone
            + Sync
            + p3_challenger::CanObserve<<MT as p3_commit::Mmcs<JaggedVal>>::Commitment>
            + 'static,
    {
        assert!(
            zk_claims.is_empty() || profile.is_zk(),
            "claims on the zk mask region reach only the zk configuration's opening"
        );
        let jagged_mask_claim: core::cell::Cell<
            Option<crate::zk_mask::JaggedMaskClaim<InnerChallenge>>,
        > = core::cell::Cell::new(None);
        let log_stacking_height = validate_jagged_rounds(
            &rounds
                .iter()
                .map(|r| (r.precomputed, r.claims.as_slice(), Some(r.r_row_per_chip)))
                .collect::<Vec<_>>(),
            z_row.len(),
        );

        let mut chip_infos: Vec<crate::jagged::JaggedChipInfo> = Vec::new();
        let mut offsets: Vec<usize> = Vec::new();
        let mut round_padding_heights: Vec<Vec<usize>> = Vec::with_capacity(rounds.len());
        let mut y_per_chip: Vec<Vec<InnerChallenge>> = Vec::new();
        let mut r_row_per_chip: Vec<Vec<InnerChallenge>> = Vec::new();
        let mut base = 0usize;
        for r in rounds {
            let pk = &r.precomputed.packing;
            chip_infos.extend(pk.chip_infos.iter().cloned());
            let n_cols = pk.offsets.len().saturating_sub(1);
            offsets.extend(pk.offsets.iter().take(n_cols).map(|o| o + base));
            y_per_chip.extend(r.claims.iter().cloned());
            r_row_per_chip.extend(r.r_row_per_chip.iter().cloned());

            let area = r.precomputed.prover_data.area;
            {
                let cube = 1usize << z_row.len();
                let pad_heights: Vec<usize> = crate::jagged::round_padding_heights(
                    pk.total_values,
                    area,
                    r.precomputed.fixed_pad_columns,
                    profile.block_rounding(),
                    DEFAULT_LOG_STACKING_HEIGHT as usize,
                    cube,
                )
                .expect("a round's padding gap fits its padding columns");
                let mut pad_off = base + pk.total_values;
                let mut this_round_pads: Vec<usize> = Vec::new();
                for h in pad_heights {
                    this_round_pads.push(h);
                    offsets.push(pad_off);
                    chip_infos.push(crate::jagged::JaggedChipInfo {
                        name: alloc::format!("<stacking-pad:{}>", chip_infos.len()),
                        row_count: h,
                        column_count: 1,
                    });
                    y_per_chip.push(alloc::vec![InnerChallenge::ZERO]);
                    let log_h = h.max(1).next_power_of_two().trailing_zeros() as usize;
                    r_row_per_chip.push(z_row[z_row.len() - log_h..].to_vec());
                    pad_off += h;
                }
                round_padding_heights.push(this_round_pads);
            }
            base += area;
        }
        let total_values = base;
        offsets.push(total_values);
        let packing = crate::jagged::JaggedPacking::<InnerVal> {
            dense_values: Vec::new(),
            chip_infos: chip_infos.clone(),
            offsets: offsets.clone(),
            total_values,
            dense_len: total_values,
        };

        let reduce = |z_col: &[InnerChallenge],
                      challenger: &mut Challenger|
         -> crate::jagged_sumcheck::JaggedReductionProof<InnerChallenge> {
            let _red_span = tracing::info_span!("jagged_sumcheck_reduce").entered();
            let weights = crate::jagged_sumcheck::build_weight_table_from_z_col(
                &packing,
                &r_row_per_chip,
                z_col,
                z_row,
            );
            let log_dense_size = packing.log_dense_size();
            let mut dense_q: Vec<InnerVal> = Vec::with_capacity(1usize << log_dense_size);
            for r in rounds.iter() {
                let area = r.precomputed.prover_data.area;
                let round_dense = crate::whir::stripes::dense_from_interleaved_mles::<InnerVal>(
                    &r.precomputed.prover_data.interleaved_mles,
                    area,
                );
                dense_q.extend_from_slice(&round_dense[..area]);
            }
            dense_q.resize(1usize << log_dense_size, InnerVal::ZERO);
            let hp = crate::jagged_long::HadamardProduct {
                base: crate::jagged_long::LongMle::from_components(
                    alloc::vec![crate::whir::mle::Mle::from_values(dense_q)],
                    log_dense_size as u32,
                ),
                ext: crate::jagged_long::LongMle::from_components(
                    alloc::vec![crate::whir::mle::Mle::from_values(weights)],
                    log_dense_size as u32,
                ),
            };
            match profile {
                #[cfg(feature = "zk")]
                crate::whir::jagged::WhirProfile::ZkCompress => {
                    let rho: InnerChallenge = challenger.sample_algebra_element();
                    let jagged_mask = crate::whir::zk::jagged_mask(
                        &rounds.last().expect("a main round").precomputed.whir_data,
                    );
                    let reduction = crate::jagged_long::prove_jagged_reduction_hadamard_poly_masked(
                        hp,
                        challenger,
                        Some((&jagged_mask, rho)),
                    );
                    let z_star_rev: Vec<InnerChallenge> =
                        reduction.eval_point.iter().rev().copied().collect();
                    let weight = crate::jagged_branching_program::full_jagged_evaluation(
                        &offsets,
                        z_row,
                        z_col,
                        &z_star_rev,
                    );
                    jagged_mask_claim.set(Some(crate::zk_mask::JaggedMaskClaim {
                        rho,
                        weight,
                        scale: InnerChallenge::ONE,
                    }));
                    reduction
                }
                _ => crate::jagged_long::prove_jagged_reduction_hadamard_poly(hp, challenger),
            }
        };

        let open = |extended_eval_point: Vec<InnerChallenge>, challenger: &mut Challenger| {
            open_whir_rounds::<Challenger, MT, D>(
                rounds,
                extended_eval_point,
                jagged_mask_claim.get().map(|claim| (zk_claims, claim)),
                challenger,
                mmcs,
                dft,
                profile,
            )
        };

        let total_stripes: usize =
            rounds.iter().map(|r| r.precomputed.prover_data.area >> log_stacking_height).sum();
        let batch_dim = total_stripes.max(1).next_power_of_two().trailing_zeros() as usize;
        let effective_area = 1usize << (log_stacking_height + batch_dim);
        assert_eq!(
            packing.log_dense_size(),
            log_stacking_height + batch_dim,
            "prove_jagged_rounds: reduction hypercube 2^{} != opening area 2^{}",
            packing.log_dense_size(),
            log_stacking_height + batch_dim,
        );

        let (reduction, jagged_eval, dense_proof) =
            prove_jagged_linear_core(&offsets, z_row, effective_area, challenger, reduce, open);

        let main = rounds.last().expect("non-empty");
        let preceding_commits: Vec<_> = rounds[..rounds.len() - 1]
            .iter()
            .map(|r| r.precomputed.commit.original_commitment.clone())
            .collect();
        let packing_meta = PackingMeta {
            offsets,
            total_values,
            log_dense_size: packing.log_dense_size(),
            column_counts: chip_infos.iter().map(|ci| ci.column_count).collect(),
            round_counts: rounds
                .iter()
                .map(|r| {
                    r.precomputed
                        .packing
                        .chip_infos
                        .iter()
                        .map(|ci| (ci.row_count, ci.column_count))
                        .collect()
                })
                .collect(),
            padding_heights: round_padding_heights,
        };
        JaggedPcsProofGeneric::<MT> {
            reduction,
            whir_proof: dense_proof,
            y_per_chip,
            commit: main.precomputed.commit.clone(),
            packing: packing_meta,
            jagged_eval,
            preceding_commits,
        }
    }

    /// Verifier counterpart of [`prove_jagged_rounds`]. The commitment is not
    /// observed here: the shard prologue already observed it as
    /// `main_commitment`.
    ///
    /// * `z_row` — the full z*, for the embedding factor.
    /// * `preceding_rounds` — the rounds committed before the proof's own, as
    ///   (commitment, area); their commitments are the verifying key's (the
    ///   preprocessed round).
    /// * `opened_main` — per chip, the `main.local` openings the zerocheck
    ///   consumed, index-aligned with `chip_infos` and `bundle.y_per_chip`.
    ///   Required: the cross-bind ties those openings to the jagged column
    ///   claims, so there is no way to verify a shard without it.
    #[allow(clippy::too_many_arguments)]
    pub fn verify_jagged_no_observe(
        chip_infos: &[JaggedChipInfo],
        r_row_per_chip: &[Vec<InnerChallenge>],
        z_row: &[InnerChallenge],
        preceding_rounds: &[(<JaggedMmcs as p3_commit::Mmcs<JaggedVal>>::Commitment, usize)],
        bundle: &JaggedPcsProof,
        opened_main: &[Vec<InnerChallenge>],
        challenger: &mut JaggedChallenger,
    ) -> bool {
        verify_jagged_no_observe_with_profile(
            chip_infos,
            r_row_per_chip,
            z_row,
            preceding_rounds,
            bundle,
            opened_main,
            challenger,
            crate::whir::jagged::WhirProfile::Core,
            &[],
        )
    }

    /// [`verify_jagged_no_observe`] under the WHIR schedule of `profile`,
    /// which the caller takes from the ring of the stage it verifies.
    #[allow(clippy::too_many_arguments)]
    pub fn verify_jagged_no_observe_with_profile(
        chip_infos: &[JaggedChipInfo],
        r_row_per_chip: &[Vec<InnerChallenge>],
        z_row: &[InnerChallenge],
        preceding_rounds: &[(<JaggedMmcs as p3_commit::Mmcs<JaggedVal>>::Commitment, usize)],
        bundle: &JaggedPcsProof,
        opened_main: &[Vec<InnerChallenge>],
        challenger: &mut JaggedChallenger,
        profile: crate::whir::jagged::WhirProfile,
        zk_claims: &[crate::zk_mask::ZkCellClaim<InnerChallenge>],
    ) -> bool {
        verify_jagged_inner_generic(
            chip_infos,
            r_row_per_chip,
            z_row,
            bundle,
            challenger,
            jagged_mmcs(),
            true,
            profile,
            preceding_rounds,
            opened_main,
            zk_claims,
        )
    }

    /// Bind the bundle's column claims to the trace openings the AIR phases
    /// consumed; the recursive verifier asserts the same identity.
    ///
    /// Let `k` index the flattened column space in the order
    /// `verify_jagged_reduction` walks it (chip `i`'s first `y_per_chip[i].len()`
    /// columns, chips in order), `w_k = eq(z_col, k)` the partial-Lagrange
    /// weights over that index, `y_k` the bundle's claim and `o_k` the opening.
    /// This asserts
    ///
    /// ```text
    ///     Σ_k w_k·o_k  =  Σ_k w_k·y_k ,
    /// ```
    ///
    /// i.e. the two column vectors are equal AS MLEs at `z_col`. The right-hand
    /// side is the `t` that `verify_jagged_reduction` takes as its round-0
    /// claim, so this is exactly "the openings generate the claimed sum".
    ///
    /// The MLE form is not a weakening of an element-wise compare: under the
    /// `rev(zeta)` orientation the two vectors need not agree element-wise,
    /// while their `z_col`-MLEs do, and it is the MLE identity the circuit
    /// asserts.
    ///
    /// Without it the two halves of the proof are independent: the zerocheck
    /// consumes `opened_values`, the jagged phase consumes `y_per_chip`, and
    /// nothing requires them to describe one trace.
    fn cross_bind_openings(
        y_per_chip: &[Vec<InnerChallenge>],
        opened_main: &[Vec<InnerChallenge>],
        z_col: &[InnerChallenge],
    ) -> Result<(), alloc::string::String> {
        if opened_main.len() != y_per_chip.len() {
            return Err(alloc::format!(
                "opened-main chip count {} != y_per_chip {}",
                opened_main.len(),
                y_per_chip.len(),
            ));
        }
        let w = crate::jagged_branching_program::partial_lagrange(z_col);
        let mut sum_y = InnerChallenge::ZERO;
        let mut sum_open = InnerChallenge::ZERO;
        let mut k = 0usize;
        for (i, (yc, oc)) in y_per_chip.iter().zip(opened_main.iter()).enumerate() {
            if oc.len() != yc.len() {
                return Err(alloc::format!(
                    "chip {i}: opened {} columns, the reduction consumed {}",
                    oc.len(),
                    yc.len(),
                ));
            }
            for j in 0..yc.len() {
                let Some(&wk) = w.get(k) else {
                    return Err(alloc::format!(
                        "column index {k} past the {}-entry eq table over z_col",
                        w.len(),
                    ));
                };
                sum_y += wk * yc[j];
                sum_open += wk * oc[j];
                k += 1;
            }
        }
        if sum_open != sum_y {
            return Err("Σ w·open != Σ w·y at z_col: the bundle's column claims are not the \
                        openings the zerocheck consumed"
                .into());
        }
        Ok(())
    }

    /// Build the ring-agnostic verifier
    /// inputs (chip_infos / r_row_per_chip / z_row) from the bundle's
    /// `PackingMeta` + per-chip column widths + the shared zerocheck eval
    /// point. Mirrors the host verifier's construction
    /// (shard_level/verifier.rs) so the outer-ring verify hook reuses the
    /// exact same logic. Names are debug-only (unused in the verify math),
    /// so placeholders suffice.
    pub fn build_jagged_verify_inputs(
        packing: &PackingMeta,
        chip_widths: &[usize],
        eval_point: &[InnerChallenge],
    ) -> (Vec<crate::jagged::JaggedChipInfo>, Vec<Vec<InnerChallenge>>, Vec<InnerChallenge>) {
        use crate::jagged::JaggedChipInfo;
        let column_counts = &packing.column_counts;
        let n_groups =
            if column_counts.is_empty() { chip_widths.len() } else { column_counts.len() };
        let mut chip_infos: Vec<JaggedChipInfo> = (0..n_groups)
            .map(|i| JaggedChipInfo {
                name: alloc::format!("chip{i}"),
                row_count: 0,
                column_count: column_counts
                    .get(i)
                    .copied()
                    .unwrap_or_else(|| chip_widths.get(i).copied().unwrap_or(0)),
            })
            .collect();
        {
            let mut col_idx = 0usize;
            for info in chip_infos.iter_mut() {
                if info.column_count == 0 {
                    continue;
                }
                let h = if col_idx + 1 < packing.offsets.len() {
                    packing.offsets[col_idx + 1].saturating_sub(packing.offsets[col_idx])
                } else if col_idx < packing.offsets.len() {
                    packing.total_values.saturating_sub(packing.offsets[col_idx])
                } else {
                    0
                };
                info.row_count = h;
                col_idx += info.column_count;
            }
        }
        let r_row_per_chip: Vec<Vec<InnerChallenge>> = chip_infos
            .iter()
            .map(|info| {
                let log_h = info.row_count.max(1).next_power_of_two().trailing_zeros() as usize;
                if eval_point.len() >= log_h {
                    eval_point[eval_point.len() - log_h..].to_vec()
                } else {
                    eval_point.to_vec()
                }
            })
            .collect();
        let z_row = eval_point.to_vec();
        (chip_infos, r_row_per_chip, z_row)
    }

    /// Verifier counterpart of `prove_jagged_rounds_generic`, generic over the
    /// challenger and the MMCS, under the opening protocol and WHIR schedule
    /// of `profile` at the protocol's stacking height. The outer (wrap) configuration
    /// runs it with `OuterChallenger` and `OuterValMmcs`; the inner configuration
    /// through [`verify_jagged_no_observe`] with `JaggedChallenger` and
    /// `JaggedMmcs`.
    ///
    /// `preceding_rounds` are the rounds before the main one, as
    /// (commitment, area): the preprocessed round, whose commitment the key
    /// holds; empty for a machine without preprocessed traces.
    /// `opened_main` are the openings the AIR phases consumed, index-aligned
    /// with `chip_infos` and `bundle.y_per_chip`, for the cross-bind; required
    /// on this ring as on the inner one. A column of `chip_infos` taller than
    /// the row cube `2^|z_row|`, a chip's or a padding column, is rejected.
    #[allow(clippy::too_many_arguments)]
    ///
    /// `zk_claims`: on the zk configuration, the shard's claims on the mask region
    /// (the LogUp-GKR's and the zerocheck's, [`crate::zk_mask`]), which the
    /// WHIR opening binds to the committed cells; empty elsewhere.
    pub fn verify_jagged_inner_generic<Challenger, MT>(
        chip_infos: &[JaggedChipInfo],
        r_row_per_chip: &[Vec<InnerChallenge>],
        z_row: &[InnerChallenge],
        bundle: &JaggedPcsProofGeneric<MT>,
        challenger: &mut Challenger,
        mmcs: MT,
        skip_commit_observe: bool,
        profile: crate::whir::jagged::WhirProfile,
        preceding_rounds: &[(<MT as p3_commit::Mmcs<JaggedVal>>::Commitment, usize)],
        opened_main: &[Vec<InnerChallenge>],
        zk_claims: &[crate::zk_mask::ZkCellClaim<InnerChallenge>],
    ) -> bool
    where
        MT: p3_commit::Mmcs<JaggedVal, Commitment: Clone> + Clone,
        Challenger: p3_challenger::FieldChallenger<JaggedVal>
            + p3_challenger::GrindingChallenger<Witness = JaggedVal>
            + Clone
            + Sync
            + CanObserve<<MT as p3_commit::Mmcs<JaggedVal>>::Commitment>
            + 'static,
    {
        verify_jagged_inner_generic_result::<Challenger, MT>(
            chip_infos,
            r_row_per_chip,
            z_row,
            bundle,
            challenger,
            mmcs,
            skip_commit_observe,
            profile,
            preceding_rounds,
            opened_main,
            zk_claims,
        )
        .is_ok()
    }

    /// Why a jagged bundle was rejected.
    #[derive(Debug, Clone, PartialEq, Eq)]
    pub enum JaggedRejection {
        /// A challenge of the zk configuration under which a mask degenerates: the
        /// jagged reduction's mask challenge is zero, or the jagged point
        /// gives the opening's masked stripe a zero coefficient.  The bundle
        /// may be honest; the prover proves again.
        DegenerateChallenge(alloc::string::String),
        /// The bundle does not verify, for the reason logged.
        Invalid,
    }

    /// [`verify_jagged_inner_generic`] with the reason a bundle is rejected.
    #[allow(clippy::too_many_arguments)]
    pub fn verify_jagged_inner_generic_result<Challenger, MT>(
        chip_infos: &[JaggedChipInfo],
        r_row_per_chip: &[Vec<InnerChallenge>],
        z_row: &[InnerChallenge],
        bundle: &JaggedPcsProofGeneric<MT>,
        challenger: &mut Challenger,
        mmcs: MT,
        skip_commit_observe: bool,
        profile: crate::whir::jagged::WhirProfile,
        preceding_rounds: &[(<MT as p3_commit::Mmcs<JaggedVal>>::Commitment, usize)],
        opened_main: &[Vec<InnerChallenge>],
        zk_claims: &[crate::zk_mask::ZkCellClaim<InnerChallenge>],
    ) -> Result<(), JaggedRejection>
    where
        MT: p3_commit::Mmcs<JaggedVal, Commitment: Clone> + Clone,
        Challenger: p3_challenger::FieldChallenger<JaggedVal>
            + p3_challenger::GrindingChallenger<Witness = JaggedVal>
            + Clone
            + Sync
            + CanObserve<<MT as p3_commit::Mmcs<JaggedVal>>::Commitment>
            + 'static,
    {
        if let Err(why) =
            crate::jagged_pcs::check_canonical_packing(&bundle.packing, "jagged verify")
        {
            tracing::info!("[jagged verify] {why}");
            return Err(JaggedRejection::Invalid);
        }

        if bundle.commit.log_stacking_height != DEFAULT_LOG_STACKING_HEIGHT {
            return Err(JaggedRejection::Invalid);
        }
        if chip_infos.iter().any(|info| info.row_count > 1usize << z_row.len()) {
            tracing::warn!("[jagged verify] a column is taller than the row cube");
            return Err(JaggedRejection::Invalid);
        }
        let config = crate::whir::jagged::whir_config_for_profile(
            profile,
            bundle.commit.log_stacking_height as usize,
        );
        let whir_proof = &bundle.whir_proof;
        if !skip_commit_observe {
            challenger.observe(bundle.commit.original_commitment.clone());
        }
        let packing = JaggedPacking {
            dense_values: Vec::new(),
            chip_infos: chip_infos.to_vec(),
            offsets: bundle.packing.offsets.clone(),
            total_values: bundle.packing.total_values,
            dense_len: bundle.packing.total_values,
        };
        let num_cols = packing.offsets.len().saturating_sub(1);
        let num_col_vars = num_cols.next_power_of_two().trailing_zeros() as usize;
        let z_col: Vec<InnerChallenge> =
            (0..num_col_vars).map(|_| challenger.sample_algebra_element()).collect();
        if let Err(why) = cross_bind_openings(&bundle.y_per_chip, opened_main, &z_col) {
            tracing::warn!("[jagged verify] cross-bind failed: {why}");
            return Err(JaggedRejection::Invalid);
        }
        let masked = profile.is_zk();
        if masked == zk_claims.is_empty() {
            tracing::warn!("[jagged verify] zk mask claims supplied for the wrong configuration");
            return Err(JaggedRejection::Invalid);
        }
        let jagged_rho: Option<InnerChallenge> =
            masked.then(|| challenger.sample_algebra_element());
        if jagged_rho == Some(InnerChallenge::ZERO) {
            return Err(JaggedRejection::DegenerateChallenge(
                "the jagged reduction's mask challenge is zero".into(),
            ));
        }
        let red_result = crate::jagged_sumcheck::verify_jagged_reduction_masked(
            &bundle.reduction,
            &packing,
            r_row_per_chip,
            opened_main,
            &z_col,
            z_row,
            masked,
            challenger,
        );
        let Some((z_star, q_at_z, w_at_z, masked_claim)) = red_result else {
            tracing::warn!("[jagged verify] jagged sumcheck reduction rejected");
            return Err(JaggedRejection::Invalid);
        };
        if let Err(why) = crate::jagged_eval_sumcheck::check_jagged_evaluation_claim(
            &bundle.jagged_eval,
            &packing.offsets,
            w_at_z,
        ) {
            tracing::warn!("[jagged verify] {why}");
            return Err(JaggedRejection::Invalid);
        }
        crate::jagged_eval_sumcheck::replay_jagged_evaluation_transcript(
            &bundle.jagged_eval,
            challenger,
        );
        let z_star_orig_len = z_star.len();
        let stack_dim_for_target = bundle.commit.log_stacking_height as usize;
        let total_stripes: usize =
            preceding_rounds.iter().map(|(_, a)| a >> stack_dim_for_target).sum::<usize>()
                + (bundle.commit.area >> stack_dim_for_target);
        let target_dim = stack_dim_for_target
            + total_stripes.max(1).next_power_of_two().trailing_zeros() as usize;
        let mut extended_z_star = z_star;
        while extended_z_star.len() < target_dim {
            let r: InnerChallenge = challenger.sample_algebra_element();
            extended_z_star.push(r);
        }
        let stack_dim = bundle.commit.log_stacking_height as usize;
        let mut scale = InnerChallenge::ONE;
        if z_star_orig_len < stack_dim {
            for r in &extended_z_star[z_star_orig_len..stack_dim.min(target_dim)] {
                scale *= InnerChallenge::ONE - *r;
            }
        }
        let masks = jagged_rho
            .map(|rho| (zk_claims, crate::zk_mask::JaggedMaskClaim { rho, weight: w_at_z, scale }));
        let q_at_z_adj = scale * if masks.is_some() { masked_claim } else { q_at_z };
        let mut commitments: Vec<_> = preceding_rounds.iter().map(|(c, _)| c.clone()).collect();
        commitments.push(bundle.commit.original_commitment.clone());
        let mut areas: Vec<usize> = preceding_rounds.iter().map(|(_, a)| *a).collect();
        areas.push(bundle.commit.area);
        crate::whir::export::capture(challenger, || {
            serde_json::json!({
                "config": &config,
                "log_stacking_height": bundle.commit.log_stacking_height,
                "areas": &areas,
                "point": &extended_z_star,
                "evaluation_claim": q_at_z_adj,
                "commitments": &commitments,
                "stacked_proof": whir_proof,
            })
        });
        let res = crate::whir::jagged::verify_whir_rounds_for_profile::<Challenger, MT>(
            profile,
            mmcs,
            config,
            bundle.commit.log_stacking_height,
            &commitments,
            &areas,
            &extended_z_star,
            whir_proof,
            q_at_z_adj,
            masks,
            challenger,
        );
        match res {
            Ok(()) => Ok(()),
            Err(crate::whir::error::WhirVerifierError::DegenerateChallenge(why)) => {
                Err(JaggedRejection::DegenerateChallenge(why))
            }
            Err(e) => {
                tracing::warn!("[jagged verify] WHIR opening rejected: {:?}", e);
                Err(JaggedRejection::Invalid)
            }
        }
    }
}

/// The ONE canonical flattening of a bundle's per-round geometry into the flat
/// column layout, and the check that the proof's own flat fields agree with it.
///
/// `PackingMeta` serializes the layout TWICE -- per round in
/// `round_counts`/`padding_heights`, and flat in `column_counts`/`offsets` --
/// and different consumers read different copies: the machine width pin checks
/// `round_counts`, while `build_jagged_verify_inputs` and the reduction consume
/// `column_counts`.  Nothing required the two to describe the same layout, so a
/// bundle could keep `round_counts` machine-correct while shrinking
/// `column_counts`, `offsets` and `y_per_chip` together: every proof-internal
/// check still agrees and the dropped columns contribute zero to the reduction.
///
/// The per-round form is authoritative because it is the one the machine pins.
/// Flattening is round-major, each round's real chip widths followed by ONE
/// column per padding entry, main round last.
pub fn canonical_column_counts(
    round_counts: &[Vec<(usize, usize)>],
    padding_heights: &[Vec<usize>],
) -> Vec<usize> {
    round_counts
        .iter()
        .enumerate()
        .flat_map(|(r, round)| {
            let pads = padding_heights.get(r).map_or(0, |p| p.len());
            round.iter().map(|(_row, col)| *col).chain(core::iter::repeat_n(1usize, pads))
        })
        .collect()
}

/// The canonical per-column HEIGHT sequence, in the same round-major order as
/// [`canonical_column_counts`]: a chip of `(row, col)` contributes `col`
/// columns of height `row`, and each padding entry one column of its own
/// height.
///
/// The flat `offsets` are the prefix sums of this sequence and `total_values`
/// its total, so the per-round geometry determines both exactly. That matters
/// because the row counts the jagged evaluator weighs come from `offsets`
/// (`build_jagged_verify_inputs`) while every pin — machine widths, the key's
/// preprocessed dimensions, the hash-bind — speaks about `round_counts`. A
/// bundle whose `offsets` are not these prefix sums has pinned geometry in one
/// field and the geometry that is actually used in another.
pub fn canonical_column_heights(
    round_counts: &[Vec<(usize, usize)>],
    padding_heights: &[Vec<usize>],
) -> Vec<usize> {
    round_counts
        .iter()
        .enumerate()
        .flat_map(|(r, round)| {
            let pads = padding_heights.get(r).map_or(&[][..], |p| p.as_slice());
            round
                .iter()
                .flat_map(|(row, col)| core::iter::repeat_n(*row, *col))
                .chain(pads.iter().copied())
        })
        .collect()
}

/// Reject a round whose claimed `(row_count, column_count)` per chip is not the
/// geometry the verifier already knows independently of the proof.
///
/// `expected[i]` is `(name, column_count, row_count)` for the round's `i`-th
/// chip, in the round's own committed order. Where each half comes from is the
/// caller's business and differs per round: main-round widths are
/// `BaseAir::width`, its row counts the heights the Fiat-Shamir prologue
/// observed; the preprocessed round's are both the verifying key's
/// `chip_information`. What they have in common is that none of them is read
/// from the bundle, which is the property this function exists to enforce.
///
/// A zero-width chip is skipped: it occupies no columns, so it has no row count
/// to weigh and the packing writes `(0, 0)` for it whatever height the chip's
/// trace metadata carries.
pub fn check_round_geometry(
    round: &[(usize, usize)],
    expected: &[(alloc::string::String, usize, usize)],
    site: &str,
) -> Result<(), alloc::string::String> {
    if round.len() != expected.len() {
        return Err(alloc::format!(
            "{site}: the proof claims {} chips, the verifier knows {}",
            round.len(),
            expected.len(),
        ));
    }
    for ((name, width, height), (claimed_height, claimed_width)) in
        expected.iter().zip(round.iter())
    {
        if claimed_width != width {
            return Err(alloc::format!(
                "{site}: chip {name} is {claimed_width} columns in the proof but {width} in the \
                 verifier",
            ));
        }
        if *width == 0 {
            continue;
        }
        if claimed_height != height {
            return Err(alloc::format!(
                "{site}: chip {name} is {claimed_height} rows in the proof but {height} in the \
                 verifier",
            ));
        }
    }
    Ok(())
}

/// Reject a bundle whose flat geometry is not the canonical flattening of its
/// per-round geometry.  Must run BEFORE `z_col` is sampled: the flat layout is
/// what decides how many column variables the transcript draws.
pub fn check_canonical_packing(
    packing: &jagged::PackingMeta,
    site: &str,
) -> Result<(), alloc::string::String> {
    if packing.round_counts.is_empty() {
        return Ok(());
    }
    let canonical = canonical_column_counts(&packing.round_counts, &packing.padding_heights);
    if packing.column_counts != canonical {
        return Err(alloc::format!(
            "{site}: the bundle's flat column_counts {:?} are not the canonical flattening of \
             its per-round geometry {:?}",
            packing.column_counts,
            canonical,
        ));
    }
    let columns: usize = canonical.iter().sum();
    if packing.offsets.len().saturating_sub(1) != columns {
        return Err(alloc::format!(
            "{site}: offsets describe {} columns, the per-round geometry describes {columns}",
            packing.offsets.len().saturating_sub(1),
        ));
    }
    let heights = canonical_column_heights(&packing.round_counts, &packing.padding_heights);
    let mut acc = 0usize;
    for (col, h) in heights.iter().enumerate() {
        if packing.offsets[col] != acc {
            return Err(alloc::format!(
                "{site}: offsets[{col}] is {} but the per-round geometry puts column {col} at \
                 {acc}",
                packing.offsets[col],
            ));
        }
        acc = acc.saturating_add(*h);
    }
    if packing.offsets[columns] != acc {
        return Err(alloc::format!(
            "{site}: the offsets sentinel is {} but the per-round geometry covers {acc} cells",
            packing.offsets[columns],
        ));
    }
    if packing.total_values != acc {
        return Err(alloc::format!(
            "{site}: the bundle claims {} total cells, the per-round geometry covers {acc}",
            packing.total_values,
        ));
    }
    Ok(())
}

/// The jagged column-accounting invariant, with the packing as the SINGLE
/// SOURCE OF TRUTH for how many columns a shard's proof covers.
///
/// Stacking pads each opening round out to its committed area, so the column
/// count is `Σ widths + Σ pads`, and the pad half has two sources: the packing
/// and the witness field `preprocessed_round.padding_heights`. The count is the
/// packing's, returned from here; the reconstructions are checked against it.
/// The pads are never derived as `total_cols - widths`, which would assume
/// the relationship instead of checking it.
///
/// # Panics
///
/// If the packing is internally inconsistent, or if either reconstruction
/// disagrees with it.  These are `assert!`s rather than `debug_assert!`s on
/// purpose: the release build is the one that ships proofs.
/// Arguments, in order:
/// - `total_cols`: `packing.offsets.len() - 1`, the authoritative total.
/// - `widths`: `Σ_r Σ column_counts_by_round[r]`.
/// - `packing_pads`: `Σ_r packing.padding_heights[r].len()`.
/// - `witness_pads`: `Σ_r preprocessed_round.padding_heights[r].len()`, the
///   witness field, or `None` where that field is absent. `None` on the outer
///   (wrap) path, whose lift builds the column space from
///   `bundle.packing.padding_heights` and never fills the field; `Some(..)`
///   from the inner consumers, where both sources are populated and must
///   agree.
/// - `site`: for the panic message: "wrap", "compress", "core", "deferred".
pub fn jagged_column_count(
    total_cols: usize,
    widths: usize,
    packing_pads: usize,
    witness_pads: Option<usize>,
    site: &str,
) -> usize {
    assert_eq!(
        total_cols,
        widths + packing_pads,
        "{site}: the jagged packing is internally inconsistent — offsets describe \
{total_cols} columns but sum(widths)={widths} + sum(packing.padding_heights)={packing_pads}"
    );
    if let Some(wit) = witness_pads {
        assert_eq!(
            wit, packing_pads,
            "{site}: stacking-pad count disagrees between its two sources — the witness \
field carries {wit}, the packing carries {packing_pads}.  The packing is authoritative; \
a consumer reading the witness field here would verify over the wrong number of columns \
(this is the ff3488dc defect, which was invisible to the host verifier)."
        );
    }
    total_cols
}

#[cfg(test)]
mod test {
    use super::*;

    use p3_challenger::CanObserve;
    use p3_field::BasedVectorSpace;
    use rand::rngs::StdRng;
    use rand::{Rng, SeedableRng};

    fn rand_kb<R: Rng>(rng: &mut R) -> JaggedVal {
        JaggedVal::from_u32(rng.gen::<u32>() & 0x3FFF_FFFF)
    }

    fn rand_ef<R: Rng>(rng: &mut R) -> JaggedChallenge {
        <JaggedChallenge as BasedVectorSpace<JaggedVal>>::from_basis_coefficients_iter(
            (0..crate::air::EXTENSION_DEGREE).map(|_| rand_kb(rng)),
        )
        .unwrap()
    }

    fn build_challenger() -> JaggedChallenger {
        let perm: crate::kb31_poseidon2::InnerPerm = zkm_primitives::poseidon2_init();
        JaggedChallenger::new(perm)
    }

    // Jagged bundle tests — driven through the PRODUCTION
    // pipeline pair: `prove_jagged_rounds` (here with the
    // shard's single MAIN round) and `verify_jagged_no_observe`,
    // with the verifier inputs rebuilt by `build_jagged_verify_inputs`
    // exactly as the shard verifier rebuilds them
    // (shard_level/verifier.rs) — chip_infos carrying the EXPLICIT
    // stacking-padding columns.  The commit observe is the caller's on
    // both sides (the shard-level Phase 1 prologue analog).

    use crate::jagged_pcs::jagged::{
        build_jagged_verify_inputs, prove_jagged_rounds, validate_jagged_rounds,
        verify_jagged_no_observe, ChipTraceView, JaggedOpenRound, JaggedPcsProof,
    };
    use crate::kb31_poseidon2::koala_bear_poseidon2::KoalaBearPoseidon2;

    /// The commit/open entry points take BORROWED
    /// `ChipTraceView`s over the shard prover's shared `Arc<Mle>` store.
    /// Tests own their matrices, so relabel each owned matrix as a zero-copy
    /// view over its own cells — same cells, same width.
    fn as_chip_views(traces: &[(String, RowMajorMatrix<JaggedVal>)]) -> Vec<ChipTraceView> {
        traces
            .iter()
            .map(|(name, t)| {
                (name.clone(), {
                    let h = t.values.len().checked_div(t.width).unwrap_or(0);
                    let log_h = if h <= 1 { 0 } else { h.next_power_of_two().ilog2() };
                    crate::multilinear::PaddedMle::padded_with_zeros(
                        std::sync::Arc::new(crate::whir::mle::Mle::from_row_major(
                            p3_matrix::dense::RowMajorMatrix::new(t.values.clone(), t.width),
                        )),
                        log_h,
                    )
                })
            })
            .collect()
    }

    /// Build (traces, z_row) for a set of `(width, height)` chip shapes with
    /// deterministic random cells.  `z_row` has the production shape: ONE
    /// shared eval point of `DEFAULT_LOG_STACKING_HEIGHT` coords (the
    /// zerocheck z* the shard opens at), from which each chip's `r_row` is a
    /// trailing slice — see `r_row_suffixes`.
    fn mk_shard(
        shapes: &[(usize, usize)],
        seed: u64,
    ) -> (Vec<(String, RowMajorMatrix<JaggedVal>)>, Vec<JaggedChallenge>) {
        let mut rng = StdRng::seed_from_u64(seed);
        let traces: Vec<(String, RowMajorMatrix<JaggedVal>)> = shapes
            .iter()
            .enumerate()
            .map(|(i, &(w, h))| {
                let v: Vec<JaggedVal> = (0..w * h).map(|_| rand_kb(&mut rng)).collect();
                (alloc::format!("chip{i:03}"), RowMajorMatrix::new(v, w))
            })
            .collect();
        let z_row: Vec<JaggedChallenge> =
            (0..DEFAULT_LOG_STACKING_HEIGHT as usize).map(|_| rand_ef(&mut rng)).collect();
        (traces, z_row)
    }

    /// Per-chip `r_row` = the trailing `log2(padded height)` coords of the
    /// shared eval point — the production slice (shard_level/prover.rs).
    fn r_row_suffixes(
        views: &[ChipTraceView],
        z_row: &[JaggedChallenge],
    ) -> Vec<Vec<JaggedChallenge>> {
        views
            .iter()
            .map(|(_, pm)| {
                let (tvals, w) = crate::jagged::real_cells(pm);
                let h = tvals.len().checked_div(w).unwrap_or(0);
                let log_h = h.max(1).next_power_of_two().trailing_zeros() as usize;
                z_row[z_row.len() - log_h..].to_vec()
            })
            .collect()
    }

    /// Honest per-chip per-column claims for the MAIN round: the row-MLE
    /// evaluations the production prover reads off the zerocheck residual,
    /// recomputed here from the traces.
    ///
    /// Rows are read in NATURAL order, the one layout the commit lays down.
    fn column_claims(
        views: &[ChipTraceView],
        z_row: &[JaggedChallenge],
    ) -> Vec<Vec<JaggedChallenge>> {
        let eq_c = crate::shard_level::univariate_skip::skip_row_eq_table::<JaggedChallenge>(z_row);
        views
            .iter()
            .map(|(_, pm)| {
                let (tvals, w) = crate::jagged::real_cells(pm);
                let h = tvals.len().checked_div(w).unwrap_or(0);
                if w == 0 {
                    return Vec::new();
                }
                if h == 0 {
                    return vec![JaggedChallenge::ZERO; w];
                }
                (0..w)
                    .map(|col| {
                        (0..h).fold(JaggedChallenge::ZERO, |acc, row| {
                            acc + eq_c[row] * JaggedChallenge::from(tvals[row * w + col])
                        })
                    })
                    .collect()
            })
            .collect()
    }

    /// Verify a single-main-round bundle exactly as the production shard
    /// verifier does: rebuild the verifier inputs (chip_infos WITH the
    /// explicit stacking-padding columns, per-group r_row) with
    /// `build_jagged_verify_inputs`, observe the commit, then
    /// `verify_jagged_no_observe`.  `opened_main` threads the
    /// cross-bind openings, which the verifier requires.
    fn verify_main_round(
        bundle: &JaggedPcsProof,
        chip_widths: &[usize],
        z_row: &[JaggedChallenge],
        opened_main: &[Vec<JaggedChallenge>],
    ) -> bool {
        let (chip_infos, r_row_per_chip, z_row_v) =
            build_jagged_verify_inputs(&bundle.packing, chip_widths, z_row);
        let mut v_chal = build_challenger();
        v_chal.observe(bundle.commit.original_commitment.clone());
        verify_jagged_no_observe(
            &chip_infos,
            &r_row_per_chip,
            &z_row_v,
            &[],
            bundle,
            opened_main,
            &mut v_chal,
        )
    }

    /// Full jagged-sumcheck pipeline backed by WHIR: an honest
    /// single-main-round bundle from the production rounds prover must
    /// round-trip through the production verifier.
    #[test]
    fn test_jagged_roundtrip() {
        // Cover both power-of-two heights and a chip padded to 96 rows.
        for shapes in [&[(4, 16), (2, 8)][..], &[(4, 96), (2, 32)][..]] {
            let (traces, z_row) = mk_shard(shapes, 0xC0DE_BA5E);
            let views = as_chip_views(&traces);
            let mut p_chal = build_challenger();
            let precomputed =
                <KoalaBearPoseidon2 as crate::config::WhirRing>::commit_multilinears(&views, None);
            p_chal.observe(precomputed.commit.original_commitment.clone());
            let r_row = r_row_suffixes(&views, &z_row);
            let rounds = [JaggedOpenRound {
                chip_traces: &views,
                r_row_per_chip: &r_row,
                claims: column_claims(&views, &z_row),
                precomputed: &precomputed,
            }];
            let bundle = prove_jagged_rounds(&rounds, &z_row, &mut p_chal);
            let widths: Vec<usize> = traces.iter().map(|(_, t)| t.width).collect();
            assert!(
                verify_main_round(&bundle, &widths, &z_row, &bundle.y_per_chip),
                "jagged-WHIR pipeline should accept honest proof"
            );
        }
    }

    /// Deterministic chip traces under a NAME PREFIX, so two rounds' chips stay
    /// distinct once the rounds are flattened into one column space.
    fn mk_named_shard(
        prefix: &str,
        shapes: &[(usize, usize)],
        seed: u64,
    ) -> Vec<(String, RowMajorMatrix<JaggedVal>)> {
        let mut rng = StdRng::seed_from_u64(seed);
        shapes
            .iter()
            .enumerate()
            .map(|(i, &(w, h))| {
                let v: Vec<JaggedVal> = (0..w * h).map(|_| rand_kb(&mut rng)).collect();
                (alloc::format!("{prefix}{i:03}"), RowMajorMatrix::new(v, w))
            })
            .collect()
    }

    /// The shared eval point: `DEFAULT_LOG_STACKING_HEIGHT` coords, as `mk_shard`
    /// builds it — so the row cube is `2^21` and a natural gap under one stripe
    /// lays out as a single padding column.
    fn mk_z_row(seed: u64) -> Vec<JaggedChallenge> {
        let mut rng = StdRng::seed_from_u64(seed);
        (0..DEFAULT_LOG_STACKING_HEIGHT as usize).map(|_| rand_ef(&mut rng)).collect()
    }

    /// Commit a `[prep, main]` pair the way production does: the preprocessed
    /// round first, each round its own stacked commit.
    fn commit_two(
        prep_views: &[ChipTraceView],
        main_views: &[ChipTraceView],
        prep_pin: Option<crate::jagged::AreaPin>,
    ) -> (
        crate::jagged_pcs::jagged::PrecomputedJaggedCommit,
        crate::jagged_pcs::jagged::PrecomputedJaggedCommit,
    ) {
        (
            <KoalaBearPoseidon2 as crate::config::WhirRing>::commit_multilinears(
                prep_views, prep_pin,
            ),
            <KoalaBearPoseidon2 as crate::config::WhirRing>::commit_multilinears(main_views, None),
        )
    }

    /// Prove the `[prep, main]` pair on a fresh transcript that observes the
    /// rounds IN ROUND ORDER — the verifying key's preprocessed commit, then
    /// the shard's own (the Phase 1 prologue analog).
    fn prove_two(
        prep_views: &[ChipTraceView],
        main_views: &[ChipTraceView],
        prep: &crate::jagged_pcs::jagged::PrecomputedJaggedCommit,
        main: &crate::jagged_pcs::jagged::PrecomputedJaggedCommit,
        z_row: &[JaggedChallenge],
        main_claims: Option<Vec<Vec<JaggedChallenge>>>,
    ) -> JaggedPcsProof {
        let mut p_chal = build_challenger();
        p_chal.observe(prep.commit.original_commitment.clone());
        p_chal.observe(main.commit.original_commitment.clone());
        let prep_r_row = r_row_suffixes(prep_views, z_row);
        let main_r_row = r_row_suffixes(main_views, z_row);
        let rounds = [
            JaggedOpenRound {
                chip_traces: prep_views,
                r_row_per_chip: &prep_r_row,
                claims: column_claims(prep_views, z_row),
                precomputed: prep,
            },
            JaggedOpenRound {
                chip_traces: main_views,
                r_row_per_chip: &main_r_row,
                claims: main_claims.unwrap_or_else(|| column_claims(main_views, z_row)),
                precomputed: main,
            },
        ];
        prove_jagged_rounds(&rounds, z_row, &mut p_chal)
    }

    /// A cheap well-formed pair for the fail-fast controls: both rounds small
    /// and natural, so every control below panics on its own invariant rather
    /// than on cost.
    fn small_two_rounds() -> (
        Vec<ChipTraceView>,
        Vec<ChipTraceView>,
        crate::jagged_pcs::jagged::PrecomputedJaggedCommit,
        crate::jagged_pcs::jagged::PrecomputedJaggedCommit,
        Vec<JaggedChallenge>,
    ) {
        let prep_traces = mk_named_shard("prep", &[(4, 16)], 0x5011);
        let main_traces = mk_named_shard("main", &[(2, 8)], 0x5012);
        let prep_views = as_chip_views(&prep_traces);
        let main_views = as_chip_views(&main_traces);
        let (prep, main) = commit_two(&prep_views, &main_views, None);
        (prep_views, main_views, prep, main, mk_z_row(0x5013))
    }

    /// **Two-round contract** — the production `[preprocessed, main]` shape.
    /// The single-round tests above cannot reach any of it: the rebasing of
    /// round 1's offsets onto round 0's committed AREA, the per-round stacking
    /// gap, the pinned (fixed column count) versus natural padding split, and
    /// the bundle's commitment order.
    ///
    /// Round 0 is PINNED, so its gap is exactly `pad_columns` columns.  Round 1
    /// is natural and sized to `16 x 2^17 = 2^21` cells — exactly one stripe —
    /// so its gap is ZERO and it contributes only the one zero-height column the
    /// layout always emits.
    #[test]
    fn test_jagged_two_round_layout() {
        const STRIPE: usize = 1usize << DEFAULT_LOG_STACKING_HEIGHT;
        const PREP_CELLS: usize = 4 * 16 + 2 * 8;
        const PREP_PAD_COLS: usize = 16;

        let prep_traces = mk_named_shard("prep", &[(4, 16), (2, 8)], 0x7A66_ED01);
        let main_traces = mk_named_shard("main", &[(16, 1 << 17)], 0x7A66_ED02);
        let z_row = mk_z_row(0x7A66_ED03);
        let prep_views = as_chip_views(&prep_traces);
        let main_views = as_chip_views(&main_traces);
        let (prep, main) = commit_two(
            &prep_views,
            &main_views,
            Some(crate::jagged::AreaPin { area: STRIPE, pad_columns: PREP_PAD_COLS }),
        );

        assert_eq!(prep.fixed_pad_columns, Some(PREP_PAD_COLS));
        assert_eq!(prep.prover_data.area, STRIPE);
        assert_eq!(prep.packing.total_values, PREP_CELLS);
        assert_eq!(main.prover_data.area, STRIPE, "the main round is exactly one stripe");
        assert_eq!(main.packing.total_values, STRIPE, "... so it has no gap to pad");

        let bundle = prove_two(&prep_views, &main_views, &prep, &main, &z_row, None);

        assert_eq!(bundle.preceding_commits.len(), 1);
        assert_eq!(bundle.preceding_commits[0], prep.commit.original_commitment);
        assert_eq!(bundle.commit.original_commitment, main.commit.original_commitment);

        let pads = &bundle.packing.padding_heights;
        assert_eq!(pads.len(), 2);
        assert_eq!(pads[0].len(), PREP_PAD_COLS);
        assert_eq!(pads[0].iter().sum::<usize>(), STRIPE - PREP_CELLS);
        assert!(pads[0].iter().all(|h| *h <= 1usize << z_row.len()));
        assert_eq!(pads[1], vec![0], "a stripe-aligned round emits one empty pad column");

        let off = &bundle.packing.offsets;
        assert_eq!(off[..6], [0, 16, 32, 48, 64, 72], "round-0 real columns");
        assert_eq!(off[6], PREP_CELLS, "round-0 padding starts after its real cells");
        assert_eq!(off[6 + PREP_PAD_COLS], STRIPE, "round-1 is rebased by round 0's AREA");
        assert_eq!(off[6 + PREP_PAD_COLS + 16], 2 * STRIPE, "round-1's empty pad column");
        assert_eq!(*off.last().unwrap(), 2 * STRIPE);
        assert_eq!(bundle.packing.total_values, 2 * STRIPE);
        assert_eq!(bundle.packing.round_counts.len(), 2);

        let widths: Vec<usize> =
            prep_traces.iter().chain(main_traces.iter()).map(|(_, t)| t.width).collect();
        let (chip_infos, r_row_v, z_row_v) =
            build_jagged_verify_inputs(&bundle.packing, &widths, &z_row);
        let verify_with = |preceding_root: &<crate::jagged_pcs::JaggedMmcs as p3_commit::Mmcs<
            JaggedVal,
        >>::Commitment| {
            let mut v_chal = build_challenger();
            v_chal.observe(prep.commit.original_commitment.clone());
            v_chal.observe(main.commit.original_commitment.clone());
            verify_jagged_no_observe(
                &chip_infos,
                &r_row_v,
                &z_row_v,
                &[(preceding_root.clone(), prep.prover_data.area)],
                &bundle,
                &bundle.y_per_chip,
                &mut v_chal,
            )
        };
        assert!(
            verify_with(&prep.commit.original_commitment),
            "an honest two-round bundle must verify"
        );

        assert!(
            !verify_with(&main.commit.original_commitment),
            "a substituted preceding root must be rejected"
        );
    }

    /// **Three-round contract** — `[preprocessed, global, main]`, the
    /// layout of a shard whose global-scope chips commit in a round of their own.
    /// Both trace rounds are natural; the main round's offsets are rebased by the
    /// SUM of the two preceding committed areas, and the verifier must be handed
    /// both preceding roots in round order.
    #[test]
    fn test_jagged_three_round_layout() {
        const STRIPE: usize = 1usize << DEFAULT_LOG_STACKING_HEIGHT;
        const PREP_PAD_COLS: usize = 16;

        let prep_traces = mk_named_shard("prep", &[(4, 16), (2, 8)], 0x3A0D_0001);
        let global_traces = mk_named_shard("glob", &[(3, 32), (5, 8)], 0x3A0D_0002);
        let local_traces = mk_named_shard("locl", &[(16, 1 << 17)], 0x3A0D_0003);
        let z_row = mk_z_row(0x3A0D_0004);
        let prep_views = as_chip_views(&prep_traces);
        let global_views = as_chip_views(&global_traces);
        let local_views = as_chip_views(&local_traces);

        let commit = |views: &[ChipTraceView], pin| {
            <KoalaBearPoseidon2 as crate::config::WhirRing>::commit_multilinears(views, pin)
        };
        let prep = commit(
            &prep_views,
            Some(crate::jagged::AreaPin { area: STRIPE, pad_columns: PREP_PAD_COLS }),
        );
        let global = commit(&global_views, None);
        let local = commit(&local_views, None);

        let observe_all = |ch: &mut JaggedChallenger| {
            ch.observe(prep.commit.original_commitment.clone());
            ch.observe(global.commit.original_commitment.clone());
            ch.observe(local.commit.original_commitment.clone());
        };

        let mut p_chal = build_challenger();
        observe_all(&mut p_chal);
        let prep_r_row = r_row_suffixes(&prep_views, &z_row);
        let global_r_row = r_row_suffixes(&global_views, &z_row);
        let local_r_row = r_row_suffixes(&local_views, &z_row);
        let rounds = [
            JaggedOpenRound {
                chip_traces: &prep_views,
                r_row_per_chip: &prep_r_row,
                claims: column_claims(&prep_views, &z_row),
                precomputed: &prep,
            },
            JaggedOpenRound {
                chip_traces: &global_views,
                r_row_per_chip: &global_r_row,
                claims: column_claims(&global_views, &z_row),
                precomputed: &global,
            },
            JaggedOpenRound {
                chip_traces: &local_views,
                r_row_per_chip: &local_r_row,
                claims: column_claims(&local_views, &z_row),
                precomputed: &local,
            },
        ];
        let bundle = prove_jagged_rounds(&rounds, &z_row, &mut p_chal);

        assert_eq!(
            bundle.preceding_commits,
            vec![
                prep.commit.original_commitment.clone(),
                global.commit.original_commitment.clone()
            ],
            "the preceding commits are the first two rounds, in round order"
        );
        assert_eq!(bundle.commit.original_commitment, local.commit.original_commitment);
        assert_eq!(bundle.packing.round_counts.len(), 3);
        assert_eq!(bundle.packing.padding_heights.len(), 3);
        assert_eq!(bundle.packing.padding_heights[0].len(), PREP_PAD_COLS);

        let prep_area = prep.prover_data.area;
        let global_area = global.prover_data.area;
        let off = &bundle.packing.offsets;
        let n_prep_cols = 4 + 2 + PREP_PAD_COLS;
        assert_eq!(off[n_prep_cols], prep_area, "the global round is rebased by the prep area");
        let n_global_cols = 3 + 5 + bundle.packing.padding_heights[1].len();
        assert_eq!(
            off[n_prep_cols + n_global_cols],
            prep_area + global_area,
            "the main round is rebased by the sum of the two preceding areas"
        );
        assert_eq!(bundle.packing.total_values, prep_area + global_area + local.prover_data.area);

        let widths: Vec<usize> = prep_traces
            .iter()
            .chain(global_traces.iter())
            .chain(local_traces.iter())
            .map(|(_, t)| t.width)
            .collect();
        let (chip_infos, r_row_v, z_row_v) =
            build_jagged_verify_inputs(&bundle.packing, &widths, &z_row);
        type Root = <crate::jagged_pcs::JaggedMmcs as p3_commit::Mmcs<JaggedVal>>::Commitment;
        let verify_with = |preceding: &[(Root, usize)]| {
            let mut v_chal = build_challenger();
            observe_all(&mut v_chal);
            verify_jagged_no_observe(
                &chip_infos,
                &r_row_v,
                &z_row_v,
                preceding,
                &bundle,
                &bundle.y_per_chip,
                &mut v_chal,
            )
        };
        let prep_root = prep.commit.original_commitment.clone();
        let global_root = global.commit.original_commitment.clone();

        assert!(
            verify_with(&[(prep_root.clone(), prep_area), (global_root.clone(), global_area)]),
            "an honest three-round bundle must verify"
        );
        assert!(
            !verify_with(&[(global_root.clone(), prep_area), (prep_root.clone(), global_area)]),
            "swapped preceding roots must be rejected"
        );
        assert!(
            !verify_with(&[(prep_root.clone(), prep_area), (prep_root, global_area)]),
            "a global root replaced by the prep root must be rejected"
        );
    }

    /// Move a round's geometry in ALL THREE records at once.
    ///
    /// The centralized validator rejects a round whose `commit`, `prover_data`
    /// and `whir_data` disagree, and it runs FIRST -- so a control that corrupts
    /// only `prover_data` trips that instead of the downstream invariant it was
    /// written for.  These controls target the downstream ones, so the round
    /// stays internally consistent and only differs from the OTHER round.
    fn set_round_geometry(
        pre: &mut crate::jagged_pcs::jagged::PrecomputedJaggedCommit,
        area: Option<usize>,
        lsh: Option<u32>,
    ) {
        if let Some(a) = area {
            pre.commit.area = a;
            pre.prover_data.area = a;
            pre.whir_data.area = a;
        }
        if let Some(h) = lsh {
            pre.commit.log_stacking_height = h;
            pre.prover_data.log_stacking_height = h;
            pre.whir_data.log_stacking_height = h;
        }
    }

    /// Fail-fast control: a round carries its geometry three times and three
    /// different consumers read three different copies, so the copies must
    /// agree with each other -- not merely with the same copy of other rounds.
    /// The audit records this case as "not currently rejected".
    #[test]
    #[should_panic(expected = "commit area")]
    fn two_round_rejects_commit_area_disagreeing_with_prover_data() {
        let (prep_views, main_views, prep, mut main, z_row) = small_two_rounds();
        main.commit.area += 1usize << DEFAULT_LOG_STACKING_HEIGHT;
        prove_two(&prep_views, &main_views, &prep, &main, &z_row, None);
    }

    /// Fail-fast control: the same, for the height rather than the area.
    #[test]
    #[should_panic(expected = "commit log_stacking_height")]
    fn two_round_rejects_commit_height_disagreeing_with_prover_data() {
        let (prep_views, main_views, prep, mut main, z_row) = small_two_rounds();
        main.commit.log_stacking_height = DEFAULT_LOG_STACKING_HEIGHT - 1;
        prove_two(&prep_views, &main_views, &prep, &main, &z_row, None);
    }

    /// Fail-fast control: the WHIR record of one round, moved alone.
    ///
    /// The cross-round checks compare WHIR records with other rounds' WHIR
    /// records, so a round whose `whir_data` disagrees with its OWN `commit`
    /// and `prover_data` satisfies every one of them -- and the audit lists
    /// the WHIR half of this case as uncovered.  The rounds then open under
    /// one geometry while the reduction and the verifier use another.
    #[test]
    #[should_panic(expected = "WHIR log_stacking_height")]
    fn two_round_rejects_a_whir_height_disagreeing_with_its_own_round() {
        let (prep_views, main_views, prep, mut main, z_row) = small_two_rounds();
        let wd = &mut main.whir_data;
        wd.log_stacking_height = DEFAULT_LOG_STACKING_HEIGHT - 1;
        prove_two(&prep_views, &main_views, &prep, &main, &z_row, None);
    }

    /// The same, for the area rather than the height.
    #[test]
    #[should_panic(expected = "WHIR area")]
    fn two_round_rejects_a_whir_area_disagreeing_with_its_own_round() {
        let (prep_views, main_views, prep, mut main, z_row) = small_two_rounds();
        let wd = &mut main.whir_data;
        wd.area += 1usize << DEFAULT_LOG_STACKING_HEIGHT;
        prove_two(&prep_views, &main_views, &prep, &main, &z_row, None);
    }

    /// Fail-fast control: the public multi-round helper on an EMPTY round
    /// slice.  There is no round 0 to take the stacking height from, so every
    /// geometry check downstream would index out of bounds.
    #[test]
    #[should_panic(expected = "no rounds")]
    fn zero_rounds_is_rejected() {
        let z_row = mk_z_row(0x5013);
        let mut chal = build_challenger();
        prove_jagged_rounds(&[], &z_row, &mut chal);
    }

    /// Fail-fast control: the batched open indexes every round's stripes with
    /// ROUND 0's height, so disagreeing heights cannot be opened at all.
    #[test]
    #[should_panic(expected = "rounds disagree on log_stacking_height")]
    fn two_round_rejects_mismatched_stacking_height() {
        let (prep_views, main_views, prep, mut main, z_row) = small_two_rounds();
        set_round_geometry(&mut main, None, Some(DEFAULT_LOG_STACKING_HEIGHT - 1));
        prove_two(&prep_views, &main_views, &prep, &main, &z_row, None);
    }

    /// Fail-fast control: a round's area must be a whole number of stripes, or
    /// `area >> log_stacking_height` silently drops its last partial stripe.
    #[test]
    #[should_panic(expected = "is not a whole number of")]
    fn two_round_rejects_unaligned_area() {
        let (prep_views, main_views, prep, mut main, z_row) = small_two_rounds();
        let unaligned = main.prover_data.area + 1;
        set_round_geometry(&mut main, Some(unaligned), None);
        prove_two(&prep_views, &main_views, &prep, &main, &z_row, None);
    }

    /// Fail-fast control: `area < total_values` means the commitment and the
    /// packing describe different traces.  Folding it to `pad == 0` (the old
    /// `saturating_sub`) deferred the failure to an unintelligible offset or
    /// opening mismatch.
    #[test]
    #[should_panic(expected = "commitment and packing metadata disagree")]
    fn two_round_rejects_area_below_real_cells() {
        let (prep_views, main_views, prep, mut main, z_row) = small_two_rounds();
        set_round_geometry(&mut main, Some(8), None);
        prove_two(&prep_views, &main_views, &prep, &main, &z_row, None);
    }

    /// Fail-fast control: the claims are a parallel array to the round's chips,
    /// one entry per COLUMN.  A malformed width otherwise surfaces far from the
    /// round that caused it.
    #[test]
    #[should_panic(expected = "has 3 claims for 2 columns")]
    fn two_round_rejects_malformed_claim_width() {
        let (prep_views, main_views, prep, main, z_row) = small_two_rounds();
        let mut claims = column_claims(&main_views, &z_row);
        claims[0].push(JaggedChallenge::ONE);
        prove_two(&prep_views, &main_views, &prep, &main, &z_row, Some(claims));
    }

    /// `validate_jagged_rounds` accepts the honest two-round instance and
    /// returns the production stacking height.
    #[test]
    fn validate_jagged_rounds_accepts_honest_rounds() {
        let (prep_views, main_views, prep, main, z_row) = small_two_rounds();
        let (pc, mc) = (column_claims(&prep_views, &z_row), column_claims(&main_views, &z_row));
        let (pr, mr) = (r_row_suffixes(&prep_views, &z_row), r_row_suffixes(&main_views, &z_row));
        let h = validate_jagged_rounds(
            &[
                (&prep, pc.as_slice(), Some(pr.as_slice())),
                (&main, mc.as_slice(), Some(mr.as_slice())),
            ],
            z_row.len(),
        );
        assert_eq!(h, prep.prover_data.log_stacking_height as usize);
    }

    /// Without per-round row points, the remaining checks still run and
    /// accept the honest instance.
    #[test]
    fn validate_jagged_rounds_accepts_rounds_without_row_points() {
        let (prep_views, main_views, prep, main, z_row) = small_two_rounds();
        let (pc, mc) = (column_claims(&prep_views, &z_row), column_claims(&main_views, &z_row));
        let h = validate_jagged_rounds(
            &[(&prep, pc.as_slice(), None), (&main, mc.as_slice(), None)],
            z_row.len(),
        );
        assert_eq!(h, prep.prover_data.log_stacking_height as usize);
    }

    /// `validate_jagged_rounds` rejects a claim vector wider than its chip.
    #[test]
    #[should_panic(expected = "has 3 claims for 2 columns")]
    fn validate_jagged_rounds_rejects_malformed_claim_width() {
        let (prep_views, main_views, prep, main, z_row) = small_two_rounds();
        let pc = column_claims(&prep_views, &z_row);
        let mut mc = column_claims(&main_views, &z_row);
        mc[0].push(JaggedChallenge::ONE);
        let (pr, mr) = (r_row_suffixes(&prep_views, &z_row), r_row_suffixes(&main_views, &z_row));
        validate_jagged_rounds(
            &[
                (&prep, pc.as_slice(), Some(pr.as_slice())),
                (&main, mc.as_slice(), Some(mr.as_slice())),
            ],
            z_row.len(),
        );
    }

    /// `validate_jagged_rounds` rejects a round missing one chip's row point.
    #[test]
    #[should_panic(expected = "row points for")]
    fn validate_jagged_rounds_rejects_short_row_points() {
        let (prep_views, main_views, prep, main, z_row) = small_two_rounds();
        let (pc, mc) = (column_claims(&prep_views, &z_row), column_claims(&main_views, &z_row));
        let pr = r_row_suffixes(&prep_views, &z_row);
        let mut mr = r_row_suffixes(&main_views, &z_row);
        mr.pop();
        validate_jagged_rounds(
            &[
                (&prep, pc.as_slice(), Some(pr.as_slice())),
                (&main, mc.as_slice(), Some(mr.as_slice())),
            ],
            z_row.len(),
        );
    }

    /// **Proof boundary** — the stacking height is part of the PROTOCOL,
    /// not of the proof.  A bundle carrying any height other than
    /// `DEFAULT_LOG_STACKING_HEIGHT` must be REJECTED, and rejected before any
    /// geometry is derived from it: the height feeds `area >> h` and
    /// `1 << (h + batch_dim)`, so a hostile `h` near `usize::BITS` would
    /// otherwise reach a shift overflow rather than a rejection.
    ///
    /// Covers the boundary set the audit asks for — `0`, `2`, one below and one
    /// above the production value, and the two shift-overflow edges.
    #[test]
    fn two_round_rejects_every_non_production_stacking_height() {
        let (prep_views, main_views, prep, main, z_row) = small_two_rounds();
        let bundle = prove_two(&prep_views, &main_views, &prep, &main, &z_row, None);
        let widths: Vec<usize> = prep_views
            .iter()
            .chain(main_views.iter())
            .map(|(_, pm)| crate::jagged::real_cells(pm).1)
            .collect();
        let (chip_infos, r_row_v, z_row_v) =
            build_jagged_verify_inputs(&bundle.packing, &widths, &z_row);
        let verify = |b: &JaggedPcsProof| {
            let mut v_chal = build_challenger();
            v_chal.observe(prep.commit.original_commitment.clone());
            v_chal.observe(main.commit.original_commitment.clone());
            verify_jagged_no_observe(
                &chip_infos,
                &r_row_v,
                &z_row_v,
                &[(prep.commit.original_commitment.clone(), prep.prover_data.area)],
                b,
                &b.y_per_chip,
                &mut v_chal,
            )
        };

        assert!(verify(&bundle), "the untampered bundle must verify");

        for h in [
            0u32,
            2,
            DEFAULT_LOG_STACKING_HEIGHT - 1,
            DEFAULT_LOG_STACKING_HEIGHT + 1,
            usize::BITS,
            u32::MAX,
        ] {
            let mut tampered = bundle.clone();
            tampered.commit.log_stacking_height = h;
            assert!(
                !verify(&tampered),
                "a proof claiming log_stacking_height {h} must be rejected, not used"
            );
        }
    }

    /// A bundle whose stacking height is not the protocol's must not survive
    /// the decode the VERIFIER performs.
    ///
    /// The per-use guards catch it too, but each of those is a window a future
    /// consumer can reopen by reading geometry before checking.
    ///
    /// The policy lives in `from_bytes_for_verification` rather than in
    /// `from_bytes`, because the recursion lift decodes through the latter and
    /// treats `None` as "malformed or empty" -- it then builds an all-zero
    /// placeholder. A rejection there would not reject anything; it would
    /// quietly substitute a different proof.
    #[test]
    fn a_bundle_with_a_foreign_stacking_height_does_not_decode() {
        let (prep_views, main_views, prep, main, z_row) = small_two_rounds();
        let bundle = prove_two(&prep_views, &main_views, &prep, &main, &z_row, None);

        let honest = bundle.to_bytes();
        assert!(
            JaggedPcsProof::from_bytes_for_verification(&honest).is_some(),
            "the honest bundle must decode, or the rejections below are vacuous"
        );

        for h in [
            0u32,
            2,
            DEFAULT_LOG_STACKING_HEIGHT - 1,
            DEFAULT_LOG_STACKING_HEIGHT + 1,
            usize::BITS,
            u32::MAX,
        ] {
            let mut tampered = bundle.clone();
            tampered.commit.log_stacking_height = h;
            let bytes = tampered.to_bytes();
            assert!(
                JaggedPcsProof::from_bytes_for_verification(&bytes).is_none(),
                "a bundle claiming log_stacking_height {h} must not decode"
            );
        }
    }

    /// The flat `offsets` must be the prefix sums of the per-round geometry,
    /// not an independent field.
    ///
    /// The row counts the jagged evaluator weighs come out of `offsets`
    /// (`build_jagged_verify_inputs`), while every pin the verifier can apply —
    /// machine widths, the key's preprocessed dimensions, the observed heights —
    /// speaks about `round_counts`. Two records of one layout, and only the
    /// second one pinned: a bundle could satisfy every pin and still be weighed
    /// over a different partition of the same dense vector.
    ///
    /// The mutations are each the minimum that separates the two records: one
    /// column's start, one chip's stated height, and the total.
    #[test]
    fn two_round_rejects_offsets_that_are_not_the_per_round_prefix_sums() {
        let (prep_views, main_views, prep, main, z_row) = small_two_rounds();
        let bundle = prove_two(&prep_views, &main_views, &prep, &main, &z_row, None);

        crate::jagged_pcs::check_canonical_packing(&bundle.packing, "control")
            .expect("the honest packing must be canonical");

        let mut shifted = bundle.packing.clone();
        shifted.offsets[1] -= 1;
        let why = crate::jagged_pcs::check_canonical_packing(&shifted, "shifted")
            .expect_err("a shifted column start must be rejected");
        assert!(why.contains("offsets[1]"), "{why}");

        let mut restated = bundle.packing.clone();
        let last = restated.round_counts.len() - 1;
        restated.round_counts[last][0].0 += 1;
        assert!(
            crate::jagged_pcs::check_canonical_packing(&restated, "restated").is_err(),
            "a row count the offsets do not agree with must be rejected"
        );

        let mut inflated = bundle.packing.clone();
        inflated.total_values += 1;
        let why = crate::jagged_pcs::check_canonical_packing(&inflated, "inflated")
            .expect_err("a total the geometry does not cover must be rejected");
        assert!(why.contains("total cells") || why.contains("sentinel"), "{why}");
    }

    /// A round is held to the geometry the verifier knows without the proof: the machine's widths with the observed heights on the
    /// main round, the verifying key's `(width, height)` on the preprocessed
    /// one.
    #[test]
    fn check_round_geometry_pins_both_dimensions() {
        use alloc::string::ToString;
        let expected = alloc::vec![
            ("Program".to_string(), 16usize, 4usize),
            ("Byte".to_string(), 8usize, 2usize),
        ];
        let honest = [(4usize, 16usize), (2usize, 8usize)];

        crate::jagged_pcs::check_round_geometry(&honest, &expected, "control")
            .expect("the honest round must pass");

        let why = crate::jagged_pcs::check_round_geometry(&honest[..1], &expected, "short")
            .expect_err("a short round must be rejected");
        assert!(why.contains("claims 1 chips"), "{why}");

        let mut wide = honest;
        wide[1].1 = 9;
        let why = crate::jagged_pcs::check_round_geometry(&wide, &expected, "wide")
            .expect_err("a restated width must be rejected");
        assert!(why.contains("columns"), "{why}");

        let mut tall = honest;
        tall[0].0 = 5;
        let why = crate::jagged_pcs::check_round_geometry(&tall, &expected, "tall")
            .expect_err("a restated row count must be rejected");
        assert!(why.contains("rows"), "{why}");

        let expected_zero = alloc::vec![("Unexercised".to_string(), 0usize, 7usize)];
        crate::jagged_pcs::check_round_geometry(&[(0, 0)], &expected_zero, "zero")
            .expect("a zero-width chip has no row count to pin");
    }

    /// **Soundness sanity** — flipping any single field of the bundle
    /// must cause the verifier to reject.  Catches whole classes of
    /// "I forgot to observe X into the challenger" bugs that pass
    /// honest-prover tests but admit forgery.
    #[test]
    fn test_jagged_rejects_tampered_proof() {
        let (traces, z_row) = mk_shard(&[(4, 16)], 0xDEAD_BEEF);
        let views = as_chip_views(&traces);
        let mut p_chal = build_challenger();
        let precomputed =
            <KoalaBearPoseidon2 as crate::config::WhirRing>::commit_multilinears(&views, None);
        p_chal.observe(precomputed.commit.original_commitment.clone());
        let r_row = r_row_suffixes(&views, &z_row);
        let rounds = [JaggedOpenRound {
            chip_traces: &views,
            r_row_per_chip: &r_row,
            claims: column_claims(&views, &z_row),
            precomputed: &precomputed,
        }];
        let bundle = prove_jagged_rounds(&rounds, &z_row, &mut p_chal);
        let widths: Vec<usize> = traces.iter().map(|(_, t)| t.width).collect();

        assert!(
            verify_main_round(&bundle, &widths, &z_row, &bundle.y_per_chip),
            "the untampered bundle must verify"
        );

        let mut tampered = bundle.clone();
        tampered.reduction.q_at_z += JaggedChallenge::ONE;
        assert!(
            !verify_main_round(&tampered, &widths, &z_row, &tampered.y_per_chip),
            "verifier must reject q_at_z tampering"
        );

        let mut tampered = bundle.clone();
        tampered.y_per_chip[0][0] += JaggedChallenge::ONE;
        assert!(
            !verify_main_round(&tampered, &widths, &z_row, &tampered.y_per_chip),
            "verifier must reject y_per_chip tampering"
        );

        let mut tampered = bundle.clone();
        tampered.whir_proof.whir_proof.final_poly[0] += JaggedChallenge::ONE;
        assert!(
            !verify_main_round(&tampered, &widths, &z_row, &tampered.y_per_chip),
            "verifier must reject final_poly tampering"
        );
    }

    /// The verifier must not take its geometry from the proof.
    ///
    /// `log_stacking_height` selects `stack_dim`, the target dimension and the
    /// WHIR configuration.  An honest commit always carries
    /// `DEFAULT_LOG_STACKING_HEIGHT`, so any other value is a prover-chosen
    /// geometry and must be refused before it is used.
    #[test]
    fn rejects_nonproduction_stacking_height() {
        let (traces, z_row) = mk_shard(&[(4, 16), (2, 8)], 0x0027_0027);
        let views = as_chip_views(&traces);
        let mut p_chal = build_challenger();
        let precomputed =
            <KoalaBearPoseidon2 as crate::config::WhirRing>::commit_multilinears(&views, None);
        p_chal.observe(precomputed.commit.original_commitment.clone());
        let r_row = r_row_suffixes(&views, &z_row);
        let rounds = [JaggedOpenRound {
            chip_traces: &views,
            r_row_per_chip: &r_row,
            claims: column_claims(&views, &z_row),
            precomputed: &precomputed,
        }];
        let bundle = prove_jagged_rounds(&rounds, &z_row, &mut p_chal);
        let widths: Vec<usize> = traces.iter().map(|(_, t)| t.width).collect();
        let opened = bundle.y_per_chip.clone();

        assert_eq!(
            bundle.commit.log_stacking_height,
            crate::jagged_pcs::DEFAULT_LOG_STACKING_HEIGHT
        );
        assert!(verify_main_round(&bundle, &widths, &z_row, &opened), "honest proof must verify");

        let prod = crate::jagged_pcs::DEFAULT_LOG_STACKING_HEIGHT;
        for h in [prod - 1, prod + 1, prod + 3] {
            let mut tampered = bundle.clone();
            tampered.commit.log_stacking_height = h;
            assert!(
                !verify_main_round(&tampered, &widths, &z_row, &opened),
                "log_stacking_height = {h} must be rejected (production is {prod})"
            );
        }
    }

    #[test]
    fn crossbind_rejects_divergent_openings() {
        let (traces, z_row) = mk_shard(&[(4, 16), (2, 8)], 0x0121_0BAD);
        let views = as_chip_views(&traces);
        let mut p_chal = build_challenger();
        let precomputed =
            <KoalaBearPoseidon2 as crate::config::WhirRing>::commit_multilinears(&views, None);
        p_chal.observe(precomputed.commit.original_commitment.clone());
        let r_row = r_row_suffixes(&views, &z_row);
        let rounds = [JaggedOpenRound {
            chip_traces: &views,
            r_row_per_chip: &r_row,
            claims: column_claims(&views, &z_row),
            precomputed: &precomputed,
        }];
        let bundle = prove_jagged_rounds(&rounds, &z_row, &mut p_chal);
        let widths: Vec<usize> = traces.iter().map(|(_, t)| t.width).collect();

        let opened_ok: Vec<Vec<JaggedChallenge>> = bundle.y_per_chip.clone();

        assert!(
            verify_main_round(&bundle, &widths, &z_row, &opened_ok),
            "honest openings must verify"
        );

        let mut opened_bad = opened_ok.clone();
        opened_bad[0][0] += JaggedChallenge::ONE;
        assert!(
            !verify_main_round(&bundle, &widths, &z_row, &opened_bad),
            "y_per_chip diverging from openings MUST be rejected by the cross-bind"
        );

        assert!(
            verify_main_round(&bundle, &widths, &z_row, &bundle.y_per_chip),
            "pre-fix baseline: with no opened-values bind the divergent proof is \
             (wrongly) accepted"
        );
    }

    /// A bundle's wire bytes round-trip, and the deserialized bundle verifies
    /// exactly as the original does.
    #[test]
    fn bundle_bytes_round_trip() {
        let (traces, z_row) = mk_shard(&[(4, 16), (2, 8), (6, 4)], 0xA11CE);
        let views = as_chip_views(&traces);
        let mut p_chal = build_challenger();
        let precomputed =
            <KoalaBearPoseidon2 as crate::config::WhirRing>::commit_multilinears(&views, None);
        p_chal.observe(precomputed.commit.original_commitment.clone());
        let r_row = r_row_suffixes(&views, &z_row);
        let rounds = [JaggedOpenRound {
            chip_traces: &views,
            r_row_per_chip: &r_row,
            claims: column_claims(&views, &z_row),
            precomputed: &precomputed,
        }];
        let bundle = prove_jagged_rounds(&rounds, &z_row, &mut p_chal);

        let bytes = bundle.to_bytes();
        let bundle2 = JaggedPcsProof::from_bytes(&bytes).expect("deserialize the bundle");
        let bytes2 = bundle2.to_bytes();
        assert_eq!(bytes, bytes2, "bundle bytes must round-trip identically");

        let widths: Vec<usize> = traces.iter().map(|(_, t)| t.width).collect();
        assert!(
            verify_main_round(&bundle, &widths, &z_row, &bundle.y_per_chip),
            "the bundle must verify"
        );
        assert!(
            verify_main_round(&bundle2, &widths, &z_row, &bundle2.y_per_chip),
            "the deserialized bundle must verify identically"
        );
    }

    #[test]
    fn g_host_hash_bind_roundtrip() {
        use crate::jagged_pcs::jagged::PackingMeta;
        let column_counts: Vec<usize> = vec![2, 1, 3, 0];
        let offsets: Vec<usize> = vec![0, 3, 6, 11, 13, 15, 17];
        let total_values = 17usize;
        let packing = PackingMeta {
            offsets,
            total_values,
            log_dense_size: (total_values.next_power_of_two()).trailing_zeros() as usize,
            column_counts: column_counts.clone(),
            round_counts: Vec::new(),
            padding_heights: Vec::new(),
        };

        let (row_counts, col_counts) = jagged_counts_from_packing(&packing);
        assert_eq!(col_counts, column_counts);
        assert_eq!(row_counts, vec![3usize, 5, 2, 0], "row_counts derivation");

        let raw_root: [JaggedVal; 8] =
            core::array::from_fn(|i| JaggedVal::from_u32((i as u32 + 1) * 7));

        let hash = jagged_geometry_hash(&row_counts, &col_counts);
        let modified = jagged_hash_bind_modified(raw_root, &row_counts, &col_counts);
        let modified_from_packing = jagged_hash_bind_from_packing(raw_root, &packing);

        tracing::info!("[G-HOST] raw_root      = {raw_root:?}");
        tracing::info!("[G-HOST] geometry_hash = {hash:?}");
        tracing::info!("[G-HOST] modified      = {modified:?}");
        tracing::info!(
            "[G-HOST] len(=col_counts.len())={} row_counts={row_counts:?} col_counts={col_counts:?}",
            col_counts.len()
        );

        assert_eq!(modified, modified_from_packing, "from_packing must match explicit");

        assert!(
            jagged_hash_bind_verify(raw_root, modified, &packing),
            "G-host: host re-bind must accept the honest modified digest"
        );

        {
            let mut bad = packing.clone();
            bad.offsets[1] = 4;
            assert!(
                !jagged_hash_bind_verify(raw_root, modified, &bad),
                "G-host: a tampered row_count MUST fail the re-bind"
            );
        }
        {
            let mut bad = packing.clone();
            bad.column_counts[0] = 3;
            assert!(
                !jagged_hash_bind_verify(raw_root, modified, &bad),
                "G-host: a tampered column_count MUST fail the re-bind"
            );
        }
        {
            let mut rc2 = row_counts.clone();
            let mut cc2 = col_counts.clone();
            rc2.push(0);
            cc2.push(0);
            let h2 = jagged_geometry_hash(&rc2, &cc2);
            assert_ne!(
                hash, h2,
                "G-host: the len prefix MUST distinguish different-length geometries"
            );
        }
    }
}
