use p3_challenger::{CanObserve, CanSample, FieldChallenger};
use p3_commit::{Pcs, PolynomialSpace};
use p3_field::{ExtensionField, Field, PrimeField};
use serde::{de::DeserializeOwned, Serialize};

pub type PcsError<SC> = <<SC as StarkGenericConfig>::Pcs as Pcs<
    <SC as StarkGenericConfig>::Challenge,
    <SC as StarkGenericConfig>::Challenger,
>>::Error;

pub type Domain<SC> = <<SC as StarkGenericConfig>::Pcs as Pcs<
    <SC as StarkGenericConfig>::Challenge,
    <SC as StarkGenericConfig>::Challenger,
>>::Domain;

pub type Val<SC> = <Domain<SC> as PolynomialSpace>::Val;

pub type PackedVal<SC> = <Val<SC> as Field>::Packing;

pub type Com<SC> = <<SC as StarkGenericConfig>::Pcs as Pcs<
    <SC as StarkGenericConfig>::Challenge,
    <SC as StarkGenericConfig>::Challenger,
>>::Commitment;

pub type OpeningProof<SC> = <<SC as StarkGenericConfig>::Pcs as Pcs<
    <SC as StarkGenericConfig>::Challenge,
    <SC as StarkGenericConfig>::Challenger,
>>::Proof;

pub type OpeningError<SC> = <<SC as StarkGenericConfig>::Pcs as Pcs<
    <SC as StarkGenericConfig>::Challenge,
    <SC as StarkGenericConfig>::Challenger,
>>::Error;

pub type Dom<SC> = <<SC as StarkGenericConfig>::Pcs as Pcs<
    <SC as StarkGenericConfig>::Challenge,
    <SC as StarkGenericConfig>::Challenger,
>>::Domain;

pub type PcsProverData<SC> = <<SC as StarkGenericConfig>::Pcs as Pcs<
    <SC as StarkGenericConfig>::Challenge,
    <SC as StarkGenericConfig>::Challenger,
>>::ProverData;

pub type Challenge<SC> = <SC as StarkGenericConfig>::Challenge;
pub type Challenger<SC> = <SC as StarkGenericConfig>::Challenger;

pub type PackedChallenge<SC> =
    <<SC as StarkGenericConfig>::Challenge as ExtensionField<Val<SC>>>::ExtensionPacking;

pub trait StarkGenericConfig: 'static + Send + Sync + Serialize + DeserializeOwned + Clone {
    /// Blake3 recursion adds chips and needs wider main commitments.
    const BLAKE3_RECURSION: bool = false;

    type Val: PrimeField + p3_field::PrimeField32 + p3_field::TwoAdicField + 'static;
    type Domain: PolynomialSpace<Val = Self::Val> + Sync;

    /// The PCS that commits to trace polynomials.
    type Pcs: Pcs<Self::Challenge, Self::Challenger, Domain = Self::Domain>
        + Sync
        + ZeroCommitment<Self>;

    /// The field from which most random challenges are drawn.
    type Challenge: ExtensionField<Self::Val> + p3_field::BasedVectorSpace<Self::Val> + 'static;

    /// The challenger (Fiat-Shamir) implementation used.
    ///
    /// The declaration-position bounds elaborate at every `SC:
    /// StarkGenericConfig` site (the reference keeps its capability floor on
    /// the config trait's associated types the same way), so shard-prover
    /// signatures don't repeat them.  Every config is KoalaBear-based, so the
    /// jagged-field capabilities hold for all of them.
    type Challenger: FieldChallenger<Val<Self>>
        + CanObserve<<Self::Pcs as Pcs<Self::Challenge, Self::Challenger>>::Commitment>
        + CanSample<Self::Challenge>
        + FieldChallenger<crate::jagged_pcs::JaggedVal>
        + p3_challenger::GrindingChallenger<Witness = crate::jagged_pcs::JaggedVal>
        + Clone
        + Sync
        + 'static;

    /// Get the PCS used by this configuration.
    fn pcs(&self) -> &Self::Pcs;

    /// Initialize a new challenger.
    fn challenger(&self) -> Self::Challenger;

    /// The WHIR preprocessed-commit for this config, if it has one.  Commits
    /// the preprocessed traces via the jagged WHIR path (no two-adic coset
    /// LDE) and returns the commitment directly.  `StarkMachine::setup` uses it
    /// whenever it is defined -- there is no height threshold and no opt-in
    /// flag.
    ///
    /// The default is `None`, which keeps the two-adic `pcs.commit`.  That is
    /// what the test-only `KoalaBearPoseidon2Inner` / `KoalaBearPoseidon2D5`
    /// configs use; the two production configs (`KoalaBearPoseidon2` and the
    /// wrap `KoalaBearPoseidon2Outer`) both override it, so the production
    /// setup path never takes the `None` branch.
    fn prep_commit(
        named_preprocessed_traces: &[(String, p3_matrix::dense::RowMajorMatrix<Val<Self>>)],
        pin: Option<crate::jagged::AreaPin>,
    ) -> Com<Self>;

    /// The PRECOMPUTED preprocessed commit: the commitment together with the
    /// WHIR prover data (codeword + Merkle tree) and the jagged packing.
    ///
    /// [`prep_commit`](Self::prep_commit) throws all of that away and keeps only
    /// the root, which is enough to OBSERVE the preprocessed commitment but not
    /// to OPEN it.  `setup` retains both: the commit goes into the verifying
    /// key and the data into the proving key
    /// (`StarkProvingKey::preprocessed_data`), and the preprocessed traces are
    /// opened as their OWN ROUND of every shard proof
    /// (`[preprocessed_commit, main_commitment]`).
    ///
    /// Committed once per program, NOT once per shard.
    type PrepPrecomputed: PrepCommitRoot<Self> + Send + Sync + 'static;

    /// Build the precomputed preprocessed commit.  Deterministic in its input,
    /// so a key that was deserialized without it can rebuild it on demand.
    /// The preprocessed round is opened at the same shard point as main, so it
    /// must be committed in the same (natural) row order as main; a
    /// bit-reversed preprocessed commit fails the preprocessed reduction.
    fn prep_precompute(
        named_preprocessed_traces: &[(String, p3_matrix::dense::RowMajorMatrix<Val<Self>>)],
        pin: Option<crate::jagged::AreaPin>,
    ) -> Self::PrepPrecomputed;
}

/// Read the commitment root out of a config's
/// [`PrepPrecomputed`](StarkGenericConfig::PrepPrecomputed).
///
/// The precomputed value is opaque to generic code, but `setup` must publish its
/// root as the verifying key's preprocessed commitment — this is the one thing
/// generic code needs from it.
pub trait PrepCommitRoot<SC: StarkGenericConfig> {
    /// The commitment this precompute produced — byte-identical to what
    /// [`StarkGenericConfig::prep_commit`] would return for the same traces.
    fn commit_root(&self) -> Com<SC>;
}

pub trait ZeroCommitment<SC: StarkGenericConfig> {
    fn zero_commitment(&self) -> Com<SC>;
}

/// Selects the WHIR jagged-PCS
/// MMCS (and hence the commitment-hash family) and the WHIR schedule for a
/// given STARK config.
///
/// `Val<Self>`/`Challenge<Self>` stay KoalaBear / KoalaBear⁴ for *both* the
/// inner (Poseidon2-KoalaBear) and the wrap (OuterSC, Poseidon2-BN254) paths
/// — only the challenger + Merkle-commitment hash vary by context.  This
/// trait is the single source of truth for the dispatch (no runtime
/// `TypeId` gates in `prover.rs` / `shard_level/*`).
///
/// * Inner (`KoalaBearPoseidon2`, the default core/compress/shrink config):
///   `WhirMmcs = JaggedMmcs` (Poseidon2-KoalaBear Merkle).
/// * Wrap (`KoalaBearPoseidon2Outer`): `WhirMmcs = OuterValMmcs`
///   (Poseidon2-BN254 Merkle, `Commitment = Hash<KoalaBear, Bn254, 1>`).
///   `whir_mmcs()` builds that MMCS so the generic jagged-WHIR cores
///   (`commit_jagged_whir_generic` / `open_jagged_whir_rounds_generic` /
///   `verify_jagged_whir_rounds`) run over it.  See the impl
///   in `crates/recursion/core/src/stark/config.rs` (zkm-pcs cannot import
///   OuterSC — the recursion-core crate depends on stark, not vice versa).
///
/// Both rings run jagged-WHIR.  The higher-level jagged bundle / 8-felt digest
/// stack (`JaggedPcsProof`, `prove_shard_with_data`'s
/// `main_commitment: [Val; 8]`) is still concrete rather than generic over
/// `WhirMmcs::Commitment`; genericizing it is what would let `whir_mmcs()` be
/// consumed directly.
pub trait WhirRing: StarkGenericConfig {
    /// Borrow this config's [`PrepPrecomputed`](StarkGenericConfig::PrepPrecomputed)
    /// as the concrete jagged commit the WHIR prove path opens.
    ///
    /// `PrepPrecomputed` has to stay opaque on `StarkGenericConfig`, because
    /// `setup` is generic over configs that know nothing about WHIR — but
    /// every implementor IS a `PrecomputedJaggedCommitGeneric<Self::WhirMmcs>`,
    /// and the shard prover (which is `WhirRing`-bounded) needs it as
    /// exactly that to open the preprocessed round against the vk's commitment.
    fn prep_open_data(
        prep: &Self::PrepPrecomputed,
    ) -> &crate::jagged_pcs::jagged::PrecomputedJaggedCommitGeneric<Self::WhirMmcs>;

    /// The WHIR schedule this ring commits, opens and verifies under
    /// ([`crate::whir::jagged::WhirProfile`]).  A stage's ring type fixes it,
    /// so the verifier of a stage never reads the schedule off a proof.
    const WHIR_PROFILE: crate::whir::jagged::WhirProfile = crate::whir::jagged::WhirProfile::Core;

    /// The ring's schedule at stacking height `log_stacking_height`.
    fn whir_config(log_stacking_height: usize) -> crate::whir::config::WhirConfig {
        crate::whir::jagged::whir_config_for_profile(Self::WHIR_PROFILE, log_stacking_height)
    }

    /// The MMCS (Merkle commitment scheme over `Val<Self>` = KoalaBear) used by
    /// the WHIR jagged-PCS for this config.  Inner = Poseidon2-KoalaBear;
    /// wrap = Poseidon2-BN254 (`Commitment = Hash<KoalaBear, Bn254, 1>`).
    ///
    /// `Commitment`/`Proof` carry `Serialize + Deserialize` so the
    /// generic bundle's `to_bytes()` is callable directly from the shard prover
    /// (the wrap `EvaluationProof::Bytes` path).  These are associated-type
    /// bounds (implied at every `SC: WhirRing` site).  The `SC::Challenger`
    /// capability bounds the generic WHIR prover needs are NOT expressible
    /// as implied bounds, so they live on the shard-prover call chain instead
    /// (see `prove_trusted_evaluations`).
    type WhirMmcs: p3_commit::Mmcs<Val<Self>, Commitment: Clone>
        + p3_commit::Mmcs<
            crate::jagged_pcs::JaggedVal,
            Commitment: Clone
                            + Send
                            + Sync
                            + 'static
                            + serde::Serialize
                            + for<'d> serde::Deserialize<'d>,
            Proof: serde::Serialize + for<'d> serde::Deserialize<'d>,
            ProverData<p3_matrix::dense::RowMajorMatrix<crate::jagged_pcs::JaggedVal>>: Send
                                                                                            + Sync
                                                                                            + 'static,
        > + Clone
        // `'static` so the DEFAULT `commit_multilinears` body (which hands the
        // MMCS to the generic WHIR commit) typechecks at the trait level;
        // both rings are concrete `'static` types, so this is a no-op.
        + 'static;

    /// Construct the WHIR MMCS for this config (perm + hash + compress).
    fn whir_mmcs() -> Self::WhirMmcs;

    /// Does the verifying key's commitment EQUAL the raw root the WHIR open
    /// authenticates a preceding round against?
    ///
    /// The two rings store different things under `vk.commit`, so the question
    /// only has a direct answer on one of them:
    ///
    /// * OUTER — `commit_root` returns `commit.original_commitment` unmixed
    ///   (`recursion/core/src/stark/config.rs`), so key and root are the same
    ///   value of the same type and the comparison is a plain equality:
    ///   `Some(vk_commit == raw)`.
    /// * INNER — the key holds `compress([raw, hash(counts)])`
    ///   (`kb31_poseidon2.rs`), so no equality against `raw` can hold; `None`,
    ///   and the caller re-derives the bound form instead (which pins the
    ///   round's geometry as well as its root).
    ///
    /// Answered per ring rather than by relabelling `Com<Self>` at the call
    /// site: the two types coincide only on the outer ring, and that is a fact
    /// each implementor knows concretely and no caller can establish.
    fn vk_commit_is_preceding_root(
        _vk_commit: &crate::Com<Self>,
        _raw: &<Self::WhirMmcs as p3_commit::Mmcs<crate::jagged_pcs::JaggedVal>>::Commitment,
    ) -> Option<bool> {
        None
    }

    /// Per-ring projection of the WHIR commitment to 8 KoalaBear felts
    /// for the `[F;8] main_commitment` FS observe (host path). Inner = MerkleCap
    /// root[0]; outer = deterministic projection of the BN254 commit.
    fn digest_felts(
        commit: &<Self::WhirMmcs as p3_commit::Mmcs<crate::jagged_pcs::JaggedVal>>::Commitment,
    ) -> [crate::jagged_pcs::JaggedVal; 8];

    /// Ring-native jagged WHIR commit: build the WHIR commit over
    /// this ring's [`Self::WhirMmcs`] — no free-fn indirection.
    /// Inner (`KoalaBearPoseidon2`) commits over the Poseidon2-KoalaBear
    /// `JaggedMmcs`; the wrap ring over the Poseidon2-BN254 `OuterValMmcs`
    /// so the commitment is the BN254 root.  The DFT is over KoalaBear for
    /// BOTH rings (Val == KoalaBear everywhere).  No challenger observe
    /// (the caller surfaces the commitment).
    ///
    /// The DEFAULT body is [`commit_multilinears_default`], and no configuration but
    /// the zk compress configuration (feature `zk`) overrides it, so the per-configuration
    /// variation is otherwise entirely in the associated `WhirMmcs` /
    /// `whir_mmcs()` / `WHIR_PROFILE`. There is no `StarkGpuProver` override
    /// of it -- the device path commits through its own separate hook.
    ///
    /// The returned `commit` is the WHIR root, `whir_data` the WHIR tree, and
    /// `prover_data` keeps the interleaved MLEs the step-4 reduction reads.  The
    /// AREA PIN (`Some(target_log)` on a compress commit pins
    /// `log_dense_size` to `max(natural, target_log)`; `None` = NATURAL
    /// own-area packing).
    fn commit_multilinears(
        chip_traces: &[crate::jagged_pcs::jagged::ChipTraceView],
        pin: Option<crate::jagged::AreaPin>,
    ) -> crate::jagged_pcs::jagged::PrecomputedJaggedCommitGeneric<Self::WhirMmcs> {
        commit_multilinears_default::<Self>(chip_traces, pin)
    }

    /// [`Self::commit_multilinears`] for the MAIN round of a shard, which the
    /// shard prover ([`crate::shard_level::prover::commit_traces`]) calls; the
    /// preprocessed round goes through `prep_precompute`.  The two coincide
    /// on every configuration but the zk compress configuration, whose main round alone carries
    /// the randomness that hides the opening (feature `zk`,
    /// [`crate::whir::zk`]).
    fn commit_main_multilinears(
        chip_traces: &[crate::jagged_pcs::jagged::ChipTraceView],
        pin: Option<crate::jagged::AreaPin>,
    ) -> crate::jagged_pcs::jagged::PrecomputedJaggedCommitGeneric<Self::WhirMmcs> {
        Self::commit_multilinears(chip_traces, pin)
    }

    /// Ring-native jagged WHIR OPEN — the prove-side counterpart of
    /// [`Self::commit_multilinears`], and the reason
    /// [`crate::shard_level::prover::prove_trusted_evaluations`] needs no
    /// runtime type test to pick a jagged open.
    ///
    /// The open must run over the ring's OWN `Self::WhirMmcs` and
    /// `Self::Challenger`, and it must produce the matching
    /// [`crate::shard_level::shard_proof::EvaluationProof`] shape: the inner
    /// (KoalaBear/Poseidon2) rings emit a concrete `Bundle`, the wrap ring
    /// emits `Bytes` (an rmp-serialized `JaggedPcsProofGeneric<
    /// OuterValMmcs>`, which has no concrete slot in the enum).  Dispatching
    /// that on `Self` puts the choice where the concrete types are known.
    ///
    /// Unlike `commit_multilinears` this is a required method, NOT a
    /// default, so the `Self::Challenger` capability bounds the generic
    /// WHIR prover needs (`FieldChallenger` / `GrindingChallenger` /
    /// `CanObserve<WhirRingCommitment<Self>>`) are discharged INSIDE each concrete
    /// impl instead of propagating up the whole shard-prover call chain.
    ///
    /// Every round's `precomputed` commit is built by `commit_traces` before
    /// the open and handed over — the open itself must NOT observe the
    /// WHIR commit in-band: the verifier uses
    /// `verify_jagged_no_observe`, so an in-band observe here is a
    /// transcript desync no green test suite can see.
    ///
    /// Opens the jagged PCS over one or more commitment ROUNDS at the shared
    /// `z_row`, each round's commit, traces and claims kept together.  One
    /// round is a main-only proof; two are `[preprocessed, main]`.
    fn prove_jagged_open(
        z_row: &[crate::InnerChallenge],
        rounds: alloc::vec::Vec<crate::jagged_pcs::jagged::JaggedOpenRound<'_, Self::WhirMmcs>>,
        challenger: &mut Self::Challenger,
    ) -> crate::shard_level::shard_proof::EvaluationProof;

    /// [`Self::prove_jagged_open`] with the shard's claims on the zk mask
    /// region ([`crate::zk_mask`]), which only the zk compress configuration's opening
    /// binds; every other configuration ignores them.
    fn prove_jagged_open_zk(
        z_row: &[crate::InnerChallenge],
        rounds: alloc::vec::Vec<crate::jagged_pcs::jagged::JaggedOpenRound<'_, Self::WhirMmcs>>,
        zk_claims: &[crate::zk_mask::ZkCellClaim<crate::InnerChallenge>],
        challenger: &mut Self::Challenger,
    ) -> crate::shard_level::shard_proof::EvaluationProof {
        let _ = zk_claims;
        Self::prove_jagged_open(z_row, rounds, challenger)
    }
}

/// The WHIR jagged-PCS commitment type for a `WhirRing`
/// config — `<SC::WhirMmcs as Mmcs<JaggedVal>>::Commitment`.  Exposed so
/// downstream crates (e.g. `zkm-core-machine`, which does not depend on
/// `p3-commit`) can name the `CanObserve<..>` bound the static outer WHIR
/// open threads through the shard-prover call chain.
pub type WhirRingCommitment<SC> =
    <<SC as WhirRing>::WhirMmcs as p3_commit::Mmcs<crate::jagged_pcs::JaggedVal>>::Commitment;

/// The univariate FRI commitment the chip fixtures prove under: the inner
/// ring's KoalaBear Poseidon2 Merkle tree over a two-adic FRI, the shape
/// `p3_uni_stark` expects of a configuration, which the jagged commitment of
/// the proof system is not.
pub type UniPcs = p3_fri::TwoAdicFriPcs<
    crate::InnerVal,
    p3_dft::Radix2DitParallel<crate::InnerVal>,
    crate::InnerValMmcs,
    p3_commit::ExtensionMmcs<crate::InnerVal, crate::InnerChallenge, crate::InnerValMmcs>,
>;

/// The configuration of the single-AIR chip fixtures (`uni_stark_prove`); a
/// test fixture that no stage of the proof system goes through.
pub type UniConfig =
    p3_uni_stark::StarkConfig<UniPcs, crate::InnerChallenge, crate::InnerChallenger>;

/// A [`UniConfig`] at blowup 2 with 100 queries and no proof of work.
#[must_use]
pub fn uni_config() -> UniConfig {
    let perm = crate::inner_perm();
    let hash = crate::InnerHash::new(perm.clone());
    let compress = crate::InnerCompress::new(perm.clone());
    let val_mmcs = crate::InnerValMmcs::new(hash, compress, 0);
    let challenge_mmcs = p3_commit::ExtensionMmcs::new(val_mmcs.clone());
    let fri_params = p3_fri::FriParameters {
        log_blowup: 1,
        log_final_poly_len: 0,
        max_log_arity: 1,
        num_queries: 100,
        batch_proof_of_work_bits: 0,
        commit_proof_of_work_bits: 0,
        query_proof_of_work_bits: 0,
        mmcs: challenge_mmcs,
    };
    let pcs =
        p3_fri::TwoAdicFriPcs::new(p3_dft::Radix2DitParallel::default(), val_mmcs, fri_params);
    p3_uni_stark::StarkConfig::new(pcs, crate::InnerChallenger::new(perm))
}

/// The stacked input of a jagged commit, the part of
/// [`WhirRing::commit_multilinears`] before anything is committed: the
/// packing, the dense polynomial's `DEFAULT_BATCH_SIZE`-wide interleaves and
/// the round's geometry.
pub struct JaggedCommitInput {
    pub packing: crate::jagged::JaggedPacking<crate::InnerVal>,
    pub interleaved_mles: Vec<std::sync::Arc<crate::whir::mle::Mle<crate::jagged_pcs::JaggedVal>>>,
    pub chip_dims: Vec<(usize, u32)>,
    pub area: usize,
    pub log_stacking_height: u32,
}

/// Pack `chip_traces` as one dense jagged polynomial under `pin`, a round
/// without a pin rounded up by `rounding`, and stack it into stripes of
/// `2^DEFAULT_LOG_STACKING_HEIGHT`.
pub fn jagged_commit_input(
    chip_traces: &[crate::jagged_pcs::jagged::ChipTraceView],
    pin: Option<crate::jagged::AreaPin>,
    rounding: crate::jagged::BlockRounding,
) -> JaggedCommitInput {
    use p3_matrix::dense::RowMajorMatrix;

    let mut packing =
        crate::jagged::compute_jagged_metadata_pinned::<crate::InnerVal>(chip_traces, pin);
    if pin.is_none() {
        packing.dense_len = rounding.dense_len(
            packing.total_values,
            crate::jagged_pcs::DEFAULT_LOG_STACKING_HEIGHT as usize,
        );
    }
    if packing.dense_len == 0 {
        packing.dense_len = 1;
    }
    let dense_q =
        crate::jagged::materialize_dense_jagged::<crate::InnerVal>(chip_traces, packing.dense_len);
    assert_eq!(
        dense_q.len(),
        packing.dense_len,
        "materialize_dense_jagged produced {} cells for a dense_len of {}",
        dense_q.len(),
        packing.dense_len,
    );
    let dense_traces = alloc::vec![(
        alloc::string::String::from("<jagged-dense>"),
        RowMajorMatrix::new(dense_q, 1)
    )];

    let (mles, chip_dims) = crate::jagged_pcs::chips_to_mles_owned(dense_traces);
    let total_entries: usize = mles.iter().map(|m| m.guts().total_len()).sum();
    let log_stacking_height = crate::jagged_pcs::pick_log_stacking_height(total_entries);
    let area = total_entries.next_multiple_of(1usize << log_stacking_height);
    let interleaved_mles = crate::whir::stripes::interleave_multilinears_with_fixed_rate(
        crate::jagged_pcs::DEFAULT_BATCH_SIZE,
        mles,
        log_stacking_height,
    );
    JaggedCommitInput { packing, interleaved_mles, chip_dims, area, log_stacking_height }
}

/// The default body of [`WhirRing::commit_multilinears`]: the jagged commit
/// of [`jagged_commit_input`] under `R`'s MMCS and schedule.
pub fn commit_multilinears_default<R: WhirRing>(
    chip_traces: &[crate::jagged_pcs::jagged::ChipTraceView],
    pin: Option<crate::jagged::AreaPin>,
) -> crate::jagged_pcs::jagged::PrecomputedJaggedCommitGeneric<R::WhirMmcs> {
    let input = jagged_commit_input(chip_traces, pin, R::WHIR_PROFILE.block_rounding());
    let dft = std::sync::Arc::new(crate::jagged_pcs::JaggedDft::default());
    let cfg = R::whir_config(input.log_stacking_height as usize);
    let (commit, whir_data) = crate::whir::jagged::commit_jagged_whir_from_stripes::<
        R::WhirMmcs,
        crate::jagged_pcs::JaggedDft,
    >(
        &input.interleaved_mles,
        input.chip_dims.clone(),
        input.area,
        input.log_stacking_height,
        R::whir_mmcs(),
        dft,
        cfg,
    );
    let prover_data = crate::jagged_pcs::JaggedProverData::new(
        input.interleaved_mles,
        input.chip_dims,
        input.area,
        input.log_stacking_height,
    );
    crate::jagged_pcs::jagged::PrecomputedJaggedCommitGeneric {
        packing: input.packing,
        commit,
        prover_data,
        whir_data,
        fixed_pad_columns: pin.map(|p| p.pad_columns),
    }
}
