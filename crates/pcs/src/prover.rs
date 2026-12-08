use core::fmt::Display;
use serde::{de::DeserializeOwned, Serialize};
use std::{error::Error, time::Instant};

use p3_air::Air;
use p3_challenger::CanObserve;
use p3_field::{PrimeCharacteristicRing, PrimeField32};
use p3_matrix::{dense::RowMajorMatrix, Matrix};
use p3_maybe_rayon::prelude::*;
use p3_uni_stark::SymbolicAirBuilder;

use super::{
    Com, OpeningProof, StarkGenericConfig, StarkMachine, StarkProvingKey, Val,
    VerifierConstraintFolder,
};
use crate::{
    air::MachineAir, lookup::LookupBuilder, opts::ZKMCoreOpts, record::MachineRecord, Challenger,
    DebugConstraintBuilder, MachineChip, MachineProof, MainTraceData, PcsProverData,
    ProverConstraintFolder, ShardProof, StarkVerifyingKey, WhirRing,
};

/// Wrap raw per-chip main traces into the name-keyed `PaddedMle` store
/// ([`ShardData::main_traces`]).
///
/// The map-shaped form of [`into_padded`], which is THE single definition of
/// the wrap -- every `ShardData` construction site (host `open`, the ziren-gpu
/// core and pipeline drivers) reaches one or the other, so the two cannot
/// drift.
///
/// `names` and `traces` are parallel, in chip-index order. Each owned trace is
/// MOVED into its `Arc<Mle>` via the zero-copy `Mle::from_row_major` (the Mle's
/// layout is identical to `RowMajorMatrix{values,width}`), so no trace cell is
/// copied. A width-0 chip (device-resident / unexercised) has no host cells to
/// wrap and maps to a fully-virtual `dummy` — an empty `inner` is THE
/// "no host trace data" discriminator (and the `real_trace_ref` invariant).
///
/// Every entry is padded to the SAME `max_log_row_count`, so a consumer reads
/// the shard cube back off any entry via `PaddedMle::num_variables`.
///
/// Name-keying preserves order: the chip set is committed and observed in
/// alphabetical (BTreeMap) order, so `names` is already name-sorted.
///
/// `heights` supplies the per-chip DEVICE trace height (by chip name) for the
/// width-0 (device-resident / unexercised) chips whose host trace is empty and
/// so carries no row count.  When a width-0 chip has a `Some(height)` here, it
/// is BAKED into the dummy via
/// [`crate::multilinear::PaddedMle::dummy_with_height`] and read back through
/// `metadata_height()`.  The caller MUST source `heights(name)` from the same
/// device matrix height the per-shard provider reports, so the baked value
/// equals the provider value for every chip.  A host (`CpuProver`) caller with
/// no device traces passes `|_| None`, so every width-0 chip stays a plain
/// `dummy`.
/// Wrap one raw chip trace at `cube`, moving its cells rather than copying.
///
/// A width-0 chip (device-resident or unexercised) has no host cells and maps
/// to a fully-virtual `dummy`; an empty `inner` is THE "no host trace data"
/// discriminator.
pub fn into_padded<F: p3_field::Field>(
    mat: RowMajorMatrix<F>,
    cube: u32,
    baked_height: Option<usize>,
) -> crate::multilinear::PaddedMle<F> {
    if mat.width == 0 {
        match baked_height {
            Some(h) => crate::multilinear::PaddedMle::dummy_with_height(
                cube,
                crate::multilinear::Padding::Constant(F::ZERO, 0),
                h,
            ),
            None => crate::multilinear::PaddedMle::dummy(
                cube,
                crate::multilinear::Padding::Constant(F::ZERO, 0),
            ),
        }
    } else {
        let mle = std::sync::Arc::new(crate::whir::mle::Mle::from_row_major(mat));
        crate::multilinear::PaddedMle::padded_with_zeros(mle, cube)
    }
}

pub fn named_padded_traces<F, N, T, H>(
    names: N,
    traces: T,
    max_log_row_count: u32,
    heights: H,
) -> crate::traces::Traces<F>
where
    F: p3_field::Field,
    N: IntoIterator<Item = String>,
    T: IntoIterator<Item = RowMajorMatrix<F>>,
    H: Fn(&str) -> Option<usize>,
{
    crate::traces::Traces {
        named_traces: names
            .into_iter()
            .zip(traces)
            .map(|(name, t)| {
                let baked = heights(&name);
                (name, into_padded(t, max_log_row_count, baked))
            })
            .collect(),
    }
}

/// Data bundle for [`crate::shard_level::prover::prove_shard_with_data`]:
/// the shard's chips, traces, and public values, plus the precomputed
/// preprocessed commit and the optionally retained commit-time main commitment.
pub struct ShardData<'a, SC, A>
where
    SC: StarkGenericConfig + crate::WhirRing,
    A: MachineAir<Val<SC>>,
{
    /// The shard's chips.
    pub chips: &'a [&'a MachineChip<SC, A>],
    /// The main round's area pin: the program's pin class, from the proving
    /// key's `main_pin` (`None` = natural, the core machine).
    pub main_pin: Option<crate::jagged::AreaPin>,
    /// The proving key's preprocessed traces.
    pub preprocessed_traces: &'a [crate::multilinear::PaddedMle<Val<SC>>],
    /// The shard's main traces as name-keyed
    /// [`crate::multilinear::PaddedMle`]s.
    ///
    /// The raw `RowMajorMatrix` -> `Arc<Mle>` wrap is done ONCE at the
    /// construction site (the owned trace is MOVED in via the zero-copy
    /// `Mle::from_row_major`), so every consumer receives the store ready-made
    /// instead of re-deriving it. Each entry is padded to the SAME shard cube,
    /// so `num_variables()` reads the cube back off any entry.
    ///
    /// Map (name) order already equals the `chips` slice order: the chip set
    /// is committed and observed in alphabetical order — `commit()`'s
    /// name-order re-sort builds `chip_ordering`, and `shard_chips_ordered`
    /// replays it.
    pub main_traces: crate::traces::Traces<Val<SC>>,
    /// The shard's public values.
    pub public_values: Vec<Val<SC>>,
    /// The PRECOMPUTED preprocessed commit, built once by `setup` and held in
    /// the proving key (`StarkProvingKey::preprocessed_data`).
    ///
    /// The preprocessed traces are opened as their own ROUND of every shard
    /// proof, against `vk.preprocessed_commit`, so the shard needs the
    /// committed data — not just the traces — to produce that round.
    /// Borrowed: the same commit serves every shard.
    pub preprocessed_commit_data:
        &'a crate::jagged_pcs::jagged::PrecomputedJaggedCommitGeneric<SC::WhirMmcs>,
    /// The commit-time jagged commitment retained by `commit()`.  `Some` =>
    /// the driver CONSUMES it (digest observed, precompute opened); `None` =>
    /// the commit is built inside the prove pass (identical value).
    pub commit_data: Option<RetainedJaggedCommit<SC>>,
    /// The chip sets of the trace rounds committed before the main round, in
    /// order: the shard's chips named in a set commit in a round of their own,
    /// ahead of the rest. A shard has at most one, the machine's global round
    /// ([`crate::StarkMachine::global_round`]); empty = a single main round.
    pub preceding_rounds: &'a [&'a std::collections::BTreeSet<String>],
    /// The cross-shard challenge the shard's global-scope lookups use;
    /// its digest `h_star` opens the transcript. `None` when the shard has
    /// no global lookups.
    pub global_challenge: Option<
        &'a crate::logup_gkr::GlobalChallenge<Val<SC>, <SC as StarkGenericConfig>::Challenge>,
    >,
    /// The machine's row cube: every trace is padded to
    /// `2^max_log_row_count` rows.
    pub max_log_row_count: usize,
}

/// What `commit()` retains for the shard prove — the jagged hash-bind digest
/// (the transcript's `main_commitment`) and the precomputed WHIR commit
/// (codewords + tree + packing).
pub struct RetainedJaggedCommit<SC>
where
    SC: StarkGenericConfig + crate::WhirRing,
{
    /// The jagged hash-bind digest the Stage-1 prologue observes.
    pub main_commitment: [Val<SC>; 8],
    /// The precomputed WHIR commit consumed by the jagged open.
    pub precomputed: crate::jagged_pcs::jagged::PrecomputedJaggedCommitGeneric<SC::WhirMmcs>,
    /// GPU-only: the device dense-Q channel threaded to
    /// `prove_trusted_evaluations_gpu` (type-erased so the host crate needs
    /// no device types; `None` on the CPU prover).
    pub device_dense_q: Option<Box<dyn core::any::Any + Send + Sync>>,
    /// CPU-only: the shard's name-keyed trace-MLE store, built once at
    /// `commit()` (the matrices move in via the zero-copy
    /// `Mle::from_row_major`) and consumed by `open()` — the commit and
    /// the prove read the same cells.  `None` on device provers (their
    /// traces are device-resident).
    pub main_store: Option<crate::traces::Traces<Val<SC>>>,
    /// The trace rounds committed before the main round above, in order, each
    /// built over its own chips alone; the main round then holds every other
    /// chip. A shard has at most one, its global round.
    pub preceding: Vec<RetainedRound<SC>>,
}

/// One committed trace round: the hash-bound digest the prologue observes and
/// the precomputed commit the jagged open consumes.
pub struct RetainedRound<SC>
where
    SC: StarkGenericConfig + crate::WhirRing,
{
    /// The hash-bound digest of the round.
    pub commitment: [Val<SC>; 8],
    /// The precomputed WHIR commit of the round.
    pub precomputed: crate::jagged_pcs::jagged::PrecomputedJaggedCommitGeneric<SC::WhirMmcs>,
    /// GPU-only: the round's device dense, as in
    /// [`RetainedJaggedCommit::device_dense_q`]; `None` on the CPU prover.
    pub device_dense_q: Option<Box<dyn core::any::Any + Send + Sync>>,
}

/// The polynomial-commitment component of a shard prover.
///
/// Three things belong to the commitment scheme rather than to the prover that
/// drives it: the storage one committed main trace lives in, the prover-side
/// data the commit retains for the open to consume, and the error either can
/// fail with.  Naming them together here means the prover trait names none of
/// them individually — exchanging the component exchanges all three at once,
/// which is what a backend swap actually is.
pub trait ShardPcsProver<SC: StarkGenericConfig>: 'static + Send + Sync {
    /// Storage for one committed main trace.
    type Matrix: Matrix<SC::Val>;

    /// What the commit retains for the open.
    type ProverData;

    /// What a commit or an open can fail with.
    type Error: Error + Send + Sync;
}

/// The committed main-trace bundle produced and consumed by a PCS component.
pub type PcsMainTraceData<SC, PCS> =
    MainTraceData<SC, <PCS as ShardPcsProver<SC>>::Matrix, <PCS as ShardPcsProver<SC>>::ProverData>;

/// The error a shard PCS component's commit or open can fail with.
pub type ShardPcsError<SC, PCS> = <PCS as ShardPcsProver<SC>>::Error;

/// The host jagged/WHIR scheme: traces in row-major host memory, the
/// commit retained by `commit()` for `open()`, and the host prover's error.
pub struct HostJaggedPcs<SC>(core::marker::PhantomData<fn() -> SC>);

impl<SC> ShardPcsProver<SC> for HostJaggedPcs<SC>
where
    SC: 'static + StarkGenericConfig + WhirRing + Send + Sync,
{
    type Matrix = RowMajorMatrix<Val<SC>>;
    // `commit()` builds the jagged/WHIR main-trace commitment and RETAINS
    // it here for `open()` to consume.  `None` on the wrap ring (BN254 Mmcs;
    // single shard), which builds the commit inside the prove pass instead.
    type ProverData = Option<RetainedJaggedCommit<SC>>;
    type Error = CpuProverError;
}

/// The traces of `chips` for `record`, each wrapped at the row cube
/// `2^max_log_row_count` of their machine.
pub fn chip_traces<F, A>(
    chips: &[&crate::Chip<F, A>],
    record: &A::Record,
    max_log_row_count: usize,
) -> Result<crate::Traces<F>, A::Error>
where
    F: PrimeField32,
    A: MachineAir<F>,
{
    let parent_span = tracing::debug_span!("generate traces for shard");
    let traces = parent_span.in_scope(|| {
        chips
            .par_iter()
            .map(|chip| {
                let chip_name = chip.name();
                let begin = Instant::now();
                let trace = match chip.generate_trace(record, &mut A::Record::default()) {
                    Ok(trace) => trace,
                    Err(e) => {
                        tracing::error!(
                            parent: &parent_span,
                            "failed to generate trace for chip {} in {:?}: {:?}",
                            chip_name,
                            begin.elapsed(),
                            e
                        );
                        return Err(e);
                    }
                };
                tracing::debug!(
                    parent: &parent_span,
                    "generated trace for chip {} in {:?}",
                    chip_name,
                    begin.elapsed()
                );
                Ok((chip_name, trace))
            })
            .collect::<Result<Vec<_>, A::Error>>()
    })?;
    let cube = max_log_row_count as u32;
    Ok(crate::Traces {
        named_traces: traces
            .into_iter()
            .map(|(name, mat)| (name, into_padded(mat, cube, None)))
            .collect(),
    })
}

/// Adds every chip of `cluster_widths` that `traces` lacks as a height-0
/// trace at its width, in the row cube `2^max_log_row_count`.
pub fn pad_to_cluster<F: p3_field::Field>(
    traces: &mut crate::Traces<F>,
    cluster_widths: &std::collections::BTreeMap<String, usize>,
    max_log_row_count: usize,
) {
    let cube = max_log_row_count as u32;
    for (name, width) in cluster_widths.iter() {
        let w = (*width).max(1);
        traces
            .named_traces
            .entry(name.clone())
            .or_insert_with(|| into_padded(RowMajorMatrix::new(Vec::<F>::new(), w), cube, None));
    }
}

/// Adds every chip of the shard's global-round family that `traces` lacks as
/// a height-0 trace at its width ([`StarkMachine::global_family`]), so the
/// shard's global round commits the whole family. Every prover does this
/// before it commits a shard; a shard without a global-round table is left as
/// it is.
pub fn pad_to_global_family<SC, A>(
    machine: &StarkMachine<SC, A>,
    traces: &mut crate::Traces<Val<SC>>,
) where
    SC: StarkGenericConfig,
    A: MachineAir<Val<SC>>,
{
    let family = machine.global_family_widths(traces.keys().map(String::as_str));
    pad_to_cluster(traces, &family, machine.max_log_row_count());
}

/// An algorithmic & hardware independent prover implementation for any [`MachineAir`].
pub trait MachineProver<SC: StarkGenericConfig, A: MachineAir<SC::Val>>:
    'static + Send + Sync
{
    /// The polynomial-commitment component this prover commits and opens with.
    /// It owns the committed-trace storage, the retained commit data and the
    /// commit/open error, so none of the three appears on this trait.
    type Pcs: ShardPcsProver<SC>;

    /// The type used to store the proving key.
    type DeviceProvingKey: MachineProvingKey<SC>;

    /// Create a new prover from a given machine.
    fn new(machine: StarkMachine<SC, A>) -> Self;

    /// A reference to the machine that this prover is using.
    fn machine(&self) -> &StarkMachine<SC, A>;

    /// Setup the preprocessed data into a proving and verifying key.
    fn setup(&self, program: &A::Program) -> (Self::DeviceProvingKey, StarkVerifyingKey<SC>);

    /// Copy the proving key from the host to the device.
    fn pk_to_device(&self, pk: &StarkProvingKey<SC>) -> Self::DeviceProvingKey;

    /// Copy the proving key from the device to the host.
    fn pk_to_host(&self, pk: &Self::DeviceProvingKey) -> StarkProvingKey<SC>;

    /// Generate the main traces.
    #[allow(clippy::type_complexity)]
    fn generate_traces(&self, record: &A::Record) -> Result<crate::Traces<Val<SC>>, A::Error> {
        let shard_chips = self.machine().shard_chips(record).collect::<Vec<_>>();
        chip_traces(&shard_chips, record, self.machine().max_log_row_count())
    }

    /// Commit to a shard's main traces.
    ///
    /// `cluster_widths` is the canonical CLUSTER's chip name -> width map, and
    /// it decides which chip set gets committed:
    ///
    /// * `Some(map)` (core): every cluster chip this shard LACKS is committed as
    ///   a height-0 trace at its full width. The chip set -- and so the
    ///   recursion normalize vk -- is then the same for every shard, while those
    ///   chips commit no cells (row_count 0, which the degree-masked
    ///   reconstruction excludes).
    /// * `None` (recursion / shrink / wrap): commit the shard's own chip set.
    ///
    /// Either way the shard's global round commits its whole family
    /// ([`pad_to_global_family`]), under the pin of its class
    /// ([`crate::jagged::global_round_pin`]).
    fn commit(
        &self,
        record: &A::Record,
        traces: crate::Traces<Val<SC>>,
        cluster_widths: Option<std::collections::BTreeMap<String, usize>>,
    ) -> PcsMainTraceData<SC, Self::Pcs>;

    /// Commit to `traces` named by chip, with `public_values` and the main
    /// round's `main_pin`, as [`Self::commit`] does from a record.  A prover
    /// that proves several shards as one proof implements this; the default
    /// does not.
    #[allow(unused_variables)]
    fn commit_named(
        &self,
        traces: crate::Traces<Val<SC>>,
        public_values: Vec<Val<SC>>,
        main_pin: Option<crate::jagged::AreaPin>,
        cluster_widths: Option<std::collections::BTreeMap<String, usize>>,
    ) -> PcsMainTraceData<SC, Self::Pcs> {
        unimplemented!("this prover commits to one shard at a time")
    }

    /// Commit to `records` as ONE shard proof: the `j`th record's chips are
    /// instance `j` of the machine's, its traces named `"{chip}@{j}"`, its
    /// public values the `j`th slice of the proof's.  One record commits as
    /// [`Self::commit`] does.
    fn commit_group(
        &self,
        records: &[A::Record],
        traces: Vec<crate::Traces<Val<SC>>>,
        cluster_widths: Vec<Option<std::collections::BTreeMap<String, usize>>>,
    ) -> PcsMainTraceData<SC, Self::Pcs> {
        assert_eq!(records.len(), traces.len(), "one trace set per record");
        assert_eq!(records.len(), cluster_widths.len(), "one cluster per record");
        if records.len() == 1 {
            let traces = traces.into_iter().next().expect("one record");
            let widths = cluster_widths.into_iter().next().expect("one record");
            return self.commit(&records[0], traces, widths);
        }
        let mut named_traces = std::collections::BTreeMap::new();
        let mut public_values = Vec::new();
        let mut widths: Option<std::collections::BTreeMap<String, usize>> = None;
        for (instance, ((record, traces), cluster)) in
            records.iter().zip(traces).zip(cluster_widths).enumerate()
        {
            let instance = instance as u32;
            for (name, trace) in traces {
                named_traces.insert(crate::chip::instance_name(&name, instance), trace);
            }
            if let Some(cluster) = cluster {
                let widths = widths.get_or_insert_with(Default::default);
                for (name, width) in cluster {
                    widths.insert(crate::chip::instance_name(&name, instance), width);
                }
            }
            public_values.extend(record.public_values::<Val<SC>>());
        }
        self.commit_named(crate::Traces { named_traces }, public_values, None, widths)
    }

    /// The SHRINK-stage jagged shard proof for `record`, for a backend whose
    /// `open()` does not produce one.
    ///
    /// `None` -- the default -- means `open()` already returned a complete
    /// proof, which is the case for `CpuProver`.  A device backend overrides
    /// this: it re-runs the commit pipeline on the shrink machine over its own
    /// in-crate device traces and drives the device jagged producer, so that
    /// `fn shrink` stays backend-agnostic and no device-shaped provider
    /// appears on the host prover surface.
    #[allow(unused_variables)]
    fn reprove_shrink_shard(
        &self,
        dev_pk: &Self::DeviceProvingKey,
        record: &A::Record,
        opts: &<A::Record as MachineRecord>::Config,
    ) -> Option<Box<crate::shard_level::shard_proof::JaggedShardProof<Val<SC>, crate::Challenge<SC>>>>
    where
        SC: WhirRing,
        A: crate::shard_level::constraint_folder::ShardProvableAir<SC>,
        SC::Challenger: p3_challenger::CanObserve<crate::WhirRingCommitment<SC>>,
        Self: Sized,
    {
        None
    }

    /// Compute the openings of the traces.
    fn open(
        &self,
        pk: &Self::DeviceProvingKey,
        data: PcsMainTraceData<SC, Self::Pcs>,
        challenger: &mut SC::Challenger,
    ) -> Result<ShardProof<SC>, ShardPcsError<SC, Self::Pcs>>;

    /// The traces of the global round `data` commits, under their chip
    /// names, for a machine that defers its global lookups: what
    /// [`Self::prove_global_round`] takes once the cross-shard challenge is
    /// known. `None` for a shard without a global round.
    fn global_round_tables(
        &self,
        data: &PcsMainTraceData<SC, Self::Pcs>,
    ) -> Option<crate::Traces<Val<SC>>>;

    /// Proves the sum of the global lookups of a shard that committed the
    /// global round `round` over `tables` ([`Self::global_round_tables`]),
    /// under the cross-shard challenge `global`. `vk_challenger` is the
    /// machine's challenger after the verifying key.
    fn prove_global_round(
        &self,
        pk: &Self::DeviceProvingKey,
        round: &crate::logup_gkr::GlobalRoundBinding<Val<SC>>,
        tables: crate::Traces<Val<SC>>,
        global: &crate::logup_gkr::GlobalChallenge<Val<SC>, SC::Challenge>,
        vk_challenger: &SC::Challenger,
    ) -> Result<ShardProof<SC>, ShardPcsError<SC, Self::Pcs>> {
        self.prove_global_rounds(pk, &[(round, tables)], global, vk_challenger)
    }

    /// Proves, in one global proof, the sum of the global lookups of the
    /// shards that committed `rounds`, each given with its tables
    /// ([`Self::global_round_tables`]): the proof's table slot `s` holds
    /// `rounds[s]`. At most
    /// [`crate::logup_gkr::MAX_GLOBAL_ROUNDS_PER_PROOF`] rounds.
    #[allow(clippy::type_complexity)]
    fn prove_global_rounds(
        &self,
        pk: &Self::DeviceProvingKey,
        rounds: &[(&crate::logup_gkr::GlobalRoundBinding<Val<SC>>, crate::Traces<Val<SC>>)],
        global: &crate::logup_gkr::GlobalChallenge<Val<SC>, SC::Challenge>,
        vk_challenger: &SC::Challenger,
    ) -> Result<ShardProof<SC>, ShardPcsError<SC, Self::Pcs>>;

    /// Generate a proof for the given records.
    fn prove(
        &self,
        pk: &Self::DeviceProvingKey,
        records: Vec<A::Record>,
        challenger: &mut SC::Challenger,
        opts: <A::Record as MachineRecord>::Config,
    ) -> Result<MachineProof<SC>, ShardPcsError<SC, Self::Pcs>>
    where
        A: for<'a> Air<DebugConstraintBuilder<'a, Val<SC>, SC::Challenge>>;
}

/// A proving key for any [`MachineAir`] that is agnostic to hardware.
pub trait MachineProvingKey<SC: StarkGenericConfig>: Send + Sync {
    /// The main commitment.
    fn preprocessed_commit(&self) -> Com<SC>;

    /// The start pc.
    fn pc_start(&self) -> Val<SC>;

    /// Observe itself in the challenger.
    fn observe_into(&self, challenger: &mut Challenger<SC>);
}

/// A prover implementation based on x86 and ARM CPUs.
pub struct CpuProver<SC: StarkGenericConfig, A> {
    machine: StarkMachine<SC, A>,
}

/// An error that occurs during the execution of the [`CpuProver`].
#[derive(Debug, Clone, Copy)]
pub struct CpuProverError;

impl<SC, A> MachineProver<SC, A> for CpuProver<SC, A>
where
    SC: 'static + StarkGenericConfig + WhirRing + Send + Sync,
    A: MachineAir<SC::Val>
        + for<'a> Air<ProverConstraintFolder<'a, SC>>
        + Air<LookupBuilder<Val<SC>>>
        + for<'a> Air<VerifierConstraintFolder<'a, SC>>
        + for<'a> Air<
            crate::shard_level::constraint_folder::ShardConstraintFolder<
                'a,
                Val<SC>,
                SC::Challenge,
                SC::Challenge,
            >,
        >
        // The K = F (base-field first round) folder instance.
        + for<'a> Air<
            crate::shard_level::constraint_folder::ShardConstraintFolder<
                'a,
                Val<SC>,
                Val<SC>,
                SC::Challenge,
            >,
        > + Air<SymbolicAirBuilder<Val<SC>>>,
    A::Record: MachineRecord<Config = ZKMCoreOpts>,
    SC::Val: PrimeField32,
    Com<SC>: Send + Sync,
    PcsProverData<SC>: Send + Sync + Serialize + DeserializeOwned,
    OpeningProof<SC>: Send + Sync,
    // Threaded through to `prove_trusted_evaluations`'s static
    // OUTER generic WHIR open (see its where-clause).
    SC::Challenger: p3_challenger::FieldChallenger<crate::jagged_pcs::JaggedVal>
        + p3_challenger::GrindingChallenger<Witness = crate::jagged_pcs::JaggedVal>
        + p3_challenger::CanObserve<crate::WhirRingCommitment<SC>>,
    <SC as WhirRing>::WhirMmcs:
        p3_commit::Mmcs<crate::jagged_pcs::JaggedVal, Commitment: Clone + Send + Sync + 'static>,
    <<SC as WhirRing>::WhirMmcs as p3_commit::Mmcs<crate::jagged_pcs::JaggedVal>>::ProverData<
        p3_matrix::dense::RowMajorMatrix<crate::jagged_pcs::JaggedVal>,
    >: Send + Sync + 'static,
{
    type Pcs = HostJaggedPcs<SC>;
    type DeviceProvingKey = StarkProvingKey<SC>;

    fn new(machine: StarkMachine<SC, A>) -> Self {
        Self { machine }
    }

    fn machine(&self) -> &StarkMachine<SC, A> {
        &self.machine
    }

    fn setup(&self, program: &A::Program) -> (Self::DeviceProvingKey, StarkVerifyingKey<SC>) {
        self.machine().setup(program)
    }

    fn pk_to_device(&self, pk: &StarkProvingKey<SC>) -> Self::DeviceProvingKey {
        pk.clone()
    }

    fn pk_to_host(&self, pk: &Self::DeviceProvingKey) -> StarkProvingKey<SC> {
        pk.clone()
    }

    fn commit(
        &self,
        record: &A::Record,
        named_traces: crate::Traces<Val<SC>>,
        cluster_widths: Option<std::collections::BTreeMap<String, usize>>,
    ) -> PcsMainTraceData<SC, Self::Pcs> {
        self.commit_named(
            named_traces,
            record.public_values(),
            record.area_pins().map(|p| p.main),
            cluster_widths,
        )
    }

    fn commit_named(
        &self,
        mut named_traces: crate::Traces<Val<SC>>,
        public_values: Vec<Val<SC>>,
        main_pin: Option<crate::jagged::AreaPin>,
        cluster_widths: Option<std::collections::BTreeMap<String, usize>>,
    ) -> PcsMainTraceData<SC, Self::Pcs> {
        if let Some(cluster_widths) = cluster_widths {
            pad_to_cluster(&mut named_traces, &cluster_widths, self.machine().max_log_row_count());
        }
        pad_to_global_family(self.machine(), &mut named_traces);

        #[cfg(feature = "zk")]
        if crate::shard_level::zk::ring_has_random_rows::<SC>() {
            named_traces = crate::shard_level::zk::append_random_rows(
                self.machine().chips(),
                named_traces,
                &mut rand::thread_rng(),
            );
        }

        let chip_ordering: hashbrown::HashMap<String, usize> =
            named_traces.keys().enumerate().map(|(i, name)| (name.to_owned(), i)).collect();

        let retained: Option<RetainedJaggedCommit<SC>> = {
            use core::any::TypeId;
            if TypeId::of::<Val<SC>>() == TypeId::of::<crate::InnerVal>() {
                let global_round = self.machine().global_round();
                let main_cells: usize = named_traces
                    .iter()
                    .filter(|(name, _)| {
                        let (base, _) = crate::chip::split_instance_name(name);
                        !global_round.is_some_and(|g| g.contains(name.as_str()) || g.contains(base))
                    })
                    .map(|(_, t)| t.real_trace_ref().map_or(0, |r| r.values.len()))
                    .sum();
                let (preceding, main_commitment, precomputed) =
                    crate::shard_level::prover::commit_trace_rounds::<SC>(
                        &named_traces,
                        global_round.as_slice(),
                        main_pin.or_else(|| self.machine().main_area_pin_for(main_cells)),
                    );
                Some(RetainedJaggedCommit {
                    main_commitment,
                    precomputed,
                    device_dense_q: None,
                    main_store: Some(named_traces),
                    preceding,
                })
            } else {
                None
            }
        };

        MainTraceData {
            traces: Vec::new(),
            main_data: retained,
            chip_ordering,
            public_values,
            global_challenge: None,
        }
    }

    /// Prove the program for the given shard and given a commitment to the main data.
    #[allow(clippy::too_many_lines)]
    #[allow(clippy::redundant_closure_for_method_calls)]
    #[allow(clippy::map_unwrap_or)]
    fn open(
        &self,
        pk: &StarkProvingKey<SC>,
        data: PcsMainTraceData<SC, Self::Pcs>,
        challenger: &mut <SC as StarkGenericConfig>::Challenger,
    ) -> Result<ShardProof<SC>, ShardPcsError<SC, Self::Pcs>> {
        let chips = self.machine().shard_chips_ordered(&data.chip_ordering);
        let chips: Vec<&MachineChip<SC, A>> = chips.iter().collect();

        challenger.observe_slice(&data.public_values);

        let jagged_challenger_snapshot: SC::Challenger = challenger.clone();

        let jagged_shard_proof = prove_shard_with_data_boxed::<SC, A>(
            &chips,
            pk.preprocessed_mles(),
            <SC as crate::WhirRing>::prep_open_data(pk.preprocessed_data()),
            &pk.chip_ordering,
            pk.main_pin,
            data.public_values.clone(),
            &jagged_challenger_snapshot,
            data.main_data,
            self.machine().global_round().as_slice(),
            data.global_challenge.as_ref(),
            self.machine().max_log_row_count(),
        );

        Ok(ShardProof::<SC> {
            public_values: data.public_values,
            jagged_shard_proof,
            global_chain_lane: 0,
        })
    }

    fn global_round_tables(
        &self,
        data: &PcsMainTraceData<SC, Self::Pcs>,
    ) -> Option<crate::Traces<Val<SC>>> {
        let store = data.main_data.as_ref()?.main_store.as_ref()?;
        crate::shard_level::prover::split_global_round(store, self.machine().global_round())
            .map(|(tables, _)| tables)
    }

    fn prove_global_rounds(
        &self,
        pk: &StarkProvingKey<SC>,
        rounds: &[(&crate::logup_gkr::GlobalRoundBinding<Val<SC>>, crate::Traces<Val<SC>>)],
        global: &crate::logup_gkr::GlobalChallenge<Val<SC>, SC::Challenge>,
        vk_challenger: &SC::Challenger,
    ) -> Result<ShardProof<SC>, ShardPcsError<SC, Self::Pcs>> {
        Ok(prove_global_rounds(self.machine(), pk, rounds, global, vk_challenger))
    }

    /// Prove the execution record is valid.
    ///
    /// Given a proving key `pk` and a matching execution record `record`, this function generates
    /// a STARK proof that the execution record is valid.
    #[allow(clippy::needless_for_each)]
    fn prove(
        &self,
        pk: &StarkProvingKey<SC>,
        mut records: Vec<A::Record>,
        challenger: &mut SC::Challenger,
        opts: <A::Record as MachineRecord>::Config,
    ) -> Result<MachineProof<SC>, ShardPcsError<SC, Self::Pcs>>
    where
        A: for<'a> Air<DebugConstraintBuilder<'a, Val<SC>, SC::Challenge>>,
    {
        self.machine()
            .generate_dependencies(&mut records, &opts, None)
            .map_err(|_| CpuProverError)?;

        pk.observe_into(challenger);
        let defers = self.machine().defers_global_lookups();
        let vk_challenger: &SC::Challenger = challenger;
        let prove_shard = |shard: usize, record: A::Record| {
            let phase = |phase: &'static str| {
                tracing::debug_span!(
                    target: crate::diagnostics::TIMING_TARGET,
                    "shard phase",
                    shard,
                    phase,
                    device = "host"
                )
            };
            let _total = phase("total").entered();
            let named_traces =
                phase("trace_gen").in_scope(|| self.generate_traces(&record)).map_err(|e| {
                    tracing::error!("generate traces error: {:?}", e);
                    CpuProverError
                })?;
            let shard_data = phase("commit").in_scope(|| self.commit(&record, named_traces, None));
            let tables = defers.then(|| self.global_round_tables(&shard_data)).flatten();
            let proof =
                phase("open").in_scope(|| self.open(pk, shard_data, &mut vk_challenger.clone()))?;
            Ok((proof, tables))
        };
        let prove_shards = |records: Vec<A::Record>| {
            tracing::info_span!("prove_shards").in_scope(|| {
                records
                    .into_par_iter()
                    .enumerate()
                    .map(|(shard, record)| prove_shard(shard, record))
                    .collect::<Result<Vec<_>, ShardPcsError<SC, Self::Pcs>>>()
            })
        };
        if defers {
            let proved = prove_shards(records)?;
            let (mut shard_proofs, tables): (Vec<_>, Vec<_>) = proved.into_iter().unzip();
            self.machine().assign_global_chain_lanes(&mut shard_proofs);

            let rounds = shard_proofs
                .iter()
                .map(|proof| self.machine().global_round_binding(proof))
                .collect::<Vec<_>>();
            self.machine().check_global_lookup_count(rounds.iter().flatten()).map_err(
                |reason| {
                    tracing::error!("{reason}");
                    CpuProverError
                },
            )?;
            let committed = rounds
                .iter()
                .zip(tables)
                .zip(shard_proofs.iter())
                .filter_map(|((round, tables), proof)| {
                    Some((proof.global_chain_lane, round.as_ref()?, tables?))
                })
                .collect::<Vec<_>>();
            let global_proofs = if committed.is_empty() {
                Vec::new()
            } else {
                let global = self
                    .machine()
                    .global_challenge(
                        challenger,
                        rounds.iter().map(Option::as_ref),
                        shard_proofs.iter().map(|proof| proof.global_chain_lane),
                    )
                    .expect("a machine that defers global lookups has them");
                let groups = self
                    .machine()
                    .global_proof_groups_by_lane(committed, global_rounds_per_proof());
                tracing::info_span!("prove_global_rounds").in_scope(|| {
                    groups
                        .into_par_iter()
                        .map(|group| {
                            prove_global_rounds(self.machine(), pk, &group, &global, challenger)
                        })
                        .collect()
                })
            };
            return Ok(MachineProof { shard_proofs, global_proofs });
        }
        if self.machine().has_global_lookups() {
            tracing::error!(
                "a chip keeps a global lookup in its shard proof: build the machine \
                 with_deferred_global_lookups"
            );
            return Err(CpuProverError);
        }

        let shard_proofs = prove_shards(records)?.into_iter().map(|(proof, _)| proof).collect();

        Ok(MachineProof::from_shards(shard_proofs))
    }
}

/// The most global rounds one global proof opens: the environment's
/// `ZIREN_GLOBAL_ROUNDS_PER_PROOF`, between one and
/// [`crate::logup_gkr::MAX_GLOBAL_ROUNDS_PER_PROOF`], and that many when
/// unset.
pub fn global_rounds_per_proof() -> usize {
    let max = crate::logup_gkr::MAX_GLOBAL_ROUNDS_PER_PROOF;
    std::env::var("ZIREN_GLOBAL_ROUNDS_PER_PROOF")
        .ok()
        .and_then(|v| v.parse::<usize>().ok())
        .map_or(max, |k| k.clamp(1, max))
}

/// Proves the sum of the global lookups of a shard, from the global round
/// `round` the shard committed over `tables`, its global-round chips' traces
/// under their chip names, and under the cross-shard challenge `global`:
/// [`prove_global_rounds`] of that one round.
pub fn prove_global_round<SC, A>(
    machine: &StarkMachine<SC, A>,
    pk: &StarkProvingKey<SC>,
    round: &crate::logup_gkr::GlobalRoundBinding<Val<SC>>,
    tables: crate::traces::Traces<Val<SC>>,
    global: &crate::logup_gkr::GlobalChallenge<Val<SC>, <SC as StarkGenericConfig>::Challenge>,
    vk_challenger: &SC::Challenger,
) -> ShardProof<SC>
where
    SC: StarkGenericConfig + WhirRing,
    A: MachineAir<Val<SC>>,
    SC::Challenger: p3_challenger::CanObserve<crate::WhirRingCommitment<SC>>,
{
    prove_global_rounds(machine, pk, &[(round, tables)], global, vk_challenger)
}

/// Proves, in one global proof, the sum of the global lookups of the shards
/// that committed the global rounds `rounds`, each given with the traces of
/// its chips under their chip names, under the cross-shard challenge
/// `global`. `vk_challenger` is the machine's challenger after the verifying
/// key.
///
/// The proof is a shard proof of the rounds' chips seen as
/// [`crate::air::GlobalView`]s, the chips of `rounds[s]` in the table slot
/// `s`. Each slot is a trace round of its own, the last one the proof's main
/// round, and commits its tables again, which reproduces the commitment of
/// the shard that committed them.
///
/// # Panics
/// When the ring's schedule is not a unique-decoding one (see
/// [`crate::whir::jagged::WhirProfile::unique_decoding`]), `rounds` is empty
/// or longer than [`crate::logup_gkr::MAX_GLOBAL_ROUNDS_PER_PROOF`], or the
/// tables of a round do not commit to it.
#[allow(clippy::type_complexity)]
pub fn prove_global_rounds<SC, A>(
    machine: &StarkMachine<SC, A>,
    pk: &StarkProvingKey<SC>,
    rounds: &[(&crate::logup_gkr::GlobalRoundBinding<Val<SC>>, crate::traces::Traces<Val<SC>>)],
    global: &crate::logup_gkr::GlobalChallenge<Val<SC>, <SC as StarkGenericConfig>::Challenge>,
    vk_challenger: &SC::Challenger,
) -> ShardProof<SC>
where
    SC: StarkGenericConfig + WhirRing,
    A: MachineAir<Val<SC>>,
    SC::Challenger: p3_challenger::CanObserve<crate::WhirRingCommitment<SC>>,
{
    assert!(
        <SC as WhirRing>::WHIR_PROFILE.unique_decoding(),
        "a global proof reopens a shard's global round, which binds one table only under a \
         unique-decoding schedule",
    );
    assert!(
        (1..=crate::logup_gkr::MAX_GLOBAL_ROUNDS_PER_PROOF).contains(&rounds.len()),
        "a global proof opens between one and {} rounds, not {}",
        crate::logup_gkr::MAX_GLOBAL_ROUNDS_PER_PROOF,
        rounds.len(),
    );
    let mut chips = Vec::new();
    let mut views = crate::traces::Traces { named_traces: std::collections::BTreeMap::new() };
    let mut slot_names: Vec<std::collections::BTreeSet<String>> = Vec::new();
    let mut slots: Vec<RetainedRound<SC>> = Vec::new();
    let mut main_pin = None;
    for (slot, (round, tables)) in rounds.iter().enumerate() {
        chips.extend(
            machine.global_view_chips(round, slot).expect("the round of a shard of this machine"),
        );
        let slot_views = crate::traces::Traces {
            named_traces: tables
                .iter()
                .map(|(name, table)| {
                    (crate::air::GlobalView::<A>::name_in_slot(slot, name), table.clone())
                })
                .collect(),
        };
        main_pin = crate::shard_level::prover::global_round_pin(&slot_views);
        let (commitment, precomputed) =
            crate::shard_level::prover::commit_traces::<SC>(&slot_views, main_pin);
        assert_eq!(
            commitment, round.commitment,
            "the tables of a global proof do not commit to its shard's global round",
        );
        slot_names.push(slot_views.keys().cloned().collect());
        views.named_traces.extend(slot_views.named_traces);
        slots.push(RetainedRound { commitment, precomputed, device_dense_q: None });
    }
    let main = slots.pop().expect("a global proof opens at least one round");
    slot_names.pop();
    let retained = RetainedJaggedCommit {
        main_commitment: main.commitment,
        precomputed: main.precomputed,
        device_dense_q: None,
        main_store: Some(views),
        preceding: slots,
    };
    let jagged_shard_proof = prove_shard_with_data_boxed::<SC, crate::air::GlobalView<A>>(
        &chips.iter().collect::<Vec<_>>(),
        pk.preprocessed_mles(),
        <SC as WhirRing>::prep_open_data(pk.preprocessed_data()),
        &pk.chip_ordering,
        main_pin,
        Vec::new(),
        vk_challenger,
        Some(retained),
        &slot_names.iter().collect::<Vec<_>>(),
        Some(global),
        machine.max_log_row_count(),
    );
    ShardProof { public_values: Vec::new(), jagged_shard_proof, global_chain_lane: 0 }
}

impl<SC> MachineProvingKey<SC> for StarkProvingKey<SC>
where
    SC: 'static + StarkGenericConfig + Send + Sync,
    PcsProverData<SC>: Send + Sync + Serialize + DeserializeOwned,
    Com<SC>: Send + Sync,
{
    fn preprocessed_commit(&self) -> Com<SC> {
        self.commit.clone()
    }

    fn pc_start(&self) -> Val<SC> {
        self.pc_start
    }

    fn observe_into(&self, challenger: &mut Challenger<SC>) {
        challenger.observe(self.commit.clone());
        challenger.observe(self.pc_start);
        challenger.observe(Val::<SC>::ZERO);
    }
}

impl Display for CpuProverError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "DefaultProverError")
    }
}

impl Error for CpuProverError {}

/// Proves one shard for `CpuProver::open` on a clone of `challenger`, so the
/// caller's transcript is left as it was.
///
/// The proving key supplies the preprocessed side: its multilinears
/// (`pk_preprocessed_mles`, indexed through `pk_chip_ordering`), its
/// precomputed commitment, opened as the first round of every shard proof,
/// and the main round's area pin (the program's class). `commit_data` is the
/// commitment `commit` retained, together with the name-keyed traces it was
/// built over, `preceding_rounds` the chip sets of the trace rounds before the
/// main round, `global_challenge` the cross-shard challenge of the shard's
/// global-scope lookups and `max_log_row_count` the machine's row cube.
#[allow(clippy::too_many_arguments)]
fn prove_shard_with_data_boxed<SC, A>(
    chips: &[&MachineChip<SC, A>],
    pk_preprocessed_mles: &[std::sync::Arc<crate::whir::mle::Mle<Val<SC>>>],
    pk_preprocessed_jagged: &crate::jagged_pcs::jagged::PrecomputedJaggedCommitGeneric<
        SC::WhirMmcs,
    >,
    pk_chip_ordering: &hashbrown::HashMap<String, usize>,
    pk_main_pin: Option<crate::jagged::AreaPin>,
    public_values: Vec<Val<SC>>,
    challenger: &SC::Challenger,
    commit_data: Option<RetainedJaggedCommit<SC>>,
    preceding_rounds: &[&std::collections::BTreeSet<String>],
    global_challenge: Option<
        &crate::logup_gkr::GlobalChallenge<Val<SC>, <SC as StarkGenericConfig>::Challenge>,
    >,
    max_log_row_count: usize,
) -> Box<
    crate::shard_level::shard_proof::JaggedShardProof<
        Val<SC>,
        <SC as StarkGenericConfig>::Challenge,
    >,
>
where
    SC: StarkGenericConfig + WhirRing,
    A: MachineAir<Val<SC>> + crate::shard_level::constraint_folder::ShardProvableAir<SC>,
    SC::Challenger: p3_challenger::CanObserve<crate::WhirRingCommitment<SC>>,
{
    use crate::{InnerChallenge, InnerVal};
    use core::any::TypeId;

    assert!(
        TypeId::of::<Val<SC>>() == TypeId::of::<InnerVal>()
            && TypeId::of::<<SC as StarkGenericConfig>::Challenge>()
                == TypeId::of::<InnerChallenge>(),
        "prove_shard_with_data_boxed requires Val == KoalaBear and \
         Challenge == KoalaBear^4 (shared by the inner and outer rings); the \
         per-ring jagged open is dispatched downstream in \
         prove_trusted_evaluations",
    );

    let mut shard_challenger: SC::Challenger = challenger.clone();

    let chips_reborrow: Vec<&crate::Chip<Val<SC>, A>> =
        chips.iter().map(|c| *c as &crate::Chip<Val<SC>, A>).collect();

    let mut commit_data = commit_data;
    let main_traces_named = commit_data
        .as_mut()
        .and_then(|retained| retained.main_store.take())
        .expect("CpuProver::commit retains the main-trace store");
    assert!(
        main_traces_named.values().all(|pm| pm.num_variables() as usize == max_log_row_count),
        "retained main store padded to a cube != the fixed max_log_row_count \
         {max_log_row_count}",
    );
    let preprocessed_traces: Vec<crate::multilinear::PaddedMle<Val<SC>>> = chips
        .iter()
        .map(|chip| match pk_chip_ordering.get(chip.base_name().as_str()) {
            Some(&idx) => crate::multilinear::PaddedMle::padded_with_zeros(
                pk_preprocessed_mles[idx].clone(),
                max_log_row_count as u32,
            ),
            None => crate::multilinear::PaddedMle::dummy(
                max_log_row_count as u32,
                crate::multilinear::Padding::Constant(<Val<SC>>::ZERO, 0),
            ),
        })
        .collect();
    assert_eq!(
        main_traces_named.len(),
        chips.len(),
        "every trace name must be a machine chip, exactly once",
    );

    let proof = crate::shard_level::prover::prove_shard_with_data::<SC, A>(
        ShardData {
            chips: &chips_reborrow,
            main_pin: pk_main_pin,
            preprocessed_traces: &preprocessed_traces,
            preprocessed_commit_data: pk_preprocessed_jagged,
            main_traces: main_traces_named,
            public_values,
            commit_data,
            preceding_rounds,
            global_challenge,
            max_log_row_count,
        },
        &mut shard_challenger,
    );

    Box::new(proof)
}
