use hashbrown::HashMap;
use itertools::Itertools;
use p3_air::{Air, BaseAir};
use p3_challenger::{CanObserve, FieldChallenger};
use p3_field::{BasedVectorSpace, Field, PrimeCharacteristicRing, PrimeField32};
use p3_matrix::{dense::RowMajorMatrix, Matrix};
use p3_maybe_rayon::prelude::*;
use p3_uni_stark::SymbolicAirBuilder;
use serde::de::DeserializeOwned;
use serde::{Deserialize, Serialize};

use std::{fmt::Debug, time::Instant};
use tracing::instrument;

use super::{debug_constraints, Dom};
use crate::{
    air::{capture_machine_constraints, LookupScope, MachineAir, MachineProgram},
    config::PrepCommitRoot,
    count_permutation_constraints,
    lookup::{debug_lookups_with_all_chips, Lookup, LookupKind},
    record::MachineRecord,
    DebugConstraintBuilder, ShardProof, VerifierConstraintFolder,
};

use super::{
    Chip, Com, MachineProof, PcsProverData, StarkGenericConfig, Val, VerificationError, Verifier,
};
use crate::shard_level::verifier::JaggedShardVerifyError;

/// A chip in a machine.
pub type MachineChip<SC, A> = Chip<Val<SC>, A>;

/// A STARK for proving MIPS execution.
pub struct StarkMachine<SC: StarkGenericConfig, A> {
    /// The STARK settings for the MIPS STARK.
    config: SC,
    /// The chips that make up the MIPS STARK machine, in order of their execution.
    chips: Vec<Chip<Val<SC>, A>>,

    /// The number of public values elements that the machine uses
    num_pv_elts: usize,

    /// The AREA PINS of this machine's two committed rounds, `Some` only on
    /// the COMPRESS machine (`RecursionAir::compress_machine`): every leaf,
    /// compose and deferred proof commits its preprocessed and main rounds at
    /// `zkm_pcs::jagged::RECURSION_PINS` with a fixed padding-column count, so
    /// the compose program that verifies such a proof does not depend on the
    /// node's row counts, and every node is proved at its own multiple-of-32
    /// rows.  `None` on core, shrink and wrap (natural own area).
    recursion_pins: Option<crate::jagged::RecursionPins>,

    /// The chips committed in the global round, ahead of the main round that
    /// commits the rest of the shard's main traces: a shard naming any of them
    /// commits `[preprocessed, global, main]`, every other shard
    /// `[preprocessed, main]`. `None` on a machine that never splits.
    global_round: Option<std::collections::BTreeSet<String>>,

    /// The families of global-round chips: a shard's global round commits
    /// every chip of its family ([`Self::global_family`]). Empty on a machine
    /// whose global rounds hold the shard's own tables only.
    global_families: Vec<std::collections::BTreeSet<String>>,

    /// The row cube `2^max_log_row_count` every table of this machine's
    /// shards is padded to: the zerocheck dimension and the number of row
    /// variables of the lookup argument.  The prover proves and the verifier
    /// verifies this machine's shards at it, whatever a proof claims.
    max_log_row_count: usize,

    /// Whether a shard's main round commits under the smallest of
    /// `zkm_pcs::jagged::CORE_MAIN_PIN_CLASSES` it fits (the CORE machine).
    core_main_pins: bool,
}

impl<SC: StarkGenericConfig, A> StarkMachine<SC, A> {
    /// Creates a new [`StarkMachine`].
    pub const fn new(config: SC, chips: Vec<Chip<Val<SC>, A>>, num_pv_elts: usize) -> Self {
        Self {
            config,
            chips,
            num_pv_elts,
            recursion_pins: None,
            global_round: None,
            global_families: Vec::new(),
            max_log_row_count: crate::stacked_shapes::types::consts::CORE_MAX_LOG_ROW_COUNT,
            core_main_pins: false,
        }
    }

    /// Marks this machine's shard proofs as committing under `pins` (the
    /// COMPRESS machine).  Consuming builder.
    ///
    /// # Panics
    /// When the machine also commits a global round: a pinned machine's
    /// rounds are fixed at `[preprocessed, main]`.
    pub fn with_recursion_pins(mut self, pins: Option<crate::jagged::RecursionPins>) -> Self {
        assert!(
            pins.is_none() || self.global_round.is_none(),
            "a machine with a global round cannot be pinned"
        );
        self.recursion_pins = pins;
        self
    }

    /// Proves and verifies this machine's shards at the row cube
    /// `2^max_log_row_count` ([`Self::max_log_row_count`]).  Consuming builder.
    pub const fn with_max_log_row_count(mut self, max_log_row_count: usize) -> Self {
        self.max_log_row_count = max_log_row_count;
        self
    }

    /// The machine's row cube, `log2` of the rows every table is padded to.
    #[inline]
    pub const fn max_log_row_count(&self) -> usize {
        self.max_log_row_count
    }

    /// Commits the chips named in `global_round` in a main round of their own.
    /// Consuming builder.
    ///
    /// # Panics
    /// When the machine is pinned (see [`Self::with_recursion_pins`]).
    pub fn with_global_round(
        mut self,
        global_round: Option<std::collections::BTreeSet<String>>,
    ) -> Self {
        assert!(
            global_round.is_none() || self.recursion_pins.is_none(),
            "a pinned machine cannot commit a global round"
        );
        self.global_round = global_round;
        self
    }

    /// The chips this machine commits in the global round, if it splits.
    #[inline]
    pub const fn global_round(&self) -> Option<&std::collections::BTreeSet<String>> {
        self.global_round.as_ref()
    }

    /// Makes every global round commit a whole family of chips, one of
    /// `families` ([`Self::global_family`]). Consuming builder.
    ///
    /// # Panics
    /// When a family names a chip outside the machine's global round.
    pub fn with_global_families(
        mut self,
        families: Vec<std::collections::BTreeSet<String>>,
    ) -> Self {
        assert!(
            families.iter().flatten().all(|name| {
                self.global_round.as_ref().is_some_and(|round| round.contains(name))
            }),
            "a family of global-round chips names chips of the machine's global round only"
        );
        self.global_families = families;
        self
    }

    /// The machine's families of global-round chips, as given.
    pub fn global_families(&self) -> &[std::collections::BTreeSet<String>] {
        &self.global_families
    }

    /// The family of the global round of a shard with the tables `tables`:
    /// the family with the fewest chips that names every global-round chip
    /// among them, the first such in the machine's order. `None` for a shard
    /// without a global-round table, and when no family holds its tables.
    ///
    /// A shard commits the chips of the family it lacks as tables without
    /// rows, so its global round has the chips of the family whatever the
    /// shard ran, and the program that verifies its global proof depends on
    /// the family and not on the shard.
    pub fn global_family<'a>(
        &self,
        tables: impl IntoIterator<Item = &'a str>,
    ) -> Option<&std::collections::BTreeSet<String>> {
        let round = self.global_round()?;
        let present = tables.into_iter().filter(|name| round.contains(*name)).collect_vec();
        if present.is_empty() {
            return None;
        }
        self.global_families
            .iter()
            .filter(|family| present.iter().all(|name| family.contains(*name)))
            .min_by_key(|family| family.len())
    }

    /// Marks this machine's shards as committing their main round under the
    /// core pin classes (the CORE machine).  Consuming builder.
    pub const fn with_core_main_pins(mut self) -> Self {
        self.core_main_pins = true;
        self
    }

    /// The pin a main round of `total_values` cells commits under on this
    /// machine: the recursion pin, else the core class it fits, else `None`.
    pub fn main_area_pin_for(&self, total_values: usize) -> Option<crate::jagged::AreaPin> {
        self.main_area_pin()
            .or_else(|| self.core_main_pins.then(|| crate::jagged::core_main_pin(total_values)))
    }

    /// The area pins this machine's proofs commit under (`None` = natural).
    #[inline]
    pub const fn recursion_pins(&self) -> Option<crate::jagged::RecursionPins> {
        self.recursion_pins
    }

    /// The main round's pin, if any.
    #[inline]
    pub fn main_area_pin(&self) -> Option<crate::jagged::AreaPin> {
        self.recursion_pins.map(|p| p.main)
    }

    /// The preprocessed round's pin, if any.
    #[inline]
    pub fn prep_area_pin(&self) -> Option<crate::jagged::AreaPin> {
        self.recursion_pins.map(|p| p.prep)
    }
}

/// A proving key for a STARK.
#[derive(Serialize, Deserialize)]
#[serde(bound(serialize = "PcsProverData<SC>: Serialize"))]
#[serde(bound(deserialize = "PcsProverData<SC>: for<'a> Deserialize<'a>"))]
pub struct StarkProvingKey<SC: StarkGenericConfig> {
    /// The commitment to the preprocessed traces.
    pub commit: Com<SC>,
    /// The start pc of the program.
    pub pc_start: Val<SC>,
    /// The preprocessed traces, row-major.  These are the AIR-side form:
    /// serialized with the key and handed to the constraint folder / debug
    /// paths.
    pub traces: Vec<RowMajorMatrix<Val<SC>>>,
    /// The same preprocessed traces in the PROVE-path form: one `Arc<Mle>`
    /// per entry of `traces`, built once on first use and shared by every
    /// shard.  The shard cube differs per stage,
    /// so the cube-dependent `PaddedMle` wrapper is applied per shard —
    /// that wrap is an `Arc` bump because `PaddedMle` padding is virtual.
    ///
    /// Not serialized: it is derived from `traces`, and rebuilding it is a
    /// one-time cost per key.  A deserialized key simply rebuilds on demand.
    #[serde(skip)]
    preprocessed_mles: std::sync::OnceLock<Vec<std::sync::Arc<crate::whir::mle::Mle<Val<SC>>>>>,
    /// The PRECOMPUTED preprocessed commit — the commitment plus the WHIR
    /// prover data and jagged packing needed to OPEN the preprocessed traces,
    /// not merely observe them.  `self.commit` is the root of exactly this
    /// commit: `setup` puts the commit in the verifying key and this data in
    /// the proving key, and the preprocessed traces are opened as their own
    /// ROUND of every shard proof.
    ///
    /// Not serialized: it is a deterministic function of `traces`, so a
    /// deserialized key rebuilds it on first use — same contract as
    /// `preprocessed_mles`.
    #[serde(skip)]
    preprocessed_data: std::sync::OnceLock<std::sync::Arc<SC::PrepPrecomputed>>,
    /// The AREA PIN `setup` committed the preprocessed round under (a
    /// recursion machine's `prep` pin), `None` = natural.  Rebuilding the
    /// precompute from `traces` has to use the same one.
    /// Not serialized: a proving key crosses the wire only for the CORE
    /// program (setup response), whose rounds are natural, and the recursion
    /// keys that carry a pin are built in-process by `setup`.  Skipping keeps
    /// the key's bincode layout — a client built against an older tree still
    /// decodes it.
    #[serde(skip)]
    pub prep_pin: Option<crate::jagged::AreaPin>,
    /// The main round's pin — the program's class, settled at `setup`; not
    /// serialized for the same reason as `prep_pin`.
    #[serde(skip)]
    pub main_pin: Option<crate::jagged::AreaPin>,
    /// The preprocessed chip ordering.
    pub chip_ordering: HashMap<String, usize>,
    /// The preprocessed chip local only information.
    /// The number of total constraints for each chip.
    pub constraints_map: HashMap<String, usize>,
}

impl<SC: StarkGenericConfig> Clone for StarkProvingKey<SC> {
    fn clone(&self) -> Self {
        Self {
            commit: self.commit.clone(),
            pc_start: self.pc_start,
            traces: self.traces.clone(),
            preprocessed_mles: std::sync::OnceLock::new(),
            preprocessed_data: std::sync::OnceLock::new(),
            prep_pin: self.prep_pin,
            main_pin: self.main_pin,
            chip_ordering: self.chip_ordering.clone(),
            constraints_map: self.constraints_map.clone(),
        }
    }
}

impl<SC: StarkGenericConfig> StarkProvingKey<SC> {
    /// Build a proving key from its parts.  The prove-path MLE cache is
    /// derived from `traces`, so it is never supplied by the caller — that
    /// keeps the two representations from drifting apart.
    pub fn from_parts(
        commit: Com<SC>,
        pc_start: Val<SC>,
        traces: Vec<RowMajorMatrix<Val<SC>>>,
        chip_ordering: HashMap<String, usize>,
        constraints_map: HashMap<String, usize>,
    ) -> Self {
        Self {
            commit,
            pc_start,
            traces,
            preprocessed_mles: std::sync::OnceLock::new(),
            preprocessed_data: std::sync::OnceLock::new(),
            prep_pin: None,
            main_pin: None,
            chip_ordering,
            constraints_map,
        }
    }

    /// The preprocessed round's area pin this key was committed under (see
    /// `StarkMachine::prep_area_pin`).  Consuming builder.
    pub fn with_prep_pin(mut self, pin: Option<crate::jagged::AreaPin>) -> Self {
        self.prep_pin = pin;
        self
    }

    /// Set the main round's pin.  Consuming builder.
    pub fn with_main_pin(mut self, pin: Option<crate::jagged::AreaPin>) -> Self {
        self.main_pin = pin;
        self
    }

    /// Build a proving key whose preprocessed commit has already been computed.
    ///
    /// The commit is the expensive half of `setup`, and a caller that just
    /// built it has no reason to make [`Self::preprocessed_data`] build it a
    /// second time.  The supplied data MUST be the precompute of exactly these
    /// `traces` — it is what the preprocessed round of every shard proof opens
    /// against `commit`.
    #[allow(clippy::too_many_arguments)]
    pub fn from_parts_with_preprocessed_data(
        commit: Com<SC>,
        pc_start: Val<SC>,
        traces: Vec<RowMajorMatrix<Val<SC>>>,
        chip_ordering: HashMap<String, usize>,
        constraints_map: HashMap<String, usize>,
        preprocessed_data: std::sync::Arc<SC::PrepPrecomputed>,
    ) -> Self {
        let key = Self::from_parts(commit, pc_start, traces, chip_ordering, constraints_map);
        let _ = key.preprocessed_data.set(preprocessed_data);
        key
    }

    /// The preprocessed commit's prover data if it has already been built, and
    /// `None` if it has not — a peek that does NOT trigger the build.
    ///
    /// For carrying an already-paid commit onward (host key -> device key ->
    /// host key) without forcing one on a path that never opens the
    /// preprocessed round.
    pub fn preprocessed_data_if_built(&self) -> Option<&std::sync::Arc<SC::PrepPrecomputed>> {
        self.preprocessed_data.get()
    }

    /// The preprocessed traces in prove-path form, built once per key.
    ///
    /// Each entry is the zero-copy `Mle` view of the corresponding
    /// `self.traces[i]` (`Mle::from_row_major` moves the backing buffer and
    /// preserves row-major order, so `Mle::as_trace_ref()` round-trips the
    /// original cells byte-for-byte).
    pub fn preprocessed_mles(&self) -> &[std::sync::Arc<crate::whir::mle::Mle<Val<SC>>>] {
        self.preprocessed_mles.get_or_init(|| {
            use p3_maybe_rayon::prelude::*;
            self.traces
                .par_iter()
                .map(|t| std::sync::Arc::new(crate::whir::mle::Mle::from_row_major(t.clone())))
                .collect()
        })
    }

    /// GPU-worker slimming: move every preprocessed trace INTO its MLE form
    /// (`Mle::from_row_major` takes ownership, so this is a move, not the
    /// deep copy `preprocessed_mles` otherwise makes) and leave `traces`
    /// empty.  A worker's cached key then holds the cells once instead of
    /// twice; measured on a normalize key, `traces` was 294 MiB of a ~1.3 GB
    /// key, times 48 keys, times one process per card.
    ///
    /// Only for a key whose remaining readers of `traces` can read the MLE
    /// instead -- the device upload does (`preprocessed_trace_view`); the
    /// host prover and serialization do not, so never slim a key that will
    /// be proved with on the host or written out.  The precomputed commit is
    /// materialised first since it is built from `traces`.
    pub fn slim_traces_into_mles(&mut self) {
        if self.traces.is_empty() {
            return;
        }
        let _ = self.preprocessed_data();
        if self.preprocessed_mles.get().is_none() {
            use p3_maybe_rayon::prelude::*;
            let traces = std::mem::take(&mut self.traces);
            let mles: Vec<std::sync::Arc<crate::whir::mle::Mle<Val<SC>>>> = traces
                .into_par_iter()
                .map(|t| std::sync::Arc::new(crate::whir::mle::Mle::from_row_major(t)))
                .collect();
            let _ = self.preprocessed_mles.set(mles);
        } else {
            self.traces = Vec::new();
        }
    }

    /// Whether [`Self::slim_traces_into_mles`] has run: the cells live only
    /// in the MLE form.
    pub fn traces_slimmed(&self) -> bool {
        self.traces.is_empty() && self.preprocessed_mles.get().is_some_and(|m| !m.is_empty())
    }

    /// Row-major view of preprocessed trace `i`: from `traces`, or from the
    /// MLE form on a slimmed key (`Mle::as_trace_ref` is the same cells,
    /// byte for byte).
    pub fn preprocessed_trace_view(&self, i: usize) -> crate::whir::mle::TraceRef<'_, Val<SC>> {
        if !self.traces.is_empty() {
            let t = &self.traces[i];
            crate::whir::mle::TraceRef::new(&t.values, t.width)
        } else {
            self.preprocessed_mles()[i].as_trace_ref()
        }
    }

    /// The precomputed preprocessed commit, built on first use from `traces`
    /// in the SAME name/height order `setup` committed them in (the order
    /// `chip_ordering` records), so the rebuilt commitment reproduces
    /// `self.commit` exactly.
    pub fn preprocessed_data(&self) -> &std::sync::Arc<SC::PrepPrecomputed> {
        self.preprocessed_data.get_or_init(|| {
            let mut names: Vec<(usize, &String)> =
                self.chip_ordering.iter().map(|(n, i)| (*i, n)).collect();
            names.sort_unstable();
            let named: Vec<(String, RowMajorMatrix<Val<SC>>)> = names
                .into_iter()
                .zip(self.traces.iter())
                .map(|((_, name), trace)| (name.clone(), trace.clone()))
                .collect();
            std::sync::Arc::new(SC::prep_precompute(&named, self.prep_pin))
        })
    }

    /// Observes the values of the proving key into the challenger.
    pub fn observe_into(&self, challenger: &mut SC::Challenger) {
        challenger.observe(self.commit.clone());
        challenger.observe(self.pc_start);
        challenger.observe(Val::<SC>::ZERO);
    }
}

/// Serializable representation of a domain (shift + log_size).
/// Used in `StarkVerifyingKey` because `TwoAdicMultiplicativeCoset` does not
/// implement serde.
#[derive(Clone, Copy, Debug, Serialize, Deserialize)]
#[serde(bound(serialize = "F: Serialize"))]
#[serde(bound(deserialize = "F: DeserializeOwned"))]
pub struct SerializableDomain<F: Field> {
    pub shift: F,
    pub log_size: usize,
}

impl<F: p3_field::TwoAdicField> SerializableDomain<F> {
    /// Create from a concrete `TwoAdicMultiplicativeCoset`.
    pub fn from_coset(d: &p3_field::coset::TwoAdicMultiplicativeCoset<F>) -> Self {
        Self { shift: d.shift(), log_size: d.log_size() }
    }

    /// Reconstruct the concrete domain.
    pub fn to_coset(&self) -> p3_field::coset::TwoAdicMultiplicativeCoset<F> {
        p3_field::coset::TwoAdicMultiplicativeCoset::new(self.shift, self.log_size)
            .expect("invalid domain parameters")
    }
}

impl<F: Field> SerializableDomain<F> {
    /// Create from a PolynomialSpace-like domain (uses size to derive log_size).
    pub fn new(shift: F, log_size: usize) -> Self {
        Self { shift, log_size }
    }
}

/// A verifying key for a STARK.
#[derive(Clone, Serialize, Deserialize)]
#[serde(bound(serialize = ""))]
#[serde(bound(deserialize = ""))]
pub struct StarkVerifyingKey<SC: StarkGenericConfig> {
    /// The commitment to the preprocessed traces.
    pub commit: Com<SC>,
    /// The start pc of the program.
    pub pc_start: Val<SC>,
    /// The chip information.
    pub chip_information: Vec<(String, SerializableDomain<Val<SC>>, (usize, usize))>,
    /// The chip ordering.
    pub chip_ordering: HashMap<String, usize>,
}

#[derive(Clone, Serialize, Deserialize)]
#[serde(bound(serialize = "Dom<SC>: Serialize"))]
#[serde(bound(deserialize = "Dom<SC>: DeserializeOwned"))]
pub struct PartStarkVerifyingKey<SC: StarkGenericConfig> {
    /// The commitment to the preprocessed traces.
    pub commit: Com<SC>,
    /// The start pc of the program.
    pub pc_start: Val<SC>,
}

impl<SC: StarkGenericConfig> StarkVerifyingKey<SC> {
    /// Observes the values of the verifying key into the challenger.
    pub fn observe_into(&self, challenger: &mut SC::Challenger) {
        challenger.observe(self.commit.clone());
        challenger.observe(self.pc_start);
        challenger.observe(Val::<SC>::ZERO);
    }

    pub fn part_vk(&self) -> PartStarkVerifyingKey<SC> {
        PartStarkVerifyingKey { commit: self.commit.clone(), pc_start: self.pc_start }
    }
}

impl<SC: StarkGenericConfig> Debug for StarkVerifyingKey<SC> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("VerifyingKey").finish()
    }
}

impl<SC: StarkGenericConfig> Debug for PartStarkVerifyingKey<SC> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("PartVerifyingKey").finish()
    }
}

impl<SC: StarkGenericConfig, A: MachineAir<Val<SC>>> StarkMachine<SC, A> {
    /// Whether some chip keeps a global lookup among the lookups of its shard
    /// proof. Such a machine cannot be proved: global lookups are proved in
    /// global proofs ([`Self::with_deferred_global_lookups`]).
    pub fn has_global_lookups(&self) -> bool {
        self.chips
            .iter()
            .any(|chip| chip.sends().iter().chain(chip.receives().iter()).any(Lookup::is_global))
    }

    /// Moves every chip's global lookups out of the shard proofs, into
    /// global proofs made once the cross-shard challenge is known (see
    /// [`Chip::defer_global_lookups`]). A shard proof then depends on no other shard,
    /// so the shards are proved in one pass. Consuming builder.
    ///
    /// # Panics
    /// When a chip with a global lookup is outside the machine's global
    /// round, or reads a preprocessed column: a global proof opens the
    /// shard's global round and nothing else.
    pub fn with_deferred_global_lookups(mut self) -> Self {
        for chip in self.chips.iter_mut() {
            chip.defer_global_lookups();
            if chip.has_deferred_global_lookups() {
                let name = chip.name();
                assert!(
                    self.global_round.as_ref().is_some_and(|set| set.contains(&name)),
                    "chip {name} has a global lookup but is not in the machine's global round",
                );
                assert_eq!(
                    <A as p3_air::BaseAir<Val<SC>>>::preprocessed_width(&chip.air),
                    0,
                    "chip {name} has a global lookup and preprocessed columns",
                );
            }
        }
        self
    }

    /// Whether global proofs, not the shard proofs, close the machine's
    /// global lookups (see [`Self::with_deferred_global_lookups`]).
    pub fn defers_global_lookups(&self) -> bool {
        self.chips.iter().any(Chip::has_deferred_global_lookups)
    }

    /// Whether some chip has a global lookup, in its shard proof or deferred.
    pub fn has_cross_shard_lookups(&self) -> bool {
        self.chips.iter().any(|chip| chip.global_lookups().next().is_some())
    }

    /// The β seed dimension of the global challenge: `log2` of the widest
    /// global lookup's arity (its values plus the kind slot), rounded up
    /// to a power of two. A property of the machine, so every shard
    /// fingerprints a global message alike.
    pub fn global_beta_seed_dim(&self) -> usize {
        let max_arity = self
            .chips
            .iter()
            .flat_map(Chip::global_lookups)
            .map(|lookup| lookup.values.len() + 1)
            .max()
            .unwrap_or(1);
        max_arity.next_power_of_two().trailing_zeros() as usize
    }

    /// The views of every chip whose global lookups the machine defers, for
    /// the table slot `slot` of a global proof.
    pub fn global_views(&self, slot: usize) -> Vec<Chip<Val<SC>, crate::air::GlobalView<A>>> {
        self.chips
            .iter()
            .filter(|chip| chip.has_deferred_global_lookups())
            .map(|chip| chip.global_view(slot))
            .collect()
    }

    /// The table slot `slot` of a global proof for a shard whose global round
    /// is `round`: the views of the round's chips, in the round's order.
    pub fn global_view_chips(
        &self,
        round: &crate::logup_gkr::GlobalRoundBinding<Val<SC>>,
        slot: usize,
    ) -> Result<Vec<Chip<Val<SC>, crate::air::GlobalView<A>>>, String> {
        round
            .chips
            .iter()
            .map(|(name, _)| {
                let (base, _) = crate::chip::split_instance_name(name);
                self.chip_instance(name)
                    .filter(|_| self.global_round().is_some_and(|set| set.contains(base)))
                    .map(|chip| chip.global_view(slot))
                    .ok_or_else(|| format!("{name} is not a global-round chip of the machine"))
            })
            .collect()
    }

    /// The chips of the global-round family of a shard with the tables
    /// `tables` ([`Self::global_family`]), each with its width: the tables a
    /// shard commits in its global round, the ones it lacks without rows
    /// ([`crate::prover::pad_to_cluster`]). Empty without a family.
    pub fn global_family_widths<'a>(
        &self,
        tables: impl IntoIterator<Item = &'a str>,
    ) -> std::collections::BTreeMap<String, usize> {
        let mut by_instance: std::collections::BTreeMap<u32, Vec<&'a str>> =
            std::collections::BTreeMap::new();
        for table in tables {
            let (base, instance) = crate::chip::split_instance_name(table);
            by_instance.entry(instance).or_default().push(base);
        }
        let mut widths = std::collections::BTreeMap::new();
        for (instance, bases) in by_instance {
            for name in self.global_family(bases).into_iter().flatten() {
                if let Some(chip) = self.chips().iter().find(|chip| chip.name() == *name) {
                    widths.insert(
                        crate::chip::instance_name(name, instance),
                        <A as BaseAir<Val<SC>>>::width(chip.air.as_ref()),
                    );
                }
            }
        }
        widths
    }

    /// The pins a proof of a program with these per-chip ROW counts commits
    /// under on this machine: the smallest pin class both rounds fit
    /// (`RecursionPins::class_for_committed`), or `None` on a machine without
    /// pins.  Rows name chips of this machine; unknown names are ignored.
    /// Panics when no class holds the rows — the largest pin must be raised.
    ///
    /// On the core machine the main round takes its core pin class and the
    /// preprocessed round its natural geometry, written as the pin of its
    /// natural area and unpinned padding-column count.
    pub fn pins_for_rows(&self, rows: &[(String, usize)]) -> Option<crate::jagged::RecursionPins> {
        if self.recursion_pins.is_none() && !self.core_main_pins {
            return None;
        }
        let log_stack = crate::jagged_pcs::DEFAULT_LOG_STACKING_HEIGHT as usize;
        let (mut main, mut prep) = (0usize, 0usize);
        for (name, r) in rows {
            if let Some(chip) = self.chip_instance(name) {
                if !self.global_round.as_ref().is_some_and(|g| g.contains(&chip.base_name())) {
                    main += r * <A as BaseAir<Val<SC>>>::width(chip.air.as_ref());
                }
                if chip.instance() == 0 {
                    prep += r * chip.preprocessed_width();
                }
            }
        }
        let main_c = crate::jagged::committed_dense_len(main, log_stack);
        let prep_c = crate::jagged::committed_dense_len(prep, log_stack);
        if self.recursion_pins.is_none() {
            let cube = 1usize << self.max_log_row_count;
            return Some(crate::jagged::RecursionPins {
                prep: crate::jagged::AreaPin {
                    area: prep_c,
                    pad_columns: crate::jagged::unpinned_pad_columns(prep, log_stack, cube),
                },
                main: crate::jagged::core_main_pin(main),
            });
        }
        let pins = crate::jagged::RecursionPins::classes_for::<SC>()
            .iter()
            .find(|p| main_c <= p.main.area && prep_c <= p.prep.area)
            .unwrap_or_else(|| {
                panic!(
                    "area pin: rows commit {main_c} main / {prep_c} preprocessed cells, past \
                     every pin class (zkm_pcs::jagged::RECURSION_PIN_CLASSES)"
                )
            });
        Some(*pins)
    }

    /// Get an array containing a `ChipRef` for all the chips of this MIPS STARK machine.
    pub fn chips(&self) -> &[MachineChip<SC, A>] {
        &self.chips
    }

    /// Returns the number of public values elements.
    pub const fn num_pv_elts(&self) -> usize {
        self.num_pv_elts
    }

    /// Returns an iterator over the chips in the machine that are included in the given shard.
    pub fn shard_chips<'a, 'b>(
        &'a self,
        shard: &'b A::Record,
    ) -> impl Iterator<Item = &'b MachineChip<SC, A>>
    where
        'a: 'b,
    {
        self.chips.iter().filter(|chip| chip.included(shard))
    }

    /// The chips named by `chip_ordering`, in its order: instance `i` of a
    /// machine chip for a name `"{chip}@{i}"`, the chip itself for its own name.
    pub fn shard_chips_ordered(
        &self,
        chip_ordering: &HashMap<String, usize>,
    ) -> Vec<MachineChip<SC, A>> {
        let mut named: Vec<(&String, &usize)> = chip_ordering.iter().collect();
        named.sort_by_key(|(_, index)| **index);
        named.into_iter().filter_map(|(name, _)| self.chip_instance(name)).collect()
    }

    /// Instance `i` of the machine chip a name `"{chip}@{i}"` (or `"{chip}"`,
    /// instance 0) denotes; `None` if the machine has no such chip.
    pub fn chip_instance(&self, name: &str) -> Option<MachineChip<SC, A>> {
        let (base, instance) = crate::chip::split_instance_name(name);
        let chip = self.chips.iter().find(|chip| chip.name() == base)?;
        Some(if instance == 0 { chip.clone() } else { chip.with_instance(instance) })
    }

    /// Returns the machine chips present in a shard, keyed by the proof's
    /// per-chip log-height map, in the shard's chip order.  Shard chip
    /// order IS name order (`commit()` sorts the shard's traces by chip
    /// name), so the name-sorted `BTreeMap` keys reproduce it exactly.
    pub fn shard_chips_named<V>(
        &self,
        chip_heights: &std::collections::BTreeMap<String, V>,
    ) -> Vec<MachineChip<SC, A>> {
        chip_heights.keys().filter_map(|name| self.chip_instance(name)).collect()
    }

    /// Returns the config of the machine.
    pub const fn config(&self) -> &SC {
        &self.config
    }

    /// Debugs the constraints of the given records.
    #[instrument("debug constraints", level = "debug", skip_all)]
    pub fn debug_constraints(
        &self,
        pk: &StarkProvingKey<SC>,
        records: Vec<A::Record>,
        challenger: &mut SC::Challenger,
    ) where
        SC::Val: PrimeField32,
        A: for<'a> Air<DebugConstraintBuilder<'a, Val<SC>, SC::Challenge>>,
    {
        tracing::debug!("checking constraints for each shard");

        let mut permutation_challenges: Vec<SC::Challenge> = Vec::new();
        for _ in 0..2 {
            permutation_challenges.push(challenger.sample_algebra_element());
        }

        for _ in 0..2 {
            permutation_challenges.push(challenger.sample_algebra_element());
        }

        for shard in records.iter() {
            let chips = self.shard_chips(shard).collect::<Vec<_>>();

            let pre_traces = chips
                .iter()
                .map(|chip| pk.chip_ordering.get(&chip.name()).map(|index| &pk.traces[*index]))
                .collect::<Vec<_>>();
            let mut traces = chips
                .par_iter()
                .map(|chip| chip.generate_trace(shard, &mut A::Record::default()).unwrap())
                .zip(pre_traces)
                .collect::<Vec<_>>();

            let mut permutation_traces = Vec::with_capacity(chips.len());
            let mut chip_cumulative_sums = Vec::with_capacity(chips.len());
            tracing::debug_span!("generate permutation traces").in_scope(|| {
                let permutation_data = chips.par_iter().zip(traces.par_iter_mut()).map(
                    |(chip, (main_trace, pre_trace))| {
                        let (trace, local_sum) = chip.generate_permutation_trace(
                            *pre_trace,
                            main_trace,
                            &permutation_challenges,
                        );
                        (trace, local_sum)
                    },
                );
                #[cfg(not(target_os = "zkvm"))]
                permutation_data
                    .unzip_into_vecs(&mut permutation_traces, &mut chip_cumulative_sums);
                #[cfg(target_os = "zkvm")]
                {
                    (permutation_traces, chip_cumulative_sums) = permutation_data.unzip();
                }
            });

            let local_cumulative_sum = chip_cumulative_sums.iter().copied().sum::<SC::Challenge>();

            if !local_cumulative_sum.is_zero() {
                tracing::warn!("Local cumulative sum is not zero");
                tracing::debug_span!("debug local lookups").in_scope(|| {
                    debug_lookups_with_all_chips::<SC, A>(
                        self,
                        pk,
                        std::slice::from_ref(shard),
                        LookupKind::all_kinds(),
                        LookupScope::Local,
                    )
                });
                panic!("Local cumulative sum is not zero");
            }

            for i in 0..chips.len() {
                let trace_width = traces[i].0.width();
                let pre_width = traces[i].1.map_or(0, p3_matrix::Matrix::width);
                let permutation_width = permutation_traces[i].width()
                    * <SC::Challenge as BasedVectorSpace<SC::Val>>::DIMENSION;
                let total_width = trace_width + pre_width + permutation_width;
                tracing::debug!(
                    "{:<11} | Main Cols = {:<5} | Pre Cols = {:<5} | Perm Cols = {:<5} | Rows = {:<10} | Cells = {:<10}",
                    chips[i].name(),
                    trace_width,
                    pre_width,
                    permutation_width,
                    traces[i].0.height(),
                    total_width * traces[i].0.height(),
                );
            }

            tracing::info_span!("debug constraints").in_scope(|| {
                for i in 0..chips.len() {
                    let preprocessed_trace =
                        pk.chip_ordering.get(&chips[i].name()).map(|index| &pk.traces[*index]);
                    debug_constraints::<SC, A>(
                        chips[i],
                        preprocessed_trace,
                        &traces[i].0,
                        &permutation_traces[i],
                        &permutation_challenges,
                        &shard.public_values(),
                        &chip_cumulative_sums[i],
                    );
                }
            });
        }

        tracing::info!("Constraints verified successfully");

        let global_balanced = tracing::debug_span!("debug global lookups").in_scope(|| {
            debug_lookups_with_all_chips::<SC, A>(
                self,
                pk,
                &records,
                LookupKind::all_kinds(),
                LookupScope::Global,
            )
        });
        assert!(global_balanced, "the global lookups do not balance across the shards");
    }
}

impl<SC: StarkGenericConfig, A: MachineAir<Val<SC>> + Air<SymbolicAirBuilder<Val<SC>>>>
    StarkMachine<SC, A>
{
    /// The setup preprocessing phase.
    ///
    /// Given a program, this function generates the proving and verifying keys. The keys correspond
    /// to the program code and other preprocessed columns such as lookup tables.
    #[instrument("setup machine", level = "debug", skip_all)]
    #[allow(clippy::map_unwrap_or)]
    #[allow(clippy::redundant_closure_for_method_calls)]
    pub fn setup(&self, program: &A::Program) -> (StarkProvingKey<SC>, StarkVerifyingKey<SC>) {
        let parent_span = tracing::debug_span!("generate preprocessed traces");
        let (named_preprocessed_traces, num_constraints): (Vec<_>, Vec<_>) =
            parent_span.in_scope(|| {
                self.chips()
                    .par_iter()
                    .map(|chip| {
                        let chip_name = chip.name();
                        let begin = Instant::now();
                        let prep_trace = chip.generate_preprocessed_trace(program);
                        tracing::debug!(
                            parent: &parent_span,
                            "generated preprocessed trace for chip {} in {:?}",
                            chip_name,
                            begin.elapsed()
                        );
                        let expected_width = prep_trace.as_ref().map(|t| t.width()).unwrap_or(0);
                        assert_eq!(
                            expected_width,
                            chip.preprocessed_width(),
                            "Incorrect number of preprocessed columns for chip {chip_name}"
                        );

                        let num_main_constraints =
                            capture_machine_constraints(chip.air.as_ref()).constraint_counts().base;

                        let num_permutation_constraints = count_permutation_constraints(
                            &chip.sends,
                            &chip.receives,
                            chip.logup_batch_size(),
                        );

                        (
                            prep_trace.map(move |t| (chip.name(), t)),
                            (chip_name, num_main_constraints + num_permutation_constraints),
                        )
                    })
                    .unzip()
            });

        let mut named_preprocessed_traces =
            named_preprocessed_traces.into_iter().flatten().collect::<Vec<_>>();

        named_preprocessed_traces.sort_by(|a, b| a.0.cmp(&b.0));

        let chip_information: Vec<_> = named_preprocessed_traces
            .iter()
            .map(|(name, trace)| {
                let ser_domain = SerializableDomain::new(
                    Val::<SC>::ONE,
                    crate::shard_level::ceil_log2(trace.height()),
                );
                (name.to_owned(), ser_domain, (trace.width(), trace.height()))
            })
            .collect();

        let named: Vec<(String, RowMajorMatrix<Val<SC>>)> = named_preprocessed_traces
            .iter()
            .map(|(name, trace)| (name.to_string(), trace.clone()))
            .collect();
        let pins = program.area_pins().or(self.recursion_pins);
        let prep_precomputed = SC::prep_precompute(&named, pins.map(|p| p.prep));
        let commit = prep_precomputed.commit_root();

        let chip_ordering = named_preprocessed_traces
            .iter()
            .enumerate()
            .map(|(i, (name, _))| (name.to_owned(), i))
            .collect::<HashMap<_, _>>();

        let constraints_map: HashMap<_, _> = num_constraints.into_iter().collect();

        let traces =
            named_preprocessed_traces.into_iter().map(|(_, trace)| trace).collect::<Vec<_>>();

        let pc_start = program.pc_start();

        (
            StarkProvingKey {
                commit: commit.clone(),
                pc_start,
                traces,
                preprocessed_mles: std::sync::OnceLock::new(),
                preprocessed_data: {
                    let cell = std::sync::OnceLock::new();
                    let _ = cell.set(std::sync::Arc::new(prep_precomputed));
                    cell
                },
                prep_pin: pins.map(|p| p.prep),
                main_pin: pins.map(|p| p.main),
                chip_ordering: chip_ordering.clone(),
                constraints_map,
            },
            StarkVerifyingKey { commit, pc_start, chip_information, chip_ordering },
        )
    }

    /// Whether this machine anchors its shards' public values: some chip of
    /// the machine uses a bus `eval_public_values` closes (the core machine
    /// does; the recursion machines do not).  Decided over every chip of the
    /// machine, so a shard cannot opt out by the chip set its proof names.
    pub fn has_public_value_buses(&self) -> bool {
        crate::shard_level::verifier::chips_touch_public_value_buses(self.chips.iter())
    }

    /// The cross-shard challenge of a proof whose shards commit the global
    /// rounds `rounds`, in shard order, on the lanes `lanes`
    /// ([`Self::global_chain_heads`]), under the verifying key `vk_challenger` has
    /// observed (the machine's challenger after the key), with its proof of
    /// work ground; `None` for a machine without global lookups.
    ///
    /// Its digest `h_star` is the value of the hash chain after the last
    /// shard, the last entry of [`Self::global_chain`].
    pub fn global_challenge<'a>(
        &self,
        vk_challenger: &SC::Challenger,
        rounds: impl IntoIterator<Item = Option<&'a crate::logup_gkr::GlobalRoundBinding<Val<SC>>>>,
        lanes: impl IntoIterator<Item = u8>,
    ) -> Option<crate::logup_gkr::GlobalChallenge<Val<SC>, <SC as StarkGenericConfig>::Challenge>>
    where
        Val<SC>: 'a,
    {
        let chain = self.global_chain(vk_challenger, rounds, lanes);
        self.global_challenge_at(*chain.last().expect("the chain holds at least its start"))
    }

    /// The global challenge of a proof whose hash chain ends at `h_star`, with
    /// its proof of work ground; `None` for a machine without global lookups.
    pub fn global_challenge_at(
        &self,
        h_star: [Val<SC>; 8],
    ) -> Option<crate::logup_gkr::GlobalChallenge<Val<SC>, <SC as StarkGenericConfig>::Challenge>>
    {
        self.has_cross_shard_lookups().then(|| {
            crate::logup_gkr::GlobalChallenge::grind(
                self.config.challenger(),
                h_star,
                self.global_beta_seed_dim(),
            )
        })
    }

    /// The global challenge a verifier accepts for a proof whose shards commit
    /// the global rounds `rounds` on the lanes `lanes`
    /// ([`Self::global_chain_heads`]) under the verifying key `vk_challenger` has
    /// observed, and whose shards carry the proof-of-work witnesses
    /// `pow_witnesses`: every round must be on one of the
    /// [`crate::logup_gkr::GLOBAL_CHAIN_LANE_COUNT`] lanes, every shard must carry
    /// the same witness, and it must pass the proof of work. `Ok(None)` for a
    /// machine without global lookups.
    #[allow(clippy::type_complexity)]
    pub fn verify_global_challenge<'a>(
        &self,
        vk_challenger: &SC::Challenger,
        rounds: impl IntoIterator<Item = Option<&'a crate::logup_gkr::GlobalRoundBinding<Val<SC>>>>,
        lanes: impl IntoIterator<Item = u8>,
        pow_witnesses: impl IntoIterator<Item = Option<Val<SC>>>,
    ) -> Result<
        Option<crate::logup_gkr::GlobalChallenge<Val<SC>, <SC as StarkGenericConfig>::Challenge>>,
        String,
    >
    where
        Val<SC>: 'a,
    {
        if !self.has_cross_shard_lookups() {
            return Ok(None);
        }
        let mut witness = None;
        for w in pow_witnesses {
            let w = w.ok_or("a shard carries no global proof-of-work witness")?;
            if *witness.get_or_insert(w) != w {
                return Err("the shards carry different global proof-of-work witnesses".into());
            }
        }
        let witness = witness.ok_or("a proof without shards")?;
        let mut state = self.global_chain_heads_start(vk_challenger);
        for shard in rounds.into_iter().zip_longest(lanes) {
            let itertools::EitherOrBoth::Both(round, lane) = shard else {
                return Err("the shards' global rounds and lanes differ in number".into());
            };
            if usize::from(lane) >= crate::logup_gkr::GLOBAL_CHAIN_LANE_COUNT {
                return Err(format!("a shard names lane {lane} of the global hash chain"));
            }
            state = self.global_chain_heads_next(&state, round, lane);
        }
        let h_star = self.global_chain_value(&state);
        crate::logup_gkr::GlobalChallenge::derive(
            self.config.challenger(),
            h_star,
            witness,
            self.global_beta_seed_dim(),
        )
        .map(Some)
        .ok_or_else(|| "the global proof-of-work witness fails".into())
    }

    /// The lane heads of the global hash chain of a proof whose shards commit
    /// the global rounds `rounds`, in shard order, under the verifying key
    /// `vk_challenger` has observed: the heads before the first shard, then
    /// the heads after each shard. `lanes` names, for each shard, the lane its
    /// round extends; the entry of a shard without a round is not read.
    ///
    /// Every lane starts at the key's digest, and a shard's round extends its
    /// lane by one [`crate::logup_gkr::extend_global_chain_head`]. A shard without a
    /// round leaves every lane where it is, so each lane is a hash chain over
    /// its rounds alone: what the global proofs reopen.
    ///
    /// # Panics
    /// When a round names a lane that does not exist, or `rounds` and `lanes`
    /// differ in length.
    pub fn global_chain_heads<'a>(
        &self,
        vk_challenger: &SC::Challenger,
        rounds: impl IntoIterator<Item = Option<&'a crate::logup_gkr::GlobalRoundBinding<Val<SC>>>>,
        lanes: impl IntoIterator<Item = u8>,
    ) -> Vec<crate::logup_gkr::GlobalChainHeads<Val<SC>>>
    where
        Val<SC>: 'a,
    {
        let mut states = vec![self.global_chain_heads_start(vk_challenger)];
        for (round, lane) in rounds.into_iter().zip_eq(lanes) {
            let state = states.last().expect("the chain holds at least its start");
            states.push(self.global_chain_heads_next(state, round, lane));
        }
        states
    }

    /// The global hash chain of a proof, for the `rounds` and `lanes` of
    /// [`Self::global_chain_heads`]: its value before the first shard, then its
    /// value after each shard, each the digest of the lane heads there
    /// ([`Self::global_chain_value`]). The last entry is the `h_star`
    /// [`Self::global_challenge`] derives from.
    ///
    /// The digest is collision resistant, so a chain value fixes its lane
    /// heads, and a shard without a round leaves the value where it is.
    pub fn global_chain<'a>(
        &self,
        vk_challenger: &SC::Challenger,
        rounds: impl IntoIterator<Item = Option<&'a crate::logup_gkr::GlobalRoundBinding<Val<SC>>>>,
        lanes: impl IntoIterator<Item = u8>,
    ) -> Vec<[Val<SC>; 8]>
    where
        Val<SC>: 'a,
    {
        self.global_chain_heads(vk_challenger, rounds, lanes)
            .iter()
            .map(|state| self.global_chain_value(state))
            .collect()
    }

    /// The lane heads of the global hash chain before the first shard: every
    /// lane at the digest of the verifying key `vk_challenger` has observed.
    pub fn global_chain_heads_start(
        &self,
        vk_challenger: &SC::Challenger,
    ) -> crate::logup_gkr::GlobalChainHeads<Val<SC>> {
        [crate::logup_gkr::global_digest(vk_challenger.clone());
            crate::logup_gkr::GLOBAL_CHAIN_LANE_COUNT]
    }

    /// The lane heads of the global hash chain after a shard whose global
    /// round is `round`, on lane `lane`, from the heads `lanes` before the
    /// shard. A shard without a round leaves the heads as they are, whatever
    /// its `lane`. A prover that learns the rounds one at a time builds the
    /// states of [`Self::global_chain_heads`] with this.
    ///
    /// # Panics
    /// When a round names a lane that does not exist.
    pub fn global_chain_heads_next(
        &self,
        lanes: &crate::logup_gkr::GlobalChainHeads<Val<SC>>,
        round: Option<&crate::logup_gkr::GlobalRoundBinding<Val<SC>>>,
        lane: u8,
    ) -> crate::logup_gkr::GlobalChainHeads<Val<SC>> {
        let mut next = *lanes;
        if let Some(round) = round {
            let head = next
                .get_mut(usize::from(lane))
                .expect("a global round is on one of the lanes of the hash chain");
            *head = crate::logup_gkr::extend_global_chain_head(
                self.config.challenger(),
                head,
                Some(round),
            );
        }
        next
    }

    /// The value of the global hash chain whose lane heads are `lanes`
    /// ([`crate::logup_gkr::global_chain_heads_digest`]).
    pub fn global_chain_value(
        &self,
        lanes: &crate::logup_gkr::GlobalChainHeads<Val<SC>>,
    ) -> [Val<SC>; 8] {
        crate::logup_gkr::global_chain_heads_digest(self.config.challenger(), lanes)
    }

    /// Puts the global rounds of `proofs`, in shard order, on the lanes of
    /// the global hash chain in turn
    /// ([`crate::logup_gkr::round_robin_global_chain_lanes`]). Any lane is valid
    /// for any round: a prover with several devices sets each proof's
    /// `global_chain_lane` itself, before it derives the global challenge.
    pub fn assign_global_chain_lanes(&self, proofs: &mut [ShardProof<SC>]) {
        let lanes = crate::logup_gkr::round_robin_global_chain_lanes(
            proofs.iter().map(|proof| self.global_round_binding(proof).is_some()),
        );
        for (proof, lane) in proofs.iter_mut().zip(lanes) {
            proof.global_chain_lane = lane;
        }
    }

    /// The global round `proof` commits, as the hash chain absorbs it: its
    /// commitment and the heights of the shard's global-round chips. `None`
    /// for a shard without one.
    pub fn global_round_binding(
        &self,
        proof: &ShardProof<SC>,
    ) -> Option<crate::logup_gkr::GlobalRoundBinding<Val<SC>>> {
        let set = self.global_round()?;
        let shard = &proof.jagged_shard_proof;
        let commitment = shard.global_round()?.commitment;
        let chips = shard
            .chip_heights
            .iter()
            .filter(|(name, _)| set.contains(crate::chip::split_instance_name(name.as_str()).0))
            .map(|(name, &height)| (name.clone(), height))
            .collect();
        Some(crate::logup_gkr::GlobalRoundBinding { commitment, chips })
    }

    /// The stacking blocks the global round `round` commits
    /// ([`crate::jagged::global_round_dense_len`]). Each first-round query of
    /// the round's global proof opens one row of every block, so the blocks
    /// measure what verifying that proof costs.
    pub fn global_round_blocks(
        &self,
        round: &crate::logup_gkr::GlobalRoundBinding<Val<SC>>,
    ) -> usize {
        let log_stack = crate::jagged_pcs::DEFAULT_LOG_STACKING_HEIGHT as usize;
        let cube = 1usize << self.max_log_row_count;
        let cells: usize = round
            .chips
            .iter()
            .map(|(name, height)| {
                let (base, _) = crate::chip::split_instance_name(name);
                let width = self
                    .chips()
                    .iter()
                    .find(|chip| chip.name() == base)
                    .map_or(0, |chip| <A as BaseAir<Val<SC>>>::width(chip.air.as_ref()));
                height * width
            })
            .sum();
        crate::jagged::global_round_dense_len(cells, log_stack, cube) >> log_stack
    }

    /// Groups consecutive global rounds into global proofs of at most
    /// `per_proof` rounds: the ranges of `rounds` each proof opens, in order.
    /// The rounds of one group commit fewer cells together than the area a
    /// verifier accepts in the trace rounds of one proof, so a round too
    /// large to share is opened alone.
    pub fn global_proof_groups<'a>(
        &self,
        rounds: impl IntoIterator<Item = &'a crate::logup_gkr::GlobalRoundBinding<Val<SC>>>,
        per_proof: usize,
    ) -> Vec<core::ops::Range<usize>>
    where
        Val<SC>: 'a,
    {
        crate::logup_gkr::global_round_area_groups(
            rounds.into_iter().map(|round| self.global_round_blocks(round)),
            per_proof,
        )
    }

    /// The most rounds of the chips `chips` at `blocks` stacking blocks each
    /// that [`Self::global_chain_lane_proof_groups`] puts in one global proof: as
    /// many as the recursion program that verifies the proof can hold
    /// ([`crate::logup_gkr::global_round_groups`]) with its tables within the
    /// row cube ([`crate::logup_gkr::global_rounds_within_the_row_cube`]),
    /// within the area limit ([`crate::logup_gkr::global_round_area_groups`]).
    pub fn max_global_rounds_per_proof(
        &self,
        chips: &std::collections::BTreeSet<String>,
        blocks: usize,
    ) -> usize {
        let most = crate::logup_gkr::MAX_GLOBAL_ROUNDS_PER_PROOF
            .min(crate::logup_gkr::global_rounds_within_the_row_cube(blocks));
        let cells = self.global_round_shape_leaf_cells(chips.iter().map(String::as_str), blocks);
        let held = crate::logup_gkr::global_round_groups(&vec![((), cells); most], most)[0].len();
        crate::logup_gkr::global_round_area_groups(core::iter::repeat_n(blocks, held), most)[0]
            .len()
    }

    /// [`Self::global_round_leaf_cells`] of a round of the chips `chips` at
    /// `blocks` stacking blocks.
    fn global_round_shape_leaf_cells<'a>(
        &self,
        chips: impl IntoIterator<Item = &'a str>,
        blocks: usize,
    ) -> usize {
        let (mut tables, mut columns) = (0usize, 0usize);
        for name in chips {
            let (base, _) = crate::chip::split_instance_name(name);
            tables += 1;
            columns += self
                .chips()
                .iter()
                .find(|chip| chip.name() == base)
                .map_or(0, |chip| <A as BaseAir<Val<SC>>>::width(chip.air.as_ref()));
        }
        crate::logup_gkr::global_round_leaf_cells(blocks, tables, columns)
    }

    /// What the global round `round` adds to the main round of the recursion
    /// program that verifies its global proof, in cells, by the stacking
    /// blocks it commits, its tables and their columns
    /// ([`crate::logup_gkr::global_round_leaf_cells`]).
    pub fn global_round_leaf_cells(
        &self,
        round: &crate::logup_gkr::GlobalRoundBinding<Val<SC>>,
    ) -> usize {
        self.global_round_shape_leaf_cells(
            round.chips.iter().map(|(name, _)| name.as_str()),
            self.global_round_blocks(round),
        )
    }

    /// Groups the consecutive global rounds of one lane of the global hash
    /// chain, the earliest first, into the global proofs a prover makes of
    /// them: the ranges of `rounds` each proof opens, in order. The lane's
    /// rounds alone decide its groups, so a prover with several devices can
    /// group each lane where its rounds are.
    ///
    /// A group holds rounds of one shape, the same chips at the same number of
    /// stacking blocks, cut by [`crate::logup_gkr::global_round_groups`] to
    /// what the recursion program that verifies the proof can hold
    /// ([`Self::global_round_leaf_cells`]) and, within the area limit, to at
    /// most `per_proof` rounds and to as many as keep that program's tables
    /// within the row cube
    /// ([`crate::logup_gkr::global_rounds_within_the_row_cube`]), by
    /// [`Self::global_proof_groups`]. The
    /// rounds of a proof then have one geometry, so proofs of as many rounds
    /// of one shape are verified by one recursion program.
    pub fn global_chain_lane_proof_groups<'a>(
        &self,
        rounds: impl IntoIterator<Item = &'a crate::logup_gkr::GlobalRoundBinding<Val<SC>>>,
        per_proof: usize,
    ) -> Vec<core::ops::Range<usize>>
    where
        Val<SC>: 'a,
    {
        let rounds = rounds.into_iter().collect_vec();
        let shapes = rounds
            .iter()
            .map(|round| {
                let blocks = self.global_round_blocks(round);
                let chips = round.chips.iter().map(|(name, _)| name.as_str()).collect_vec();
                ((chips, blocks), self.global_round_leaf_cells(round))
            })
            .collect_vec();
        let per_proof = per_proof.clamp(1, crate::logup_gkr::MAX_GLOBAL_ROUNDS_PER_PROOF);
        let mut groups = Vec::new();
        let mut run = 0;
        while run < shapes.len() {
            let end =
                (run..shapes.len()).find(|&i| shapes[i].0 != shapes[run].0).unwrap_or(shapes.len());
            let blocks = shapes[run].0 .1;
            let per_proof =
                per_proof.min(crate::logup_gkr::global_rounds_within_the_row_cube(blocks));
            for group in crate::logup_gkr::global_round_groups(&shapes[run..end], per_proof) {
                let start = run + group.start;
                let end = run + group.end;
                groups.extend(
                    self.global_proof_groups(rounds[start..end].iter().copied(), per_proof)
                        .into_iter()
                        .map(|part| start + part.start..start + part.end),
                );
            }
            run = end;
        }
        groups
    }

    /// Groups the global rounds of a proof into its global proofs. `rounds`
    /// holds, in shard order, the lane of each round, the round, and what the
    /// caller keeps with it. A group is the consecutive rounds of one lane
    /// that one global proof opens, the earliest first
    /// ([`Self::global_chain_lane_proof_groups`]); the lanes come in order and each
    /// lane's groups earliest first.
    ///
    /// # Panics
    /// When a round names a lane the chain does not have.
    #[allow(clippy::type_complexity)]
    pub fn global_proof_groups_by_lane<'a, T>(
        &self,
        rounds: impl IntoIterator<Item = (u8, &'a crate::logup_gkr::GlobalRoundBinding<Val<SC>>, T)>,
        per_proof: usize,
    ) -> Vec<Vec<(&'a crate::logup_gkr::GlobalRoundBinding<Val<SC>>, T)>>
    where
        Val<SC>: 'a,
    {
        let mut lanes: [Vec<_>; crate::logup_gkr::GLOBAL_CHAIN_LANE_COUNT] =
            core::array::from_fn(|_| Vec::new());
        for (lane, round, kept) in rounds {
            lanes[usize::from(lane)].push((round, kept));
        }
        let mut groups = Vec::new();
        for of_lane in lanes {
            let cuts = self
                .global_chain_lane_proof_groups(of_lane.iter().map(|(round, _)| *round), per_proof);
            let mut of_lane = of_lane.into_iter();
            groups
                .extend(cuts.into_iter().map(|cut| of_lane.by_ref().take(cut.len()).collect_vec()));
        }
        groups
    }

    /// The global rounds the global proof `proof` opens, read off its table
    /// slots: slot `s` gives the commitment of the proof's trace round `s`,
    /// the last one its main round, and the heights of the chips whose views
    /// the proof names in that slot.
    pub fn global_proof_rounds(
        &self,
        proof: &ShardProof<SC>,
    ) -> Result<Vec<crate::logup_gkr::GlobalRoundBinding<Val<SC>>>, String> {
        let shard = &proof.jagged_shard_proof;
        let slots = shard.preceding_rounds.len() + 1;
        let max = crate::logup_gkr::MAX_GLOBAL_ROUNDS_PER_PROOF;
        if slots > max {
            return Err(format!("a global proof opens {slots} rounds, a verifier accepts {max}"));
        }
        let mut rounds = shard
            .preceding_rounds
            .iter()
            .map(|round| round.commitment)
            .chain([shard.main_commitment])
            .map(|commitment| crate::logup_gkr::GlobalRoundBinding {
                commitment,
                chips: Vec::new(),
            })
            .collect_vec();
        for (view, &height) in shard.chip_heights.iter() {
            let (slot, chip) = crate::air::GlobalView::<A>::slot_and_chip(view)
                .filter(|(slot, _)| *slot < slots)
                .ok_or_else(|| {
                    format!("{view} names no table slot of a global proof of {slots} rounds")
                })?;
            rounds[slot].chips.push((chip.to_string(), height));
        }
        Ok(rounds)
    }

    /// Checks that every chip with a global-scope lookup is committed in
    /// the global round, so all the columns a global message reads are
    /// committed before the global challenge is drawn.
    pub fn check_global_round(&self) -> Result<(), String> {
        for chip in self.chips.iter() {
            let global = chip.global_lookups().next().is_some();
            let committed = self.global_round().is_some_and(|set| set.contains(&chip.name()));
            if global && !committed {
                return Err(format!(
                    "chip {} has a global lookup but is not in the machine's global round",
                    chip.name()
                ));
            }
        }
        Ok(())
    }

    /// An upper bound on the global lookups the shard of `round` adds to
    /// either direction: each chip's height times its
    /// [`Chip::global_lookups_per_row`]. It bounds the lookups themselves
    /// where the chips constrain every global lookup's multiplicity to a bit.
    pub fn global_lookup_count(
        &self,
        round: &crate::logup_gkr::GlobalRoundBinding<Val<SC>>,
    ) -> u64 {
        round
            .chips
            .iter()
            .map(|(name, height)| {
                let (base, _) = crate::chip::split_instance_name(name);
                let per_row = self
                    .chips
                    .iter()
                    .find(|chip| chip.name() == base)
                    .map_or(0, Chip::global_lookups_per_row);
                *height as u64 * per_row as u64
            })
            .sum()
    }

    /// Checks that a proof whose shards commit `rounds` holds fewer global
    /// lookups in either direction than the field's characteristic, by the
    /// unit count of [`crate::logup_gkr::GLOBAL_LOOKUP_UNIT_BITS`].
    pub fn check_global_lookup_count<'a>(
        &self,
        rounds: impl IntoIterator<Item = &'a crate::logup_gkr::GlobalRoundBinding<Val<SC>>>,
    ) -> Result<(), String>
    where
        Val<SC>: 'a,
    {
        let max = crate::logup_gkr::max_global_lookup_units::<Val<SC>>();
        let units: u64 = rounds
            .into_iter()
            .map(|round| crate::logup_gkr::global_lookup_units(self.global_lookup_count(round)))
            .fold(0, u64::saturating_add);
        if units > max {
            return Err(format!(
                "the proof's global rounds count {units} units of global lookups, a verifier \
                 accepts {max}",
            ));
        }
        Ok(())
    }

    /// The preprocessed round's chip set: every chip with preprocessed columns,
    /// BY NAME -- exactly what `setup` commits, and in the order it commits it.
    ///
    /// `setup` asserts that a chip's generated preprocessed trace is `Some` iff
    /// `preprocessed_width() > 0` (the `map_or(0, width) == preprocessed_width()`
    /// check), so the set is a property of the MACHINE and needs neither the
    /// program nor the verifying key to reconstruct.
    pub fn preprocessed_chip_dims(&self) -> Vec<(String, usize)> {
        let mut dims: Vec<(String, usize)> = self
            .chips()
            .iter()
            .filter_map(|c| {
                let w = <A as p3_air::BaseAir<Val<SC>>>::preprocessed_width(c.air.as_ref());
                (w > 0).then(|| (<A as MachineAir<Val<SC>>>::name(c.air.as_ref()), w))
            })
            .collect();
        dims.sort_by(|a, b| a.0.cmp(&b.0));
        dims
    }

    /// Generates the dependencies of the given records.
    #[allow(clippy::needless_for_each)]
    pub fn generate_dependencies(
        &self,
        records: &mut [A::Record],
        _opts: &<A::Record as MachineRecord>::Config,
        chips_filter: Option<&[String]>,
    ) -> Result<(), A::Error> {
        let chips = self
            .chips
            .iter()
            .filter(|chip| {
                if let Some(chips_filter) = chips_filter {
                    chips_filter.contains(&chip.name())
                } else {
                    true
                }
            })
            .collect::<Vec<_>>();

        let serial = !crate::diagnostics::env_flag("ZIREN_DEPS_PARALLEL", false);
        for record in records.iter_mut() {
            if !serial {
                let _phase = tracing::debug_span!("parallel dependencies").entered();
                let included: Vec<&_> = chips
                    .iter()
                    .filter(|c| {
                        !crate::device_byte_lookups::chip_byte_lookups_on_device(&c.name())
                            && c.included(record)
                    })
                    .collect();
                let outputs: Vec<Result<A::Record, A::Error>> = included
                    .par_iter()
                    .map(|chip| {
                        let _span =
                            tracing::debug_span!("chip dependencies", chip = chip.name()).entered();
                        let mut output = A::Record::default();
                        chip.generate_dependencies(record, &mut output)?;
                        Ok(output)
                    })
                    .collect();
                for out in outputs {
                    match out {
                        Ok(mut output) => record.append(&mut output),
                        Err(e) => {
                            tracing::error!(
                                "Error generating dependencies (parallel phase): {:?}",
                                e
                            );
                            return Err(e);
                        }
                    }
                }
            } else {
                for chip in chips.iter() {
                    if crate::device_byte_lookups::chip_byte_lookups_on_device(&chip.name()) {
                        continue;
                    }
                    if !chip.included(record) {
                        continue;
                    }
                    let span = tracing::debug_span!("chip dependencies", chip = chip.name());
                    let _enter = span.enter();
                    let mut output = A::Record::default();
                    if let Err(e) = chip.generate_dependencies(record, &mut output) {
                        tracing::error!(
                            "Error generating dependencies for chip {}: {:?}",
                            chip.name(),
                            e
                        );
                        return Err(e);
                    }
                    record.append(&mut output);
                }
            }
        }
        Ok(())
    }

    /// Verify that a proof is complete and valid given a verifying key.
    ///
    /// A machine with global lookups defers them to global proofs
    /// ([`Self::with_deferred_global_lookups`]): its shard proofs are
    /// verified one by one, and the global proofs under the challenge
    /// [`Self::verify_global_challenge`] accepts for the shards' global
    /// rounds.
    pub fn verify(
        &self,
        vk: &StarkVerifyingKey<SC>,
        proof: &MachineProof<SC>,
        challenger: &mut SC::Challenger,
    ) -> Result<(), MachineVerificationError<SC>>
    where
        SC::Challenger: Clone + Sync,
        SC: Sync,
        Com<SC>: Sync,
        ShardProof<SC>: Sync,
        A: Sync
            + for<'a> Air<VerifierConstraintFolder<'a, SC>>
            + for<'b> Air<
                crate::shard_level::constraint_folder::ShardConstraintFolder<
                    'b,
                    Val<SC>,
                    <SC as StarkGenericConfig>::Challenge,
                    <SC as StarkGenericConfig>::Challenge,
                >,
            >,
        SC: crate::WhirRing,
        SC::Challenger: 'static
            + p3_challenger::FieldChallenger<crate::jagged_pcs::JaggedVal>
            + p3_challenger::GrindingChallenger<Witness = crate::jagged_pcs::JaggedVal>
            + p3_challenger::CanObserve<crate::WhirRingCommitment<SC>>,
    {
        if self.defers_global_lookups() {
            return self.verify_deferred_global_lookups(vk, proof, challenger);
        }
        self.verify_shard_proofs(vk, proof, challenger)
    }

    /// Verifies a proof of a machine that defers its global lookups (see
    /// [`Self::with_deferred_global_lookups`]):
    ///
    /// * every shard proof verifies on its own, under no cross-shard
    ///   challenge;
    /// * the challenge is the one the hash chain over the shards' global
    ///   rounds gives, each round on the lane its shard names, behind the
    ///   proof of work the global proofs carry;
    /// * each global proof opens one or more of the shards' global rounds
    ///   under the challenge, and every round a shard committed is opened by
    ///   exactly one global proof, in any order and any grouping;
    /// * the global proofs' sums add to zero;
    /// * the rounds hold too few lookups for a sum to cancel by wrapping
    ///   around the field's characteristic
    ///   ([`Self::check_global_lookup_count`]).
    ///
    /// A global round is opened twice, by its shard proof and by its global
    /// proof, in separate transcripts. The two openings speak of one table
    /// only where the commitment has a single codeword within the tested
    /// distance, so the ring's schedule must count its queries in the
    /// unique-decoding regime.
    fn verify_deferred_global_lookups(
        &self,
        vk: &StarkVerifyingKey<SC>,
        proof: &MachineProof<SC>,
        challenger: &mut SC::Challenger,
    ) -> Result<(), MachineVerificationError<SC>>
    where
        SC::Challenger: Clone + Sync,
        SC: Sync,
        Com<SC>: Sync,
        ShardProof<SC>: Sync,
        A: Sync
            + for<'a> Air<VerifierConstraintFolder<'a, SC>>
            + for<'b> Air<
                crate::shard_level::constraint_folder::ShardConstraintFolder<
                    'b,
                    Val<SC>,
                    <SC as StarkGenericConfig>::Challenge,
                    <SC as StarkGenericConfig>::Challenge,
                >,
            >,
        SC: crate::WhirRing,
        SC::Challenger: 'static
            + p3_challenger::FieldChallenger<crate::jagged_pcs::JaggedVal>
            + p3_challenger::GrindingChallenger<Witness = crate::jagged_pcs::JaggedVal>
            + p3_challenger::CanObserve<crate::WhirRingCommitment<SC>>,
    {
        let invalid = MachineVerificationError::InvalidGlobalChallenge;
        if !<SC as crate::WhirRing>::WHIR_PROFILE.unique_decoding() {
            return Err(invalid(
                "global proofs reopen a shard's global round, which binds one table only under \
                 a unique-decoding schedule"
                    .into(),
            ));
        }
        self.check_global_round().map_err(invalid)?;
        if let Some(shard) = proof.shard_proofs.iter().find(|shard| {
            usize::from(shard.global_chain_lane) >= crate::logup_gkr::GLOBAL_CHAIN_LANE_COUNT
        }) {
            return Err(invalid(format!(
                "a shard names lane {} of the global hash chain",
                shard.global_chain_lane
            )));
        }

        let mut vk_challenger = challenger.clone();
        vk.observe_into(&mut vk_challenger);
        let rounds =
            proof.shard_proofs.iter().map(|shard| self.global_round_binding(shard)).collect_vec();

        self.verify_shard_proofs(vk, proof, challenger)?;

        let committed = rounds.iter().flatten().collect_vec();
        self.check_global_lookup_count(committed.iter().copied()).map_err(invalid)?;
        if committed.is_empty() != proof.global_proofs.is_empty() {
            return Err(invalid(format!(
                "{} shards commit a global round, the proof carries {} global proofs",
                committed.len(),
                proof.global_proofs.len(),
            )));
        }
        if committed.is_empty() {
            return Ok(());
        }
        let global = self
            .verify_global_challenge(
                &vk_challenger,
                rounds.iter().map(Option::as_ref),
                proof.shard_proofs.iter().map(|shard| shard.global_chain_lane),
                proof.global_proofs.iter().map(|p| p.jagged_shard_proof.global_pow_witness),
            )
            .map_err(invalid)?
            .ok_or_else(|| invalid("the machine has no global lookups".into()))?;

        let mut unopened = committed;
        let mut total = <SC as StarkGenericConfig>::Challenge::ZERO;
        for global_proof in proof.global_proofs.iter() {
            let opened = self.global_proof_rounds(global_proof).map_err(invalid)?;
            let mut bindings = Vec::with_capacity(opened.len());
            for round in opened.iter() {
                let Some(i) = unopened.iter().position(|committed| *committed == round) else {
                    return Err(invalid(
                        "a global proof opens a round that no shard committed, or one that \
                         another global proof opens"
                            .into(),
                    ));
                };
                bindings.push(unopened.swap_remove(i));
            }
            total +=
                self.verify_global_proof(vk, &vk_challenger, &bindings, global_proof, &global)?;
        }
        if !unopened.is_empty() {
            return Err(invalid(format!(
                "{} global rounds the shards commit are opened by no global proof",
                unopened.len(),
            )));
        }
        if !total.is_zero() {
            tracing::error!("global LogUp sum: {:?}", total);
            return Err(MachineVerificationError::NonZeroCumulativeSum(LookupScope::Global, 0));
        }
        Ok(())
    }

    /// Verifies the global proof of the shards whose global rounds are
    /// `rounds`, under the challenge `global`, in a transcript that starts
    /// from `vk_challenger` (the machine's challenger after the verifying
    /// key). Returns the sum of the fractions of those shards' global lookups.
    ///
    /// The proof is a shard proof of the rounds' chips seen as
    /// [`crate::air::GlobalView`]s, the chips of `rounds[s]` in the table slot
    /// `s`: its trace round `s`, the last one its main round, must be the
    /// round `rounds[s]` a shard committed, at the same heights, and it must
    /// commit no other round.
    pub fn verify_global_proof(
        &self,
        vk: &StarkVerifyingKey<SC>,
        vk_challenger: &SC::Challenger,
        rounds: &[&crate::logup_gkr::GlobalRoundBinding<Val<SC>>],
        proof: &ShardProof<SC>,
        global: &crate::logup_gkr::GlobalChallenge<Val<SC>, <SC as StarkGenericConfig>::Challenge>,
    ) -> Result<<SC as StarkGenericConfig>::Challenge, MachineVerificationError<SC>>
    where
        SC::Challenger: Clone,
        SC: crate::WhirRing,
        SC::Challenger: 'static
            + p3_challenger::FieldChallenger<crate::jagged_pcs::JaggedVal>
            + p3_challenger::GrindingChallenger<Witness = crate::jagged_pcs::JaggedVal>
            + p3_challenger::CanObserve<crate::WhirRingCommitment<SC>>,
    {
        let reject = |reason: String| {
            MachineVerificationError::InvalidGlobalProof(VerificationError::JaggedShardVerifier(
                reason,
            ))
        };
        let max = crate::logup_gkr::MAX_GLOBAL_ROUNDS_PER_PROOF;
        if rounds.is_empty() || rounds.len() > max {
            return Err(reject(format!(
                "a global proof opens between one and {max} rounds, not {}",
                rounds.len(),
            )));
        }
        let shard = &proof.jagged_shard_proof;
        if !proof.public_values.is_empty() {
            return Err(reject("a global proof has no public values".into()));
        }
        if shard.preceding_rounds.len() + 1 != rounds.len() {
            return Err(reject(format!(
                "the global proof commits {} rounds, its shards committed {}",
                shard.preceding_rounds.len() + 1,
                rounds.len(),
            )));
        }
        let opened = shard
            .preceding_rounds
            .iter()
            .map(|round| &round.commitment)
            .chain([&shard.main_commitment]);
        if !opened.eq(rounds.iter().map(|round| &round.commitment)) {
            return Err(reject(
                "the global proof opens another round than the one its shard committed".into(),
            ));
        }
        let mut chips = Vec::new();
        let mut heights = std::collections::BTreeMap::new();
        let mut slot_names = Vec::with_capacity(rounds.len());
        for (slot, round) in rounds.iter().enumerate() {
            let views = self.global_view_chips(round, slot).map_err(reject)?;
            if views.is_empty() {
                return Err(reject("a global proof opens a round without chips".into()));
            }
            slot_names.push(
                views.iter().map(|view| view.name()).collect::<std::collections::BTreeSet<_>>(),
            );
            heights.extend(round.chips.iter().map(|(name, height)| {
                (crate::air::GlobalView::<A>::name_in_slot(slot, name), *height)
            }));
            chips.extend(views);
        }
        if heights.len() != chips.len() || shard.chip_heights != heights {
            return Err(reject(
                "the global proof names other tables than its shards' global rounds".into(),
            ));
        }
        slot_names.pop();
        let mut challenger = vk_challenger.clone();
        Verifier::<SC, crate::air::GlobalView<A>>::verify_shard(
            &self.config,
            vk,
            &chips.iter().collect_vec(),
            &[],
            &mut challenger,
            proof,
            None,
            false,
            &slot_names.iter().collect_vec(),
            Some(global),
            self.max_log_row_count,
        )
        .map_err(MachineVerificationError::InvalidGlobalProof)
    }

    /// Verifies every shard proof of `proof` and nothing else.
    ///
    /// For a machine that defers its global lookups this leaves every
    /// cross-shard lookup unchecked: shards that disagree about memory or
    /// syscalls pass. Only [`Self::verify`] verifies such a machine's proof.
    #[instrument("verify", level = "info", skip_all)]
    pub fn verify_shard_proofs(
        &self,
        vk: &StarkVerifyingKey<SC>,
        proof: &MachineProof<SC>,
        challenger: &mut SC::Challenger,
    ) -> Result<(), MachineVerificationError<SC>>
    where
        SC::Challenger: Clone + Sync,
        SC: Sync,
        Com<SC>: Sync,
        ShardProof<SC>: Sync,
        A: Sync
            + for<'a> Air<VerifierConstraintFolder<'a, SC>>
            + for<'b> Air<
                crate::shard_level::constraint_folder::ShardConstraintFolder<
                    'b,
                    Val<SC>,
                    <SC as StarkGenericConfig>::Challenge,
                    <SC as StarkGenericConfig>::Challenge,
                >,
            >,
        SC: crate::WhirRing,
        SC::Challenger: 'static
            + p3_challenger::FieldChallenger<crate::jagged_pcs::JaggedVal>
            + p3_challenger::GrindingChallenger<Witness = crate::jagged_pcs::JaggedVal>
            + p3_challenger::CanObserve<crate::WhirRingCommitment<SC>>,
    {
        if self.has_global_lookups() {
            return Err(MachineVerificationError::InvalidGlobalChallenge(
                "a chip keeps a global lookup in its shard proof: global lookups are proved in \
                 global proofs, on a machine built with_deferred_global_lookups"
                    .into(),
            ));
        }

        vk.observe_into(challenger);

        if proof.shard_proofs.is_empty() {
            return Err(MachineVerificationError::EmptyProof);
        }

        let expected_pvs = if self.num_pv_elts() == 0 { 0 } else { crate::PROOF_MAX_NUM_PVS };
        if let Some(p) = proof
            .shard_proofs
            .iter()
            .find(|p| p.public_values.len() != expected_pvs * p.instance_count())
        {
            return Err(MachineVerificationError::InvalidShardProof(
                VerificationError::JaggedShardVerifier(
                    JaggedShardVerifyError::PublicValuesLengthMismatch {
                        expected: expected_pvs * p.instance_count(),
                        got: p.public_values.len(),
                    }
                    .to_string(),
                ),
            ));
        }

        let base_challenger = &*challenger;

        let prep_chip_dims = self.preprocessed_chip_dims();
        let prep_chip_dims = &prep_chip_dims;
        let has_pv_buses = self.has_public_value_buses();
        let failed_shard = tracing::debug_span!("verify shard proofs").in_scope(|| {
            let verify_one = |i: usize, shard_proof: &ShardProof<SC>| {
                tracing::debug_span!("verifying shard", shard = i).in_scope(|| {
                    let chips =
                        self.shard_chips_named(&shard_proof.jagged_shard_proof.chip_heights);
                    let chips: Vec<&MachineChip<SC, A>> = chips.iter().collect();
                    let mut shard_challenger = base_challenger.clone();
                    shard_challenger.observe_slice(&shard_proof.public_values);
                    Verifier::verify_shard(
                        &self.config,
                        vk,
                        &chips,
                        prep_chip_dims,
                        &mut shard_challenger,
                        shard_proof,
                        self.recursion_pins(),
                        has_pv_buses,
                        self.global_round().as_slice(),
                        None,
                        self.max_log_row_count,
                    )
                    .map_err(MachineVerificationError::InvalidShardProof)
                })
            };

            let cap = std::env::var("ZIREN_VERIFY_SHARD_CONCURRENCY")
                .ok()
                .and_then(|v| v.parse::<usize>().ok())
                .filter(|&k| k > 0)
                .unwrap_or(8);

            let n = proof.shard_proofs.len();
            let mut outcomes: Vec<Option<<SC as StarkGenericConfig>::Challenge>> =
                Vec::with_capacity(n);
            let mut start = 0usize;
            while start < n {
                let end = (start + cap).min(n);
                let mut chunk: Vec<Option<<SC as StarkGenericConfig>::Challenge>> = proof
                    .shard_proofs[start..end]
                    .par_iter()
                    .enumerate()
                    .map(|(j, shard_proof)| verify_one(start + j, shard_proof).ok())
                    .collect();
                outcomes.append(&mut chunk);
                start = end;
            }
            match outcomes.iter().position(Option::is_none) {
                Some(i) => Err(verify_one(i, &proof.shard_proofs[i])),
                None => Ok(()),
            }
        });

        if let Err(result) = failed_shard {
            result?;
            unreachable!("a shard that failed once fails again on the same proof");
        }
        Ok(())
    }
}

/// Errors that can occur during machine verification.
pub enum MachineVerificationError<SC: StarkGenericConfig> {
    /// An error occurred during the verification of a shard proof.
    InvalidShardProof(VerificationError<SC>),
    /// An error occurred during the verification of a global proof.
    InvalidGlobalProof(VerificationError<SC>),
    /// The cumulative sum is non-zero.
    NonZeroCumulativeSum(LookupScope, usize),
    /// The public values digest is invalid.
    InvalidPublicValuesDigest,
    /// The debug lookups failed.
    DebugLookupsFailed,
    /// The proof is empty.
    EmptyProof,
    /// The public values are invalid.
    InvalidPublicValues(&'static str),
    /// The number of shards is too large.
    TooManyShards,
    /// The chip occurrence is invalid.
    InvalidChipOccurrence(String),
    /// The CPU is missing in the first shard.
    MissingCpuInFirstShard,
    /// The CPU log degree is too large.
    CpuLogDegreeTooLarge(usize),
    /// The verification key is not allowed.
    InvalidVerificationKey,
    /// The cross-shard challenge does not fit the machine: given to a machine
    /// without global lookups, missing on one with them, or derived
    /// under another β dimension; or a chip with a global lookup is not
    /// committed in the global round.
    InvalidGlobalChallenge(String),
}

impl<SC: StarkGenericConfig> Debug for MachineVerificationError<SC> {
    #[allow(clippy::uninlined_format_args)]
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            MachineVerificationError::InvalidShardProof(e) => {
                write!(f, "Invalid shard proof: {:?}", e)
            }
            MachineVerificationError::InvalidGlobalProof(e) => {
                write!(f, "Invalid global proof: {:?}", e)
            }
            MachineVerificationError::NonZeroCumulativeSum(scope, shard) => {
                write!(f, "Non-zero cumulative sum.  Scope: {}, Shard: {}", scope, shard)
            }
            MachineVerificationError::InvalidPublicValuesDigest => {
                write!(f, "Invalid public values digest")
            }
            MachineVerificationError::EmptyProof => {
                write!(f, "Empty proof")
            }
            MachineVerificationError::DebugLookupsFailed => {
                write!(f, "Debug lookups failed")
            }
            MachineVerificationError::InvalidPublicValues(s) => {
                write!(f, "Invalid public values: {}", s)
            }
            MachineVerificationError::TooManyShards => {
                write!(f, "Too many shards")
            }
            MachineVerificationError::InvalidChipOccurrence(s) => {
                write!(f, "Invalid chip occurrence: {}", s)
            }
            MachineVerificationError::MissingCpuInFirstShard => {
                write!(f, "Missing CPU in first shard")
            }
            MachineVerificationError::CpuLogDegreeTooLarge(log_degree) => {
                write!(f, "CPU log degree too large: {}", log_degree)
            }
            MachineVerificationError::InvalidVerificationKey => {
                write!(f, "Invalid verification key")
            }
            MachineVerificationError::InvalidGlobalChallenge(s) => {
                write!(f, "Invalid global challenge: {}", s)
            }
        }
    }
}

impl<SC: StarkGenericConfig> std::fmt::Display for MachineVerificationError<SC> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        Debug::fmt(self, f)
    }
}

impl<SC: StarkGenericConfig> std::error::Error for MachineVerificationError<SC> {}
