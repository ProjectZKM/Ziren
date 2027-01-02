use core::fmt::{Debug, Display};
use core::ops::Mul;

use p3_air::VirtualPairCol;
use p3_field::{Field, PrimeCharacteristicRing};

use crate::air::LookupScope;

/// A lookup or a permutation argument.
#[derive(Clone)]
pub struct Lookup<F: Field> {
    /// The values of the lookup.
    pub values: Vec<VirtualPairCol<F>>,
    /// The multiplicity of the lookup.
    pub multiplicity: VirtualPairCol<F>,
    /// The kind of lookup.
    pub kind: LookupKind,
    /// The scope of the lookup.
    pub scope: LookupScope,
}

/// The type of a lookup argument.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum LookupKind {
    /// Lookup with the memory table, such as read and write.
    Memory = 1,

    /// Lookup with the program table, loading an instruction at a given pc address.
    Program = 2,

    /// Lookup with instruction oracle.
    Instruction = 3,

    /// Lookup with the byte lookup table for byte operations.
    Byte = 4,

    /// Requesting a range check for a given value and range.
    Range = 5,

    /// Lookup with a syscall.
    Syscall = 6,

    /// Lookup connecting syscall result and argument bytes between SyscallInstrsChip,
    /// SyscallChip, and SysLinuxChip.
    SyscallResult = 8,

    /// CPU-state chaining bus (clk, pc).  Each instruction-bearing row
    /// `receive_state`s its current (clk, pc) and `send_state`s the next
    /// (clk', next_pc); the LogUp multiset balance forces consecutive
    /// rows to chain, with no `when_transition(local.next_pc == next.pc)`
    /// constraint.
    /// Boundary endpoints (initial / final pc, clk) are emitted by the
    /// public-values AIR.
    State = 9,

    /// Global-memory-init ordering control bus (index, addr_lo, addr_hi, valid).
    MemoryGlobalInitControl = 11,

    /// Global-memory-finalize ordering control bus.
    MemoryGlobalFinalizeControl = 12,

    /// Generic per-row state-chaining bus for MULTI-ROW precompiles
    /// (sha256 compress/extend, keccak sponge, …).  A control chip seeds
    /// the initial state at `index = 0` and drains the final state at the
    /// terminal index; each worker row receives `state @ index` and sends
    /// `state @ index + 1`, so the per-row ordering is pinned by lookup
    /// multiplicity rather than `when_first_row`/`when_transition`
    /// constraints (which the single-row jagged zerocheck folder cannot
    /// evaluate).  A leading precompile-ID field in the tuple isolates each
    /// precompile's chain (e.g. SHA_COMPRESS sends only balance SHA_COMPRESS
    /// receives), so a single kind serves all multi-row precompiles.
    PrecompileChain = 13,

    /// The program's memory image, from its preprocessed table to the table
    /// that sends it on the cross-shard memory bus: `(addr, value)`.
    MemoryImage = 14,

    /// A syscall with its two arguments as exact 16-bit half-words and its
    /// Linux flag: `[shard, clk, syscall_id, arg1_lo, arg1_hi, arg2_lo,
    /// arg2_hi, is_linux]`, from the `syscall` instruction to the chip that
    /// takes it in the same shard.  [`LookupKind::Syscall`] carries the
    /// reduced arguments, a message of another length: a lookup's fingerprint
    /// does not take the length of its message, so each message format of a
    /// scope has a kind of its own
    /// ([`lookup_format_conflicts`](crate::lookup::lookup_format_conflicts)).
    SyscallHalves = 15,

    /// The chain of digest words an execution commits before it halts, one
    /// value per message: a halting row sends 0 and receives 16, and the row
    /// that commits word `i` receives `i` and sends `i + 1`.
    CommitChain = 16,
}

impl LookupKind {
    /// Returns all kinds of lookups.
    #[must_use]
    pub fn all_kinds() -> Vec<LookupKind> {
        vec![
            LookupKind::Memory,
            LookupKind::Program,
            LookupKind::Instruction,
            LookupKind::Byte,
            LookupKind::Range,
            LookupKind::Syscall,
            LookupKind::SyscallHalves,
            LookupKind::SyscallResult,
            LookupKind::State,
            LookupKind::MemoryGlobalInitControl,
            LookupKind::MemoryGlobalFinalizeControl,
            LookupKind::MemoryImage,
            LookupKind::CommitChain,
        ]
    }

    /// Whether this kind's multiset is closed by endpoints emitted from
    /// the public-values AIR (rather than balancing entirely within the
    /// trace).
    #[must_use]
    pub fn appears_in_eval_public_values(&self) -> bool {
        matches!(
            self,
            LookupKind::Byte
                | LookupKind::State
                | LookupKind::MemoryGlobalInitControl
                | LookupKind::MemoryGlobalFinalizeControl
        )
    }
}

impl<F: Field> Lookup<F> {
    /// Create a new lookup.
    pub const fn new(
        values: Vec<VirtualPairCol<F>>,
        multiplicity: VirtualPairCol<F>,
        kind: LookupKind,
        scope: LookupScope,
    ) -> Self {
        Self { values, multiplicity, kind, scope }
    }

    /// The index of the argument in the lookup table.
    pub const fn argument_index(&self) -> usize {
        self.kind as usize
    }

    /// Whether the lookup crosses shards: its fraction uses the cross-shard
    /// global challenge rather than the shard's own.
    pub fn is_global(&self) -> bool {
        self.scope == LookupScope::Global
    }

    /// Evaluate this lookup's `(numerator, denominator)` fraction from a
    /// point-evaluation of the chip's traces.
    ///
    /// Computes:
    ///
    /// ```text
    ///   numerator   = multiplicity.constant + Σ_w weight·col_eval     (UNSIGNED)
    ///   denominator = α + β₀·argument_index + Σ_k βₖ·values[k-1]_eval
    /// ```
    ///
    /// The numerator is returned UNSIGNED (the send/receive sign is applied
    /// by the caller — the LogUp last-layer reconstruction in
    /// `verify_logup_gkr_host` negates it for receives).  This is the host/circuit-shared
    /// generic analog of the base-field-only prover helper
    /// `generate_interaction_vals` (`row_gkr/first_layer.rs`), which folds
    /// the sign in eagerly because it only ever serves the prover.
    ///
    /// `betas[0]` is the `argument_index` weight; `betas[1..]` are the
    /// per-value weights (the partial-lagrange table over the beta seed,
    /// `eq_mle_table`).  `prep`/`main`
    /// are the per-chip preprocessed/main trace evaluations at the
    /// LogUp-GKR opening point (`Var = EF` for the host verifier,
    /// `Var = Ext<_>` for the recursion circuit).
    ///
    /// Generic so a single definition serves the host and the in-circuit
    /// reconstruction.
    pub fn eval<Expr, Var>(
        &self,
        prep: Option<&[Var]>,
        main: &[Var],
        alpha: Expr,
        betas: &[Expr],
    ) -> (Expr, Expr)
    where
        F: Into<Expr>,
        Expr: PrimeCharacteristicRing + Mul<F, Output = Expr> + Clone,
        Var: Into<Expr> + Copy,
    {
        let empty: &[Var] = &[];
        let prep_slice = prep.unwrap_or(empty);

        let numerator: Expr = self.multiplicity.apply::<Expr, Var>(prep_slice, main);

        let mut betas_iter = betas.iter().cloned();
        let mut denominator: Expr = alpha
            + betas_iter.next().expect("at least one beta (argument_index slot)")
                * Expr::from_usize(self.argument_index());
        for (column, beta) in self.values.iter().zip(betas_iter) {
            let v: Expr = column.apply::<Expr, Var>(prep_slice, main);
            denominator += v * beta;
        }

        (numerator, denominator)
    }
}

impl<F: Field> Debug for Lookup<F> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Lookup")
            .field("kind", &self.kind)
            .field("scope", &self.scope)
            .finish_non_exhaustive()
    }
}

/// The `(scope, kind)` pairs of `lookups` whose messages the fingerprint
/// cannot tell apart, each with the chips and message lengths involved.
///
/// The fingerprint of a message is `α + β₀·kind + Σ_k βₖ·values[k-1]`
/// ([`Lookup::eval`]): it takes neither the length of the message nor the
/// scope, whose lookups use challenges of their own.  A message therefore
/// has the fingerprint of every message that extends it with zeros, and two
/// messages of one `(scope, kind)` are told apart only if
///
/// * they have one length, or
/// * both start with constants, their tags, that differ at some position.
///
/// `lookups` pairs each lookup with the name of its chip.
pub fn lookup_format_conflicts<'a, F: Field>(
    lookups: impl IntoIterator<Item = (String, &'a Lookup<F>)>,
) -> Vec<String> {
    use std::collections::{BTreeMap, BTreeSet};

    /// A message length and the constants the message starts with.
    type Format = (usize, Vec<String>);

    let mut formats: BTreeMap<(&str, usize, String), BTreeMap<Format, BTreeSet<String>>> =
        BTreeMap::new();
    for (chip, lookup) in lookups {
        let tags = lookup
            .values
            .iter()
            .take_while(|value| value.column_weights().is_empty())
            .map(|value| format!("{:?}", value.constant_term()))
            .collect::<Vec<_>>();
        let scope = if lookup.is_global() { "global" } else { "local" };
        formats
            .entry((scope, lookup.argument_index(), lookup.kind.to_string()))
            .or_default()
            .entry((lookup.values.len(), tags))
            .or_default()
            .insert(chip);
    }

    let mut conflicts = Vec::new();
    for ((scope, _, kind), formats) in formats {
        let formats = formats.into_iter().collect::<Vec<_>>();
        let mut mixed: BTreeMap<usize, BTreeSet<String>> = BTreeMap::new();
        for (i, ((len_a, tags_a), chips_a)) in formats.iter().enumerate() {
            for ((len_b, tags_b), chips_b) in formats[i + 1..].iter() {
                let separated = tags_a.iter().zip(tags_b).any(|(a, b)| a != b);
                if len_a != len_b && !separated {
                    mixed.entry(*len_a).or_default().extend(chips_a.iter().cloned());
                    mixed.entry(*len_b).or_default().extend(chips_b.iter().cloned());
                }
            }
        }
        if !mixed.is_empty() {
            let lens = mixed
                .iter()
                .map(|(len, chips)| format!("{len} values from {chips:?}"))
                .collect::<Vec<_>>()
                .join("; ");
            conflicts.push(format!("{scope} {kind}: {lens}"));
        }
    }
    conflicts
}

impl Display for LookupKind {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            LookupKind::Memory => write!(f, "Memory"),
            LookupKind::Program => write!(f, "Program"),
            LookupKind::Instruction => write!(f, "Instruction"),
            LookupKind::Byte => write!(f, "Byte"),
            LookupKind::Range => write!(f, "Range"),
            LookupKind::Syscall => write!(f, "Syscall"),
            LookupKind::SyscallHalves => write!(f, "SyscallHalves"),
            LookupKind::SyscallResult => write!(f, "SyscallResult"),
            LookupKind::State => write!(f, "State"),
            LookupKind::MemoryGlobalInitControl => write!(f, "MemoryGlobalInitControl"),
            LookupKind::MemoryGlobalFinalizeControl => write!(f, "MemoryGlobalFinalizeControl"),
            LookupKind::PrecompileChain => write!(f, "PrecompileChain"),
            LookupKind::MemoryImage => write!(f, "MemoryImage"),
            LookupKind::CommitChain => write!(f, "CommitChain"),
        }
    }
}

#[cfg(test)]
mod eval_tests {
    use p3_air::VirtualPairCol;
    use p3_field::PrimeCharacteristicRing;
    use p3_koala_bear::KoalaBear;

    use super::*;
    use crate::air::LookupScope;

    type EF = p3_field::extension::QuinticTrinomialExtensionField<KoalaBear>;

    #[test]
    fn eval_matches_generate_interaction_vals_send_and_receive() {
        let lookup = Lookup::<KoalaBear> {
            values: vec![
                VirtualPairCol::single_main(1),
                VirtualPairCol::new_main(vec![(2, KoalaBear::from_u32(2))], KoalaBear::from_u32(3)),
            ],
            multiplicity: VirtualPairCol::single_main(0),
            kind: LookupKind::Byte,
            scope: LookupScope::Local,
        };

        let main_base: Vec<KoalaBear> =
            vec![KoalaBear::from_u32(5), KoalaBear::from_u32(7), KoalaBear::from_u32(9)];
        let main_ef: Vec<EF> = main_base.iter().map(|&v| EF::from(v)).collect();

        let alpha = EF::from_u32(11);
        let betas = vec![EF::from_u32(13), EF::from_u32(17), EF::from_u32(19)];

        let (num_eval, den_eval) = lookup.eval::<EF, EF>(None, &main_ef, alpha, &betas);

        let (num_gen_send, den_gen) =
            crate::shard_level::row_gkr::first_layer::generate_interaction_vals::<KoalaBear, EF>(
                &lookup,
                &[],
                &main_base,
                true,
                alpha,
                &betas,
            );
        let (num_gen_recv, _) = crate::shard_level::row_gkr::first_layer::generate_interaction_vals::<
            KoalaBear,
            EF,
        >(&lookup, &[], &main_base, false, alpha, &betas);

        assert_eq!(den_eval, den_gen, "denominator: eval vs generate_interaction_vals");
        assert_eq!(num_eval, EF::from(num_gen_send), "send numerator");
        assert_eq!(-num_eval, EF::from(num_gen_recv), "receive numerator");

        let expected_den = alpha
            + betas[0] * EF::from_u32(4)
            + betas[1] * EF::from_u32(7)
            + betas[2] * EF::from_u32(2 * 9 + 3);
        assert_eq!(den_eval, expected_den, "denominator formula");
        assert_eq!(num_eval, EF::from_u32(5), "numerator = multiplicity main[0]");
    }

    fn message(kind: LookupKind, values: Vec<VirtualPairCol<KoalaBear>>) -> Lookup<KoalaBear> {
        Lookup {
            values,
            multiplicity: VirtualPairCol::single_main(0),
            kind,
            scope: LookupScope::Local,
        }
    }

    fn tag(tag: u32) -> VirtualPairCol<KoalaBear> {
        VirtualPairCol::constant(KoalaBear::from_u32(tag))
    }

    /// A message and the message that extends it with zeros have one
    /// denominator: the fingerprint does not take the length.
    #[test]
    fn fingerprint_does_not_take_the_message_length() {
        let short = message(
            LookupKind::Syscall,
            vec![VirtualPairCol::single_main(1), VirtualPairCol::single_main(2)],
        );
        let long = message(
            LookupKind::Syscall,
            vec![
                VirtualPairCol::single_main(1),
                VirtualPairCol::single_main(2),
                VirtualPairCol::single_main(3),
            ],
        );
        let main: Vec<EF> = [1, 5, 6, 0].map(EF::from_u32).to_vec();
        let alpha = EF::from_u32(11);
        let betas: Vec<EF> = [13, 17, 19, 23].map(EF::from_u32).to_vec();
        let (_, short_den) = short.eval::<EF, EF>(None, &main, alpha, &betas);
        let (_, long_den) = long.eval::<EF, EF>(None, &main, alpha, &betas);
        assert_eq!(short_den, long_den);

        let halves = message(LookupKind::SyscallHalves, long.values.clone());
        let (_, halves_den) = halves.eval::<EF, EF>(None, &main, alpha, &betas);
        assert_ne!(short_den, halves_den, "a kind of its own separates the longer message");
    }

    #[test]
    fn format_conflicts_are_lengths_no_tag_separates() {
        let col = VirtualPairCol::<KoalaBear>::single_main;
        let named = |lookups: &[Lookup<KoalaBear>]| {
            lookup_format_conflicts(
                lookups.iter().enumerate().map(|(i, lookup)| (format!("chip{i}"), lookup)),
            )
        };

        let one_length = [
            message(LookupKind::Syscall, vec![col(1), col(2)]),
            message(LookupKind::Syscall, vec![col(3), col(4)]),
            message(LookupKind::Memory, vec![col(1), col(2), col(3)]),
        ];
        assert!(named(&one_length).is_empty());

        let two_lengths = [
            message(LookupKind::Syscall, vec![col(1), col(2)]),
            message(LookupKind::Syscall, vec![col(1), col(2), col(3)]),
        ];
        let conflicts = named(&two_lengths);
        assert_eq!(conflicts.len(), 1, "{conflicts:?}");
        assert!(conflicts[0].starts_with("local Syscall"), "{conflicts:?}");

        let other_scope = [
            message(LookupKind::Syscall, vec![col(1), col(2)]),
            Lookup { scope: LookupScope::Global, ..message(LookupKind::Syscall, vec![col(1)]) },
        ];
        assert!(named(&other_scope).is_empty());

        let tagged = [
            message(LookupKind::PrecompileChain, vec![tag(1), col(2)]),
            message(LookupKind::PrecompileChain, vec![tag(1), col(3)]),
            message(LookupKind::PrecompileChain, vec![tag(2), col(2), col(3)]),
        ];
        assert!(named(&tagged).is_empty());

        let tag_at_two_lengths = [
            message(LookupKind::PrecompileChain, vec![tag(1), col(2)]),
            message(LookupKind::PrecompileChain, vec![tag(1), col(2), col(3)]),
        ];
        assert_eq!(named(&tag_at_two_lengths).len(), 1);

        let one_untagged = [
            message(LookupKind::PrecompileChain, vec![tag(1), col(2)]),
            message(LookupKind::PrecompileChain, vec![col(1), col(2), col(3)]),
        ];
        assert_eq!(named(&one_untagged).len(), 1);

        let second_tag = [
            message(LookupKind::PrecompileChain, vec![tag(1), tag(1), col(2)]),
            message(LookupKind::PrecompileChain, vec![tag(1), tag(2), col(2), col(3)]),
        ];
        assert!(named(&second_tag).is_empty());
    }
}
