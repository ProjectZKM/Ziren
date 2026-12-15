//! The protocol profile: the parameters and event orders that decide what a
//! transcript looks like, and one digest over all of them.
//!
//! Two binaries that disagree about any of these do not fail — they diverge.
//! The prover grinds and samples over one sequence and the verifier replays
//! another, so every downstream challenge differs and the proof is rejected for
//! a reason that names none of this. The worked example: moving the claim
//! vector to before the batching point forked the transcript, moved every
//! recursion verifying key, and made a mixed deployment of the two
//! repositories reject every proof the other produced.
//!
//! The digest is a statement about the PROTOCOL, not about the build: two
//! different builds of the same protocol agree, and a rebuild that changes no
//! entry below does not move it.
//!
//! # What enforces it, and what does not
//!
//! Two separate things, and only one of them is automatic:
//!
//! * [`profile_digest_is_pinned`] fails on any change to this file's inputs,
//!   so a local change cannot move the transcript unreviewed. This runs in CI.
//! * [`check_peer_profile`] compares a digest received from another process
//!   against this build's. Divergence is only observable where two
//!   independently built binaries meet — a prover server and its client — so
//!   that boundary is the only place the comparison can be made, and it is the
//!   caller's job to make it. A path that never calls it gets no protection
//!   from this module; the pin test says nothing about the peer.
//!
//! [`profile_digest_is_pinned`]: self::tests::profile_digest_is_pinned
//!
//! # What is covered
//!
//! Two kinds of thing, absorbed in this order:
//!
//! 1. [`transcript_profile`] — named scalars and event ORDERS. An order has no
//!    natural value, so it carries a revision counter bumped by hand when the
//!    order moves.
//! 2. The production PCS configurations themselves, field by field, read from
//!    the same constructors the provers call.
//!
//! The second exists because the first cannot be trusted to be complete. A
//! hand-written list of constants omits whatever nobody remembered to add —
//! fold schedules, query counts, OOD counts, rates, folding proof-of-work —
//! and a digest that silently misses a transcript parameter is worse than no
//! digest, because it licenses the mixed deployment it was built to refuse.
//!
//! "By construction" means something specific and checkable here: every
//! configuration is read through an EXHAUSTIVE destructure with no `..` rest
//! pattern, so adding a field to `WhirConfig` or `RoundConfig` does not
//! compile until this file accounts for it. Field-by-field access
//! would not do that — `cfg.a; cfg.b;` keeps compiling as the struct grows,
//! which is how a list silently falls behind the thing it describes.
//!
//! Every schedule — core, compress, shrink and wrap — is read through the
//! constructor its prover calls, so an environment that overrides one of its
//! parameters moves the digest. That is the intended behaviour: it is a different
//! transcript.
//!
//! The `profile_digest_is_pinned` test fails on any change, so every move is a
//! reviewed one.

use alloc::vec::Vec;

use p3_field::PrimeCharacteristicRing;
use p3_symmetric::CryptographicHasher;

use crate::jagged_pcs::{JaggedVal, DEFAULT_LOG_STACKING_HEIGHT};

/// One named quantity the transcript depends on.
///
/// The name is hashed alongside the value, so moving a value between entries
/// changes the digest even when the multiset of values does not.
pub type ProfileEntry = (&'static str, u64);

/// Every transcript-affecting parameter and event order, in a fixed order.
///
/// The first group has natural values. The second has none — an event order is
/// not a number — so each carries a revision that is incremented when that
/// order changes, with the finding or change that moved it named beside it.
pub fn transcript_profile() -> alloc::vec::Vec<ProfileEntry> {
    alloc::vec![
        // Parameters.
        ("field.challenge_degree", crate::air::EXTENSION_DEGREE as u64),
        ("jagged.log_stacking_height", DEFAULT_LOG_STACKING_HEIGHT as u64),
        ("whir.batch_grinding_bits", crate::whir::jagged::whir_batch_grinding_bits() as u64),
        ("logup_gkr.grinding_bits", crate::logup_gkr::gkr_grinding_bits() as u64),
        ("logup_gkr.global_grinding_bits", crate::logup_gkr::global_grinding_bits() as u64),
        // Added when these became overridable: a deployment that lowers one of
        // them must move the digest, or the override would change the transcript
        // without any consumer noticing.
        ("whir.query_grinding_bits", crate::whir::jagged::query_grinding_bits() as u64),
        ("whir.per_component_target_bits", crate::whir::jagged::per_component_target_bits() as u64),
        // The regime the core schedule counts its later oracles in; it sets
        // their query counts and folding grinds.
        ("whir.later_round_johnson_m", crate::whir::jagged::later_round_johnson_m() as u64),
        // Which recursion proofs the compress schedule applies to: 1 = the
        // root only (the closing compose), every other node on the core
        // schedule.  The same two schedules applied to a different set of
        // nodes give a different key map, so the scope is pinned with them.
        ("recursion.compress_schedule_scope", 1),
        // Event orders.
        //
        // rev 1: WHIR absorbs the per-stripe claim vector before batch grinding
        //        and before the batching point. With the point drawn first, the
        //        batching Lagrange vector is known to a prover that has not yet
        //        chosen the claims, and the two linear equations are solvable.
        ("whir.claims_before_batching_point", 1),
        // rev 1: the shard prologue absorbs public values, the main commitment, the
        //        chip count, then each chip's raw height and name.
        // rev 2: a shard with global lookups absorbs the global challenge's
        //        digest first, and a shard with a global round absorbs that
        //        round's commitment between the public values and the main
        //        commitment.
        ("shard.prologue_order", 2),
        // rev 1: the verifying key absorbs its commitment, the start pc and a
        //        zero; it no longer carries an initial global digest.
        ("vk.observation", 1),
        // rev 1: a round's commitment is `compress([raw_root, hash(counts)])` over
        //        the ring's own hasher, so the digest states the geometry.
        ("jagged.geometry_hash_bind", 1),
        // rev 1: the final polynomial is observed BEFORE the final grinding
        //        challenge, so the proof-of-work and every final query index are
        //        functions of it. Observed after, the map is the other way: the
        //        prover picks the polynomial already knowing the indices it must
        //        satisfy, and only has to agree with the honest value on that
        //        fixed set rather than on the whole domain.
        ("whir.final_poly_before_final_grind", 1),
        // rev 1: every per-round vector length is fixed by the configuration and
        //        checked before any challenge is drawn. With the lengths read from
        //        the proof, a tail appended past the last round is never observed,
        //        so the oracle the queries answer against need not be the one the
        //        transcript fixed.
        ("whir.round_cardinalities_pinned", 1),
        // rev 1: the verifier fixes how a round's padding gap is split into
        //        columns (the even split), so the column heights are a function
        //        of the round's cells and its committed area.
        ("jagged.padding_split_pinned", 1),
    ]
}

/// The profile digest: `hash(len ‖ ⟨name bytes, value⟩ …)` over
/// [`transcript_profile`], with the repository's own Poseidon2-KoalaBear
/// sponge, so a consumer needs nothing this crate does not already provide.
///
/// Values are absorbed as two 31-bit halves because a `u64` does not fit one
/// KoalaBear element; splitting rather than reducing keeps distinct values
/// distinct.
pub fn transcript_profile_digest() -> [JaggedVal; 8] {
    profile_digest(false)
}

/// The Binary-WHIR key cache also binds the Blake3 schedule and root class.
pub fn binary_profile_digest_hex() -> alloc::string::String {
    digest_hex(profile_digest(true))
}

/// The published Poseidon2 map predates the Blake3 schedule and query flag.
fn profile_digest(binary: bool) -> [JaggedVal; 8] {
    let perm: crate::kb31_poseidon2::InnerPerm = zkm_primitives::poseidon2_init();
    let hasher = crate::kb31_poseidon2::InnerHash::new(perm);

    let mut felts: Vec<JaggedVal> = Vec::new();
    let profile = transcript_profile();
    felts.push(JaggedVal::from_usize(profile.len()));
    for (name, value) in &profile {
        felts.push(JaggedVal::from_usize(name.len()));
        felts.extend(name.bytes().map(JaggedVal::from_u8));
        push_u64(&mut felts, *value);
    }

    use crate::whir::jagged::*;
    let lsh = DEFAULT_LOG_STACKING_HEIGHT as usize;
    absorb_whir_config(&mut felts, &core_whir_config(lsh), binary);
    let root_class = if binary {
        absorb_whir_config(&mut felts, &blake3_whir_config(lsh), true);
        crate::jagged::BLAKE3_ROOT_CLASS
    } else {
        crate::jagged::RecursionPins::ROOT_CLASS
    };
    absorb_whir_config(&mut felts, &compress_whir_config(lsh), binary);
    felts.push(JaggedVal::from_usize(root_class));
    absorb_whir_config(&mut felts, &shrink_whir_config(lsh), binary);
    absorb_whir_config(&mut felts, &wrap_whir_config(lsh), binary);

    hasher.hash_iter(felts)
}

/// A `u64` in base `2²⁴` as the three limbs `(l₀, l₁, l₂)` with
/// `v = l₀ + 2²⁴·l₁ + 2⁴⁸·l₂`, `l₀, l₁ < 2²⁴` and `l₂ < 2¹⁶`.
///
/// The limb width is bounded by the field, not by the word: `JaggedVal` is
/// KoalaBear with `|F| = 2³¹ − 2²⁴ + 1`, so a limb is injective into `F` only
/// while it stays below `|F|`. `2²⁴ < |F|` holds with room to spare, whereas a
/// 31-bit limb reaches `2³¹ − 1 > |F|` and every limb in `[|F|, 2³¹)` is
/// reduced onto one in `[0, 2³¹ − |F|)`.
///
/// Three limbs, because `⌈64/24⌉ = 3`; two of any width `w ≤ 24` reach only
/// `2^{2w} ≤ 2⁴⁸ < 2⁶⁴`. Since every limb is below `|F|` and the base-`2²⁴`
/// representation of `v < 2⁶⁴` is unique, `u64 → F³` is injective on the whole
/// domain.
fn push_u64(felts: &mut Vec<JaggedVal>, value: u64) {
    felts.push(JaggedVal::from_u32((value & 0xFF_FFFF) as u32));
    felts.push(JaggedVal::from_u32(((value >> 24) & 0xFF_FFFF) as u32));
    felts.push(JaggedVal::from_u32((value >> 48) as u32));
}

/// A length-prefixed run of `usize`, so a shorter vector cannot alias a longer
/// one that happens to start the same way.
fn push_usizes(felts: &mut Vec<JaggedVal>, values: &[usize]) {
    felts.push(JaggedVal::from_usize(values.len()));
    for &v in values {
        push_u64(felts, v as u64);
    }
}

/// Every field of a WHIR configuration that the transcript depends on: the
/// starting domain and rate, the OOD counts, the fold schedule, the per-round
/// query and proof-of-work counts, and the final round.
fn absorb_whir_config(
    felts: &mut Vec<JaggedVal>,
    cfg: &crate::whir::config::WhirConfig,
    binary: bool,
) {
    let crate::whir::config::WhirConfig {
        starting_ood_samples,
        starting_log_inv_rate,
        starting_interleaved_log_height,
        starting_domain_log_size,
        starting_folding_pow_bits,
        round_parameters,
        final_poly_log_degree,
        final_queries,
        final_pow_bits,
        final_folding_pow_bits,
        batch_pow_bits,
        stratified_queries,
    } = cfg;

    push_u64(felts, *starting_ood_samples as u64);
    push_u64(felts, *starting_log_inv_rate as u64);
    push_u64(felts, *starting_interleaved_log_height as u64);
    push_u64(felts, *starting_domain_log_size as u64);
    push_usizes(felts, starting_folding_pow_bits);
    felts.push(JaggedVal::from_usize(round_parameters.len()));
    for r in round_parameters.iter() {
        let crate::whir::config::RoundConfig {
            folding_factor,
            evaluation_domain_log_size,
            queries_pow_bits,
            pow_bits,
            num_queries,
            ood_samples,
            log_inv_rate,
        } = r;
        push_u64(felts, *folding_factor as u64);
        push_u64(felts, *evaluation_domain_log_size as u64);
        push_u64(felts, *queries_pow_bits as u64);
        push_usizes(felts, pow_bits);
        push_u64(felts, *num_queries as u64);
        push_u64(felts, *ood_samples as u64);
        push_u64(felts, *log_inv_rate as u64);
    }
    push_u64(felts, *final_poly_log_degree as u64);
    push_u64(felts, *final_queries as u64);
    push_u64(felts, *final_pow_bits as u64);
    push_usizes(felts, final_folding_pow_bits);
    push_u64(felts, *batch_pow_bits as u64);
    if binary || *stratified_queries {
        push_u64(felts, u64::from(*stratified_queries));
    }
}

/// The profile digest as a lowercase hex string, for logs, deployment metadata
/// and cross-process comparison.
#[must_use]
pub fn transcript_profile_digest_hex() -> alloc::string::String {
    digest_hex(transcript_profile_digest())
}

/// Encode the profile using the same field order as the bundled VK map.
fn digest_hex(digest: [JaggedVal; 8]) -> alloc::string::String {
    use core::fmt::Write;
    use p3_field::PrimeField32;
    let mut s = alloc::string::String::with_capacity(64);
    for f in digest {
        let _ = write!(s, "{:08x}", f.as_canonical_u32());
    }
    s
}

/// The two digests that disagree, so a mismatch names both sides rather than
/// only the fact of it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ProfileMismatch {
    /// This build's digest.
    pub ours: alloc::string::String,
    /// The digest the peer reported.
    pub theirs: alloc::string::String,
}

impl core::fmt::Display for ProfileMismatch {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        write!(
            f,
            "protocol profile mismatch: this build is {}, the peer is {}. \
             The two do not implement the same transcript, so no proof from \
             one verifies under the other.",
            self.ours, self.theirs
        )
    }
}

impl std::error::Error for ProfileMismatch {}

/// Compare a peer process's profile digest against this build's.
///
/// `peer` is [`transcript_profile_digest_hex`] as reported by the other side.
/// Equality means the two agree on every entry of [`transcript_profile`] and
/// on every absorbed configuration field, up to collision of the hash.
///
/// Call this where two independently built binaries meet, before either does
/// any proving work: a mismatch found here is one error naming both digests,
/// where the same mismatch found later is every proof failing for a reason
/// that mentions none of this.
pub fn check_peer_profile(peer: &str) -> Result<(), ProfileMismatch> {
    compare_profile(peer, transcript_profile_digest_hex())
}

/// Reject verifying keys from a different Binary-WHIR configuration.
pub fn check_binary_profile(peer: &str) -> Result<(), ProfileMismatch> {
    compare_profile(peer, binary_profile_digest_hex())
}

/// Compare a stored fingerprint with the selected protocol.
fn compare_profile(peer: &str, ours: alloc::string::String) -> Result<(), ProfileMismatch> {
    if peer.eq_ignore_ascii_case(&ours) {
        Ok(())
    } else {
        Err(ProfileMismatch { ours, theirs: alloc::string::String::from(peer) })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The digest is pinned so that a transcript change cannot be an accident.
    ///
    /// A failure here is not a bug in this test: it means an entry in
    /// [`transcript_profile`] moved, which means the transcript moved, which
    /// means every recursion verifying key and every artifact derived from one
    /// has to be regenerated and the two repositories have to ship together.
    /// Update the constant below in the same commit that makes the change, and
    /// say in the message which entry moved and why.
    #[test]
    fn profile_digest_is_pinned() {
        assert_eq!(
            transcript_profile_digest_hex(),
            "43b859fc7a41af3177b0fac817f4c04c71d89ea03baf69293f3839cf5367718d",
            "the transcript profile changed -- see this test's documentation",
        );
    }

    #[test]
    fn binary_profile_is_pinned_and_distinct() {
        check_binary_profile("0f81394a3bed3ee2063758024ff8ae57339946e62d3b2f3a503818f22bf33076")
            .unwrap();
        assert!(check_binary_profile(&transcript_profile_digest_hex()).is_err());
        assert!(check_peer_profile(&binary_profile_digest_hex()).is_err());
    }

    /// Two entries that swap values must not produce the same digest: the name
    /// is part of what is hashed, not just a label in the source.
    #[test]
    fn the_name_is_part_of_the_digest() {
        let perm: crate::kb31_poseidon2::InnerPerm = zkm_primitives::poseidon2_init();
        let hasher = crate::kb31_poseidon2::InnerHash::new(perm);
        let digest_of = |entries: &[ProfileEntry]| -> [JaggedVal; 8] {
            let mut felts: Vec<JaggedVal> = Vec::new();
            felts.push(JaggedVal::from_usize(entries.len()));
            for (name, value) in entries {
                felts.push(JaggedVal::from_usize(name.len()));
                felts.extend(name.bytes().map(JaggedVal::from_u8));
                push_u64(&mut felts, *value);
            }
            hasher.hash_iter(felts)
        };
        let a: &[ProfileEntry] = &[("alpha", 1), ("beta", 2)];
        let b: &[ProfileEntry] = &[("alpha", 2), ("beta", 1)];
        assert_ne!(digest_of(a), digest_of(b), "swapping values must move the digest");

        let c: &[ProfileEntry] = &[("beta", 1), ("alpha", 2)];
        assert_ne!(digest_of(b), digest_of(c), "reordering entries must move the digest");
    }

    /// `u64 → F³` must be injective over the WHOLE domain, bits 62 and 63
    /// included.
    ///
    /// Two limbs of 31 bits encode only `v mod 2⁶²`, so `v`, `v + 2⁶²`,
    /// `v + 2⁶³` and `v + 2⁶³ + 2⁶²` all shared one encoding: four distinct
    /// protocols with one digest. Production values are far below `2⁶²`, so
    /// nothing was exploitable through it — but a claim of injectivity that
    /// holds only on the values someone happened to try is the kind of false
    /// completeness that licenses the mixed deployment the digest refuses.
    #[test]
    fn the_u64_encoding_is_injective_in_the_high_bits() {
        let enc = |v: u64| -> Vec<JaggedVal> {
            let mut f = Vec::new();
            push_u64(&mut f, v);
            f
        };
        for v in [0u64, 1, 0x1234_5678_9abc_def0, u64::MAX >> 2] {
            for shift in [62u32, 63] {
                let moved = v ^ (1u64 << shift);
                assert_ne!(
                    enc(v),
                    enc(moved),
                    "v={v:#x} and v^2^{shift}={moved:#x} share an encoding",
                );
            }
        }

        const P: u64 = 2130706433;
        assert_ne!(enc(0), enc(P), "v=0 and v=|F| must not share an encoding");
        assert_ne!(enc(1), enc(P + 1), "the collision is not special to zero");

        for v in [0u64, 1, P, u64::MAX, 1 << 24, 1 << 48, 0x8000_0000_0000_0000] {
            let f = enc(v);
            assert_eq!(f.len(), 3, "three limbs");
            use p3_field::PrimeField32;
            let l: Vec<u64> = f.iter().map(|x| x.as_canonical_u32() as u64).collect();
            assert!(l.iter().all(|&x| x < P), "every limb must be below |F| to be injective");
            assert_eq!(l[0] + (l[1] << 24) + (l[2] << 48), v, "limbs reconstruct {v:#x}");
        }
    }

    /// A peer on the same protocol passes; any other digest is refused and the
    /// error names both sides.
    #[test]
    fn a_peer_on_another_protocol_is_refused() {
        let ours = transcript_profile_digest_hex();
        assert!(check_peer_profile(&ours).is_ok(), "this build agrees with itself");
        assert!(
            check_peer_profile(&ours.to_uppercase()).is_ok(),
            "the digest is hex; case is not part of the protocol"
        );

        let theirs = "0".repeat(64);
        let err = check_peer_profile(&theirs).expect_err("a foreign digest must be refused");
        assert_eq!(err.ours, ours);
        assert_eq!(err.theirs, theirs);
        assert!(check_peer_profile(&ours[..63]).is_err(), "a prefix is not the digest");
        assert!(check_peer_profile("").is_err(), "an absent digest is not agreement");
    }

    /// Coverage is by construction; this is the check that it actually is.
    ///
    /// Each mutation moves ONE field of the production WHIR configuration --
    /// the fold schedule, a round's query count, its OOD count, its rate, its
    /// query proof-of-work, and the final round's queries and degree -- and
    /// every one of them must move the absorbed stream. A field the absorb
    /// forgot would leave its mutation invisible, which is exactly the failure
    /// a hand-written constant list makes easy.
    #[test]
    fn every_whir_parameter_moves_the_digest() {
        let base = crate::whir::jagged::core_whir_config(DEFAULT_LOG_STACKING_HEIGHT as usize);
        let absorbed = |cfg: &crate::whir::config::WhirConfig| -> Vec<JaggedVal> {
            let mut f = Vec::new();
            absorb_whir_config(&mut f, cfg, true);
            f
        };
        let honest = absorbed(&base);
        assert!(!base.round_parameters.is_empty(), "the production schedule has rounds");

        let mutations: Vec<(&str, fn(&mut crate::whir::config::WhirConfig))> = alloc::vec![
            ("starting_ood_samples", |c| c.starting_ood_samples += 1),
            ("starting_log_inv_rate", |c| c.starting_log_inv_rate += 1),
            ("starting_domain_log_size", |c| c.starting_domain_log_size += 1),
            ("starting_interleaved_log_height", |c| c.starting_interleaved_log_height += 1),
            ("starting_folding_pow_bits", |c| c.starting_folding_pow_bits.push(1)),
            ("round folding_factor", |c| c.round_parameters[0].folding_factor += 1),
            ("round num_queries", |c| c.round_parameters[0].num_queries += 1),
            ("round ood_samples", |c| c.round_parameters[0].ood_samples += 1),
            ("round log_inv_rate", |c| c.round_parameters[0].log_inv_rate += 1),
            ("round queries_pow_bits", |c| c.round_parameters[0].queries_pow_bits += 1),
            ("round pow_bits", |c| c.round_parameters[0].pow_bits.push(1)),
            ("round evaluation_domain_log_size", |c| {
                c.round_parameters[0].evaluation_domain_log_size += 1
            }),
            ("round count", |c| {
                let r = c.round_parameters[0].clone();
                c.round_parameters.push(r);
            }),
            ("final_poly_log_degree", |c| c.final_poly_log_degree += 1),
            ("final_queries", |c| c.final_queries += 1),
            ("final_pow_bits", |c| c.final_pow_bits += 1),
            ("final_folding_pow_bits", |c| c.final_folding_pow_bits.push(1)),
            ("stratified_queries", |c| c.stratified_queries = !c.stratified_queries),
        ];
        for (name, mutate) in mutations {
            let mut cfg = base.clone();
            mutate(&mut cfg);
            assert_ne!(
                absorbed(&cfg),
                honest,
                "changing {name} left the profile digest unmoved, so that parameter is \
                 outside the digest that claims to cover the transcript"
            );
        }
    }

    /// Every entry's name must be distinct, or the digest cannot say which
    /// parameter a value belongs to.
    #[test]
    fn profile_entry_names_are_unique() {
        let profile = transcript_profile();
        let mut names: Vec<&str> = profile.iter().map(|(n, _)| *n).collect();
        names.sort_unstable();
        let before = names.len();
        names.dedup();
        assert_eq!(before, names.len(), "TRANSCRIPT_PROFILE has a duplicate name");
    }
}
