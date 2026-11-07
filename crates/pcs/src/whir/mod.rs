//! WHIR multilinear PCS on Ziren's field and Merkle types.
//!
//! The production path is the **stacked** prover/verifier pair
//! ([`stacked::StackedWhirProver`] / [`stacked::StackedWhirVerifier`]) driven by
//! the jagged layer in [`jagged`]: the stacking-height stripes of a jagged
//! commitment are the round-0 codewords, one λ-combined virtual polynomial is
//! folded through the round tower, and every round's STIR queries are
//! Merkle-opened against the previous codeword and folded into the running
//! claim.  [`jagged::core_whir_config`] fixes the production geometry — folds
//! `[3, 6, 6, …]`, two OOD samples per committed round, per-round query
//! counts solved for 128 bits (the committed stripes in the unique-decoding
//! regime), the query grind and the batching grind — and `whir_circuit.rs` in
//! the recursion circuit verifies the same transcript in-circuit.
//!
//! The building blocks are shared with the production path: [`config`] holds
//! the round parameters, [`proof`] the wire types, [`sumcheck::prove_fold`]
//! the eq-weighted, OOD-batched degree-2 folding sumcheck whose invariant
//! `claim = Σ_x weight[x]·f[x]` threads every round, and [`monomial`] the
//! coset point-map that turns an opened coset into a STIR constraint.
//! Around them sit the Reed-Solomon codeword ([`code`]) and its DFT encoder
//! ([`encoder`]), the multilinear type ([`mle`]), Merkle opening types
//! ([`merkle`]), proof-of-work grinding ([`grind`]) and the stripe layout of
//! the stacked dense polynomial ([`stripes`]).
//!
//! `prover`, `round_prover`, `full_prover`, `interleaved` and `verifier` are
//! the earlier single-polynomial (non-stacked) prover and verifier variants.
//! They share the transcript rules above but are exercised only by this
//! module's tests, so they compile only with them; the error type they
//! share with the production verifier lives in [`error`].

pub mod code;
#[cfg(feature = "compact-shrink")]
pub mod compact_params;
pub mod config;
pub mod encoder;
pub mod error;
#[cfg(feature = "compact-shrink")]
pub mod export;
#[cfg(test)]
pub mod full_prover;
pub mod grind;
#[cfg(test)]
pub mod interleaved;
pub mod jagged;
pub mod merkle;
pub mod mle;
pub mod monomial;
pub mod proof;
#[cfg(test)]
pub mod prover;
#[cfg(test)]
pub mod round_prover;
pub mod stacked;
pub mod stripes;
pub mod sumcheck;
#[cfg(test)]
pub mod verifier;
#[cfg(feature = "zk")]
pub mod zk;

#[cfg(test)]
mod test;
