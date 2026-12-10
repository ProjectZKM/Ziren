//! The verifier of the zk compress ring's shard proofs in the recursion
//! circuit (feature `zk`): the checks of the native verifier's zk branches
//! ([`zkm_pcs::zk`]), in the native transcript order, so that a compact
//! shrink can prove the verification of a zk compressed proof.
//!
//! * [`cells`]: the claims on the mask region's cells.
//! * [`logup_gkr`]: the masked LogUp-GKR.
//! * [`jagged`]: the masked jagged opening.
//! * [`shard`]: the whole shard, with the masked zerocheck of [`crate::zerocheck`].
//! * [`whir`]: the hiding WHIR opening.
//!
//! The checks that only protect the prover's witness on a degenerate
//! challenge (the random rows' rank test and a zero mask challenge) stay
//! with the native verifier: an honest zk compress prover runs them and
//! proves again when one fails, and they do not affect soundness.

pub mod cells;
pub mod jagged;
pub mod logup_gkr;
pub mod shard;
pub mod whir;
