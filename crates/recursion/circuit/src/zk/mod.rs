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
//! The circuit also makes the native verifier's degenerate-challenge
//! checks (`JaggedShardVerifyError::DegenerateChallenge`): no mask challenge
//! is zero, no LogUp-GKR round's first reduced coordinate is 0 or 1, the main
//! round's last batch coefficient is not zero, and the random rows' weight
//! matrix has full rank ([`crate::zerocheck::determinant`]).

pub mod cells;
pub mod jagged;
pub mod logup_gkr;
pub mod shard;
pub mod whir;
