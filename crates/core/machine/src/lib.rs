#![recursion_limit = "256"]
#![allow(
    clippy::new_without_default,
    clippy::field_reassign_with_default,
    clippy::unnecessary_cast,
    clippy::cast_abs_to_unsigned,
    clippy::needless_range_loop,
    clippy::type_complexity,
    clippy::unnecessary_unwrap,
    clippy::default_constructed_unit_structs,
    clippy::box_default,
    clippy::assign_op_pattern,
    deprecated,
    incomplete_features
)]
#![warn(unused_extern_crates)]

pub mod air;
pub mod alu;
pub mod bytes;
pub mod cluster;
pub mod control_flow;
pub mod frame;
pub mod instruction;
pub mod io;
pub mod memory;
pub mod mips;
pub mod misc;
pub mod operations;
pub mod program;
#[cfg(test)]
pub mod programs;
pub mod range;
#[cfg(feature = "sys")]
pub mod sys;
pub mod syscall;
pub mod u256_word;
pub mod utils;
pub use mips::*;

use serde::{Deserialize, Serialize};
use thiserror::Error;
use zkm_curves::CurveError;

/// The version of what verifying a Ziren proof depends on: the core and recursion machines and
/// the Groth16 and PLONK circuits.
///
/// It names the circuit artifacts to download and the gnark docker image, and every proof carries
/// it. It is the release without its third number, so the releases of one minor version share
/// their artifacts and verify each other's proofs. A release that changes a step of verifying a
/// proof therefore takes a new minor version.
pub const ZKM_CIRCUIT_VERSION: &str =
    concat!("v", env!("CARGO_PKG_VERSION_MAJOR"), ".", env!("CARGO_PKG_VERSION_MINOR"), ".0");

// Re-export the `ZKMReduceProof` struct from zkm_core_machine.
//
// This is done to avoid a circular dependency between zkm_core_machine and zkm_core_executor, and
// enable crates that depend on zkm_core_machine to import the `ZKMReduceProof` type directly.
pub mod reduce {
    pub use zkm_core_executor::ZKMReduceProof;
}

/// Errors that the [``Air``] can throw.
#[derive(Error, Debug, Serialize, Deserialize)]
pub enum CoreChipError {
    /// The execution failed due to an error in the underlying elliptic curve operation.
    #[error("curve error: {0}")]
    CurveError(CurveError),
    /// A shard halts without a commit of every digest word.
    #[error(transparent)]
    IncompleteCommit(#[from] zkm_core_executor::IncompleteCommitError),
}
