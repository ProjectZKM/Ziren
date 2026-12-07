use crate::runtime::{DIGEST_SIZE, PERMUTATION_WIDTH};

use core::fmt::Debug;
use serde::{Deserialize, Serialize};
use static_assertions::const_assert_eq;
use std::{
    borrow::BorrowMut,
    mem::{size_of, transmute, MaybeUninit},
};
use zkm_core_machine::utils::indices_arr;
use zkm_derive::AlignedBorrow;
use zkm_pcs::{air::POSEIDON_NUM_WORDS, Word, PROOF_MAX_NUM_PVS};

pub const PV_DIGEST_NUM_WORDS: usize = 8;

/// The number of base-field elements of an extension-field global sum. A
/// literal, as the generated C++ header takes its value from here.
pub const GLOBAL_SUM_NUM_ELTS: usize = 5;

const_assert_eq!(GLOBAL_SUM_NUM_ELTS, crate::D);

pub const CHALLENGER_STATE_NUM_ELTS: usize = size_of::<ChallengerPublicValues<u8>>();

pub const RECURSIVE_PROOF_NUM_PV_ELTS: usize = size_of::<RecursionPublicValues<u8>>();

const fn make_col_map() -> RecursionPublicValues<usize> {
    let indices_arr = indices_arr::<RECURSIVE_PROOF_NUM_PV_ELTS>();
    unsafe {
        transmute::<[usize; RECURSIVE_PROOF_NUM_PV_ELTS], RecursionPublicValues<usize>>(indices_arr)
    }
}

pub const RECURSION_PUBLIC_VALUES_COL_MAP: RecursionPublicValues<usize> = make_col_map();

// All the fields before `digest` are hashed to produce the digest.
pub const NUM_PV_ELMS_TO_HASH: usize = RECURSION_PUBLIC_VALUES_COL_MAP.digest[0];

// Recursive proof has more public values than core proof, so the max number constant defined in
// zkm_core should be set to `RECURSIVE_PROOF_NUM_PV_ELTS`.
const_assert_eq!(RECURSIVE_PROOF_NUM_PV_ELTS, PROOF_MAX_NUM_PVS);

#[derive(AlignedBorrow, Serialize, Deserialize, Clone, Copy, Default, Debug)]
#[repr(C)]
pub struct ChallengerPublicValues<T> {
    pub sponge_state: [T; PERMUTATION_WIDTH],
    pub num_inputs: T,
    pub input_buffer: [T; PERMUTATION_WIDTH],
    pub num_outputs: T,
    pub output_buffer: [T; PERMUTATION_WIDTH],
}

impl<T: Clone> ChallengerPublicValues<T> {
    pub fn as_array(&self) -> [T; CHALLENGER_STATE_NUM_ELTS]
    where
        T: Copy,
    {
        unsafe {
            let mut ret = [MaybeUninit::<T>::zeroed().assume_init(); CHALLENGER_STATE_NUM_ELTS];
            let pv: &mut ChallengerPublicValues<T> = ret.as_mut_slice().borrow_mut();
            *pv = *self;
            ret
        }
    }
}

/// The PublicValues struct is used to store all of a reduce proof's public values.
#[derive(AlignedBorrow, Serialize, Deserialize, Clone, Copy, Default, Debug)]
#[repr(C)]
pub struct RecursionPublicValues<T> {
    /// The hash of all the bytes that the program has written to public values.
    pub committed_value_digest: [Word<T>; PV_DIGEST_NUM_WORDS],

    /// The hash of all deferred proofs that have been witnessed in the VM.
    pub deferred_proofs_digest: [T; POSEIDON_NUM_WORDS],

    /// The start pc of shards being proven.
    pub start_pc: T,

    /// The expected start pc for the next shard.
    pub next_pc: T,

    /// First shard being proven.
    pub start_shard: T,

    /// Next shard that should be proven.
    pub next_shard: T,

    /// First execution shard being proven.
    pub start_execution_shard: T,

    /// Next execution shard that should be proven.
    pub next_execution_shard: T,

    /// Previous MemoryInit address bits.
    pub previous_init_addr_bits: [T; 32],

    /// Last MemoryInit address bits.
    pub last_init_addr_bits: [T; 32],

    /// Previous MemoryFinalize address bits.
    pub previous_finalize_addr_bits: [T; 32],

    /// Last MemoryFinalize address bits.
    pub last_finalize_addr_bits: [T; 32],

    /// Start state of reconstruct_deferred_digest.
    pub start_reconstruct_deferred_digest: [T; POSEIDON_NUM_WORDS],

    /// End state of reconstruct_deferred_digest.
    pub end_reconstruct_deferred_digest: [T; POSEIDON_NUM_WORDS],

    /// The commitment to the Ziren program being proven.
    pub zkm_vk_digest: [T; DIGEST_SIZE],

    /// The root of the vk merkle tree.
    pub vk_root: [T; DIGEST_SIZE],

    /// The global hash chain's value before the first shard this proof covers.
    pub global_chain_start: [T; DIGEST_SIZE],

    /// The global hash chain's value after the last shard this proof covers.
    pub global_chain_end: [T; DIGEST_SIZE],

    /// The digest the global challenge of the covered shards is derived from: the end of the
    /// chain over every shard of the execution.
    pub global_h_star: [T; DIGEST_SIZE],

    /// The proof-of-work witness of the global challenge of the covered shards.
    pub global_pow_witness: T,

    /// The sum of the covered shards' global lookup fractions, as the basis coefficients of an
    /// extension-field element.
    pub global_sum: [T; GLOBAL_SUM_NUM_ELTS],

    /// The global lookups the covered global proofs sum, counted in units that bound the lookups
    /// of either direction ([`zkm_pcs::logup_gkr::global_lookup_units`]). Every program that
    /// commits the count keeps it within [`zkm_pcs::logup_gkr::max_global_lookup_units`].
    pub global_lookup_units: T,

    /// Whether the proof completely proves the program execution.
    pub is_complete: T,

    /// Whether the proof represents a collection of shards which contain at least one execution
    /// shard, i.e. a shard that contains the `cpu` chip.
    pub contains_execution_shard: T,

    /// The exit code of the program.  Note that this is not part of the public values digest,
    /// since it's value will be individually constrained.
    pub exit_code: T,

    /// The digest of all the previous public values elements.
    pub digest: [T; DIGEST_SIZE],
}

/// Converts the public values to an array of elements.
impl<F: Copy> RecursionPublicValues<F> {
    pub fn as_array(&self) -> [F; RECURSIVE_PROOF_NUM_PV_ELTS] {
        unsafe {
            let mut ret = [MaybeUninit::<F>::zeroed().assume_init(); RECURSIVE_PROOF_NUM_PV_ELTS];
            let pv: &mut RecursionPublicValues<F> = ret.as_mut_slice().borrow_mut();
            *pv = *self;
            ret
        }
    }

    /// The public values of the root statement alone: the slots the root
    /// digest covers (the application key digest, the committed-value
    /// digest, the exit code and the key root), the digest and the two
    /// completeness flags are kept, and every other slot is `zero`.  The
    /// other slots say how the execution ran (its shard counts, its
    /// highest addresses, its global-lookup count, the cross-shard
    /// challenge, which hashes the trace commitments), so a proof that
    /// must hide the witness publishes them as constants.
    pub fn root_statement(&self, zero: F) -> Self {
        let mut slots = [zero; RECURSIVE_PROOF_NUM_PV_ELTS];
        let statement: &mut RecursionPublicValues<F> = slots.as_mut_slice().borrow_mut();
        statement.committed_value_digest = self.committed_value_digest;
        statement.zkm_vk_digest = self.zkm_vk_digest;
        statement.vk_root = self.vk_root;
        statement.exit_code = self.exit_code;
        statement.is_complete = self.is_complete;
        statement.contains_execution_shard = self.contains_execution_shard;
        statement.digest = self.digest;
        *statement
    }
}

impl<T: Copy> IntoIterator for RecursionPublicValues<T> {
    type Item = T;
    type IntoIter = std::array::IntoIter<T, RECURSIVE_PROOF_NUM_PV_ELTS>;

    fn into_iter(self) -> Self::IntoIter {
        self.as_array().into_iter()
    }
}

impl<T: Copy> IntoIterator for ChallengerPublicValues<T> {
    type Item = T;
    type IntoIter = std::array::IntoIter<T, CHALLENGER_STATE_NUM_ELTS>;

    fn into_iter(self) -> Self::IntoIter {
        self.as_array().into_iter()
    }
}
