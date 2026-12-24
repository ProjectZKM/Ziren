use core::mem::{offset_of, size_of};
use zkm_derive::{AlignedBorrow, PicusAnnotations};
use zkm_pcs::{
    keccak_layers::{self, NUM_FLAGS, OUT_LIMBS, STATE_BITS},
    PicusInfo,
};

/// Columns of the Keccak worker: four rounds of one permutation per row.
///
/// `state`, `flags` and `out` are the columns [`zkm_pcs::keccak_layers`] reads, at the
/// positions it names.
#[derive(PicusAnnotations, AlignedBorrow)]
#[repr(C)]
pub(crate) struct KeccakSpongeCols<T> {
    /// The bits of the state before the row's rounds, lane `5y + x`, low bit first.
    pub state: [T; STATE_BITS],
    /// `flags[i]` is one on row `i` of a permutation; all are zero on a padding row.
    pub flags: [T; NUM_FLAGS],
    /// The state after the row's rounds, as four 16-bit limbs per lane.
    pub out: [T; OUT_LIMBS],
    /// The shard and clock of the syscall: together they identify the call this permutation
    /// belongs to, as the clock alone restarts in every shard.
    pub shard: T,
    pub clk: T,
    /// Which sponge block (0..num_blocks) this permutation is for.
    pub block: T,
}

pub const NUM_KECCAK_SPONGE_COLS: usize = size_of::<KeccakSpongeCols<u8>>();

const _: () = {
    assert!(NUM_KECCAK_SPONGE_COLS == keccak_layers::WIDTH);
    assert!(offset_of!(KeccakSpongeCols<u8>, state) == keccak_layers::COL_STATE);
    assert!(offset_of!(KeccakSpongeCols<u8>, flags) == keccak_layers::COL_FLAGS);
    assert!(offset_of!(KeccakSpongeCols<u8>, out) == keccak_layers::COL_OUT);
};
