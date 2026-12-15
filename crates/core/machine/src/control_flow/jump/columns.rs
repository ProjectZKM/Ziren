use std::mem::size_of;
use zkm_derive::{AlignedBorrow, PicusAnnotations};
use zkm_pcs::{PicusInfo, Word};

use crate::operations::KoalaBearWordRangeChecker;

pub const NUM_JUMP_COLS: usize = size_of::<JumpColumns<u8>>();

#[derive(AlignedBorrow, PicusAnnotations, Default, Debug, Clone, Copy)]
#[repr(C)]
pub struct JumpColumns<T> {
    /// Program fetch, register access and `(clk, pc)` chaining; live on every
    /// instruction row. HALT and cleanup rows carry no instruction.
    pub frame: crate::frame::InstructionFrameCols<T>,

    /// The current program counter.
    pub pc: T,

    /// The next program counter.
    pub next_pc: Word<T>,
    pub next_pc_range_checker: KoalaBearWordRangeChecker<T>,

    /// The next program counter.
    pub next_next_pc: Word<T>,
    pub next_next_pc_range_checker: KoalaBearWordRangeChecker<T>,
    /// The inverse of `next_next_pc`: a jump target is never address 0, which
    /// is where a halt sends execution.
    pub next_next_pc_inv: T,

    /// Jump Instructions Selectors.
    #[picus(selector)]
    pub is_jump: T,
    #[picus(selector)]
    pub is_jumpi: T,
    #[picus(selector)]
    pub is_jumpdirect: T,

    // A range checker for `op_a` which may contain `next_pc + 4`.
    pub op_a_range_checker: KoalaBearWordRangeChecker<T>,

    /// A linking jump into register 31.
    #[picus(selector)]
    pub is_call_ra: T,
    /// A register jump through register 31.
    #[picus(selector)]
    pub is_return_ra: T,
    /// Clock half of the top frame before this transition.
    pub ra_push_clk: T,
    pub h2: H2Cols<T>,
}

#[derive(AlignedBorrow, Default, Debug, Clone, Copy)]
#[repr(C)]
pub struct H2Cols<T> {
    pub a_inv: T,
    pub b_inv: T,
    pub halt: T,
    pub drain: T,
    pub shard: T,
    pub clk: T,
    pub prev_shard: T,
    pub prev_clk: T,
    pub top_shard: T,
    pub after_shard: T,
    pub after_clk: T,
    pub value: T,
    pub same: T,
    pub lo: T,
    pub hi: T,
    pub shard_minus_one: T,
}
