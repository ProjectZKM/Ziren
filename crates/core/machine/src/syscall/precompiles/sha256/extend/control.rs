//! SHA-256 extend control chip: the two endpoints of the
//! [`LookupKind::PrecompileChain`] state-chaining bus for SHA-256 extend.
//!
//! The single-row jagged zerocheck folder sees no neighbouring row, so the
//! per-row loop index is sequenced on a LogUp bus. This control chip emits
//! exactly one row per `SHA_EXTEND` syscall: it receives the syscall, sends
//! the initial index `i = 16`, and receives the final index `i = 64`.  Each `ShaExtendChip` worker row receives `i` and sends `i + 1`,
//! so the LogUp multiset only balances when the per-syscall chain telescopes
//! `16 → 64` across exactly 48 worker rows, pinning each row's `i`.
//!
//! Built on Ziren's generic `PrecompileChain` kind (isolated by the leading
//! `syscall_id`) and scalar `clk`/`w_ptr`.  Extend carries no `a..h` digest
//! state, so the bus tuple is just `(pid, shard, clk, w_ptr, i)`.

use core::borrow::{Borrow, BorrowMut};
use std::mem::size_of;
use zkm_derive::PicusAnnotations;
use zkm_pcs::PicusInfo;

use p3_air::{Air, BaseAir, WindowAccess};
use p3_field::{PrimeCharacteristicRing, PrimeField32};
use p3_matrix::dense::RowMajorMatrix;
use zkm_core_executor::{
    events::{ByteLookupEvent, ByteRecord, PrecompileEvent},
    syscalls::SyscallCode,
    ExecutionRecord, Program,
};
use zkm_derive::AlignedBorrow;
use zkm_pcs::{
    air::{AirLookup, LookupScope, MachineAir},
    LookupKind, ZKMAirBuilder,
};

use crate::{
    operations::PtrRangeOperation,
    utils::{next_multiple_of_32, pad_rows},
    CoreChipError,
};

pub const NUM_SHA_EXTEND_CONTROL_COLS: usize = size_of::<ShaExtendControlCols<u8>>();

#[derive(PicusAnnotations, AlignedBorrow, Default, Debug, Clone, Copy)]
#[repr(C)]
pub struct ShaExtendControlCols<T> {
    pub shard: T,
    pub clk: T,
    pub w_ptr: T,
    pub is_real: T,
    /// The range checks of `w_ptr` to the [`W_BYTES`] of `w`.
    pub w_ptr_range: PtrRangeOperation<T>,
}

/// The bytes of `w`: the 64 words the call reads and writes.
const W_BYTES: u32 = 64 * 4;

/// SHA-256 extend control chip.  One row per `SHA_EXTEND` syscall.
#[derive(Default)]
pub struct ShaExtendControlChip;

impl ShaExtendControlChip {
    pub const fn new() -> Self {
        Self {}
    }
}

impl<F> BaseAir<F> for ShaExtendControlChip {
    fn width(&self) -> usize {
        NUM_SHA_EXTEND_CONTROL_COLS
    }
}

impl<F: PrimeField32> MachineAir<F> for ShaExtendControlChip {
    type Record = ExecutionRecord;
    type Program = Program;
    type Error = CoreChipError;

    fn name(&self) -> String {
        "ShaExtendControl".to_string()
    }

    fn picus_info(&self) -> PicusInfo {
        ShaExtendControlCols::<u8>::picus_info()
    }

    fn num_rows(&self, input: &Self::Record) -> Option<usize> {
        let nb_rows = next_multiple_of_32(
            input.get_precompile_events(SyscallCode::SHA_EXTEND).len(),
            None,
            <Self as MachineAir<F>>::name(self).as_str(),
        );
        Some(nb_rows)
    }

    fn generate_trace(
        &self,
        input: &ExecutionRecord,
        output: &mut ExecutionRecord,
    ) -> Result<RowMajorMatrix<F>, Self::Error> {
        let mut rows: Vec<[F; NUM_SHA_EXTEND_CONTROL_COLS]> = Vec::new();
        let mut blu: Vec<ByteLookupEvent> = Vec::new();
        for (_, event) in input.get_precompile_events(SyscallCode::SHA_EXTEND) {
            let event =
                if let PrecompileEvent::ShaExtend(event) = event { event } else { unreachable!() };
            let mut row = [F::ZERO; NUM_SHA_EXTEND_CONTROL_COLS];
            let cols: &mut ShaExtendControlCols<F> = row.as_mut_slice().borrow_mut();
            cols.shard = F::from_canonical_u32(event.shard);
            cols.clk = F::from_canonical_u32(event.clk);
            cols.w_ptr = F::from_canonical_u32(event.w_ptr);
            cols.is_real = F::ONE;
            cols.w_ptr_range.populate(event.w_ptr, W_BYTES, true, &mut blu);
            rows.push(row);
        }
        output.add_byte_lookup_events(blu);

        pad_rows(
            &mut rows,
            || [F::ZERO; NUM_SHA_EXTEND_CONTROL_COLS],
            <Self as MachineAir<F>>::num_rows(self, input).unwrap(),
        );

        Ok(RowMajorMatrix::new(
            rows.into_iter().flatten().collect::<Vec<_>>(),
            NUM_SHA_EXTEND_CONTROL_COLS,
        ))
    }

    fn included(&self, shard: &Self::Record) -> bool {
        !shard.get_precompile_events(SyscallCode::SHA_EXTEND).is_empty()
    }
}

impl<AB> Air<AB> for ShaExtendControlChip
where
    AB: ZKMAirBuilder,
{
    fn eval(&self, builder: &mut AB) {
        let main = builder.main();
        let local = main.current_slice();
        let local: &ShaExtendControlCols<AB::Var> = (*local).borrow();

        builder.assert_bool(local.is_real);

        builder.receive_syscall(
            local.shard,
            local.clk,
            AB::F::from_u32(SyscallCode::SHA_EXTEND.syscall_id()),
            local.w_ptr,
            AB::Expr::ZERO,
            local.is_real,
            LookupScope::Local,
        );
        PtrRangeOperation::<AB::Var>::eval_ptr(
            builder,
            local.w_ptr,
            &local.w_ptr_range,
            W_BYTES,
            local.is_real.into(),
        );

        let pid = AB::Expr::from_u32(SyscallCode::SHA_EXTEND.syscall_id());

        let tuple = |index: AB::Expr| -> Vec<AB::Expr> {
            vec![pid.clone(), local.shard.into(), local.clk.into(), local.w_ptr.into(), index]
        };

        builder.send(
            AirLookup::new(
                tuple(AB::Expr::from_u32(16)),
                local.is_real.into(),
                LookupKind::PrecompileChain,
            ),
            LookupScope::Local,
        );

        builder.receive(
            AirLookup::new(
                tuple(AB::Expr::from_u32(64)),
                local.is_real.into(),
                LookupKind::PrecompileChain,
            ),
            LookupScope::Local,
        );
    }
}
