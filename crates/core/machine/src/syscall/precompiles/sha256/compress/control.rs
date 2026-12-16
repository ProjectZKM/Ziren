//! SHA-256 compress **control chip** — the two endpoints of the
//! [`LookupKind::PrecompileChain`] state-chaining bus for SHA-256 compress.
//!
//! The single-row jagged zerocheck folder evaluates no
//! `when_first_row`/`when_transition`/`next.*` constraints, so the per-row
//! state transition is carried on a LogUp bus instead.  This
//! control chip emits exactly one row per `SHA_COMPRESS` syscall: it
//! receives the syscall, **sends** the initial `a..h` digest at `index = 0`,
//! and **receives** the final `a..h` delta at `index = 80`.  Each
//! `ShaCompressChip` worker row receives `state @ index` and sends
//! `state @ index + 1`, so the LogUp multiset only balances when the chain
//! telescopes `0 → 80`, pinning the per-row ordering by multiplicity.
//!
//! Built on Ziren's generic `PrecompileChain` kind (isolated by the leading
//! `syscall_id`), scalar `clk/w_ptr/h_ptr`, and `Word<T>` state representation.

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
    LookupKind, Word, ZKMAirBuilder,
};

use crate::{
    operations::PtrRangeOperation,
    utils::{next_multiple_of_32, pad_rows},
    CoreChipError,
};

pub const NUM_SHA_COMPRESS_CONTROL_COLS: usize = size_of::<ShaCompressControlCols<u8>>();

#[derive(PicusAnnotations, AlignedBorrow, Default, Debug, Clone, Copy)]
#[repr(C)]
pub struct ShaCompressControlCols<T> {
    pub shard: T,
    pub clk: T,
    pub w_ptr: T,
    pub h_ptr: T,
    pub is_real: T,
    /// The input digest `a..h` (the 8 `H` words), sent on the chain at `index = 0`.
    pub initial_state: [Word<T>; 8],
    /// The final digest delta `written_H[i] - H[i]` (the accumulated `a..h`),
    /// received off the chain at `index = 80`.
    pub final_state: [Word<T>; 8],
    /// The range checks of `w_ptr` to the [`W_BYTES`] of `w`.
    pub w_ptr_range: PtrRangeOperation<T>,
    /// The range checks of `h_ptr` to the [`H_BYTES`] of `h`.
    pub h_ptr_range: PtrRangeOperation<T>,
}

/// The bytes of `w`: the 64 words the call reads.
const W_BYTES: u32 = 64 * 4;

/// The bytes of `h`: the 8 words the call reads and writes.
const H_BYTES: u32 = 8 * 4;

/// SHA-256 compress control chip.  One row per `SHA_COMPRESS` syscall.
#[derive(Default)]
pub struct ShaCompressControlChip;

impl ShaCompressControlChip {
    pub const fn new() -> Self {
        Self {}
    }
}

impl<F> BaseAir<F> for ShaCompressControlChip {
    fn width(&self) -> usize {
        NUM_SHA_COMPRESS_CONTROL_COLS
    }
}

impl<F: PrimeField32> MachineAir<F> for ShaCompressControlChip {
    type Record = ExecutionRecord;
    type Program = Program;
    type Error = CoreChipError;

    fn name(&self) -> String {
        "ShaCompressControl".to_string()
    }

    fn picus_info(&self) -> PicusInfo {
        ShaCompressControlCols::<u8>::picus_info()
    }

    fn num_rows(&self, input: &Self::Record) -> Option<usize> {
        let nb_rows = next_multiple_of_32(
            input.get_precompile_events(SyscallCode::SHA_COMPRESS).len(),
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
        let mut rows: Vec<[F; NUM_SHA_COMPRESS_CONTROL_COLS]> = Vec::new();
        let mut blu: Vec<ByteLookupEvent> = Vec::new();
        for (_, event) in input.get_precompile_events(SyscallCode::SHA_COMPRESS) {
            let event = if let PrecompileEvent::ShaCompress(event) = event {
                event
            } else {
                unreachable!()
            };
            let mut row = [F::ZERO; NUM_SHA_COMPRESS_CONTROL_COLS];
            let cols: &mut ShaCompressControlCols<F> = row.as_mut_slice().borrow_mut();
            cols.shard = F::from_canonical_u32(event.shard);
            cols.clk = F::from_canonical_u32(event.clk);
            cols.w_ptr = F::from_canonical_u32(event.w_ptr);
            cols.h_ptr = F::from_canonical_u32(event.h_ptr);
            cols.is_real = F::ONE;
            cols.w_ptr_range.populate(event.w_ptr, W_BYTES, true, &mut blu);
            cols.h_ptr_range.populate(event.h_ptr, H_BYTES, true, &mut blu);
            for i in 0..8 {
                let prev = event.h[i];
                let written = event.h_write_records[i].value;
                cols.initial_state[i] = Word::from(prev);
                cols.final_state[i] = Word::from(written.wrapping_sub(prev));
            }
            rows.push(row);
        }
        output.add_byte_lookup_events(blu);

        pad_rows(
            &mut rows,
            || [F::ZERO; NUM_SHA_COMPRESS_CONTROL_COLS],
            <Self as MachineAir<F>>::num_rows(self, input).unwrap(),
        );

        Ok(RowMajorMatrix::new(
            rows.into_iter().flatten().collect::<Vec<_>>(),
            NUM_SHA_COMPRESS_CONTROL_COLS,
        ))
    }

    fn included(&self, shard: &Self::Record) -> bool {
        !shard.get_precompile_events(SyscallCode::SHA_COMPRESS).is_empty()
    }
}

impl<AB> Air<AB> for ShaCompressControlChip
where
    AB: ZKMAirBuilder,
{
    fn eval(&self, builder: &mut AB) {
        let main = builder.main();
        let local = main.current_slice();
        let local: &ShaCompressControlCols<AB::Var> = (*local).borrow();

        builder.assert_bool(local.is_real);

        builder.receive_syscall(
            local.shard,
            local.clk,
            AB::F::from_u32(SyscallCode::SHA_COMPRESS.syscall_id()),
            local.w_ptr,
            local.h_ptr,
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
        PtrRangeOperation::<AB::Var>::eval_ptr(
            builder,
            local.h_ptr,
            &local.h_ptr_range,
            H_BYTES,
            local.is_real.into(),
        );

        let pid = AB::Expr::from_u32(SyscallCode::SHA_COMPRESS.syscall_id());

        let mut send_vals: Vec<AB::Expr> = vec![
            pid.clone(),
            local.shard.into(),
            local.clk.into(),
            local.w_ptr.into(),
            local.h_ptr.into(),
            AB::Expr::ZERO,
        ];
        for word in local.initial_state.iter() {
            for b in word.0.iter() {
                send_vals.push((*b).into());
            }
        }
        builder.send(
            AirLookup::new(send_vals, local.is_real.into(), LookupKind::PrecompileChain),
            LookupScope::Local,
        );

        let mut recv_vals: Vec<AB::Expr> = vec![
            pid,
            local.shard.into(),
            local.clk.into(),
            local.w_ptr.into(),
            local.h_ptr.into(),
            AB::Expr::from_u32(80),
        ];
        for word in local.final_state.iter() {
            for b in word.0.iter() {
                recv_vals.push((*b).into());
            }
        }
        builder.receive(
            AirLookup::new(recv_vals, local.is_real.into(), LookupKind::PrecompileChain),
            LookupScope::Local,
        );
    }
}
