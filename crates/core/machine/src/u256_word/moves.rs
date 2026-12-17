use core::{borrow::Borrow, mem::size_of};

use p3_air::{Air, WindowAccess};
use p3_field::{PrimeCharacteristicRing, PrimeField32};
use zkm_core_executor::{
    events::{ByteRecord, U256WordChipKind, U256WordEvent},
    syscalls::{SyscallCode, U256_WORD_OPERAND_BYTES},
};
use zkm_derive::{AlignedBorrow, PicusAnnotations};
use zkm_pcs::{
    air::{PicusInfo, ZKMAirBuilder},
    Word,
};

use super::{
    eval_ptr, populate_read, populate_store, ptr_halves, receive_call, u256_machine_air, word_addr,
    U256CallCols, U256PtrCols,
};
use crate::{
    air::{MemoryAirBuilder, WordAirBuilder},
    memory::{MemoryReadCols, MemoryStoreCols},
};

pub const NUM_U256_COPY_COLS: usize = size_of::<U256CopyCols<u8>>();
pub const NUM_U256_SWAP_COLS: usize = size_of::<U256SwapCols<u8>>();
pub const NUM_U256_REVCOPY_COLS: usize = size_of::<U256RevCopyCols<u8>>();
pub const NUM_U256_SET_COLS: usize = size_of::<U256SetCols<u8>>();

/// `U256_COPY`: x := y.
#[derive(Default)]
pub struct U256CopyChip;

/// `U256_SWAP`: (x, y) := (y, x).
#[derive(Default)]
pub struct U256SwapChip;

/// `U256_REVCOPY`: x := the 32 bytes of y in reverse order.
#[derive(Default)]
pub struct U256RevCopyChip;

/// `U256_SET`: x := a1, zero-extended.
#[derive(Default)]
pub struct U256SetChip;

/// One `U256_COPY` or `U256_REVCOPY`: `x` is written with a fixed byte mapping of `y`.
#[derive(AlignedBorrow, PicusAnnotations, Default, Debug, Clone, Copy)]
#[repr(C)]
pub struct U256CopyCols<T> {
    pub call: U256CallCols<T>,
    pub is_real: T,
    /// The words of `x`: previous value and timestamps; the value is the mapped `y`.
    pub x: [MemoryStoreCols<T>; 8],
    /// The words of `y`, read.
    pub y: [MemoryReadCols<T>; 8],
}

/// `U256_REVCOPY` has the columns of `U256_COPY`.
pub type U256RevCopyCols<T> = U256CopyCols<T>;

/// One `U256_SWAP`.
#[derive(AlignedBorrow, PicusAnnotations, Default, Debug, Clone, Copy)]
#[repr(C)]
pub struct U256SwapCols<T> {
    pub call: U256CallCols<T>,
    pub is_real: T,
    /// The words of `x`; the written value is the previous value of `y`.
    pub x: [MemoryStoreCols<T>; 8],
    /// The words of `y`; the written value is the previous value of `x`.
    pub y: [MemoryStoreCols<T>; 8],
}

/// One `U256_SET`.
#[derive(AlignedBorrow, PicusAnnotations, Default, Debug, Clone, Copy)]
#[repr(C)]
pub struct U256SetCols<T> {
    pub shard: T,
    pub clk: T,
    pub x_ptr: U256PtrCols<T>,
    /// The bytes of `a1`, the value written into word 0 of `x`.
    pub value: [T; 4],
    pub is_real: T,
    /// The words of `x`; word 0 is written with `value`, the others with zero.
    pub x: [MemoryStoreCols<T>; 8],
}

impl<F: PrimeField32> U256CopyCols<F> {
    pub fn populate(&mut self, event: &U256WordEvent, blu: &mut impl ByteRecord) {
        self.call.populate(event, blu);
        self.is_real = F::ONE;
        for i in 0..8 {
            populate_store(&mut self.x[i], event.x_records[i], blu);
            populate_read(&mut self.y[i], event.y_records[i], blu);
        }
    }
}

impl<F: PrimeField32> U256SwapCols<F> {
    pub fn populate(&mut self, event: &U256WordEvent, blu: &mut impl ByteRecord) {
        self.call.populate(event, blu);
        self.is_real = F::ONE;
        for i in 0..8 {
            populate_store(&mut self.x[i], event.x_records[i], blu);
            populate_store(&mut self.y[i], event.y_records[i], blu);
        }
    }
}

impl<F: PrimeField32> U256SetCols<F> {
    pub fn populate(&mut self, event: &U256WordEvent, blu: &mut impl ByteRecord) {
        self.shard = F::from_u32(event.shard);
        self.clk = F::from_u32(event.clk);
        self.x_ptr.populate(event.x_ptr, U256_WORD_OPERAND_BYTES, true, blu);
        let bytes = event.arg2.to_le_bytes();
        self.value = bytes.map(|b| F::from_u8(b));
        blu.add_u8_range_checks(&bytes);
        self.is_real = F::ONE;
        for i in 0..8 {
            populate_store(&mut self.x[i], event.x_records[i], blu);
        }
    }
}

u256_machine_air!(
    U256CopyChip,
    "U256Copy",
    U256CopyCols,
    NUM_U256_COPY_COLS,
    U256WordChipKind::Copy
);
u256_machine_air!(
    U256SwapChip,
    "U256Swap",
    U256SwapCols,
    NUM_U256_SWAP_COLS,
    U256WordChipKind::Swap
);
u256_machine_air!(
    U256RevCopyChip,
    "U256RevCopy",
    U256RevCopyCols,
    NUM_U256_REVCOPY_COLS,
    U256WordChipKind::RevCopy
);
u256_machine_air!(U256SetChip, "U256Set", U256SetCols, NUM_U256_SET_COLS, U256WordChipKind::Set);

fn word_expr<AB: ZKMAirBuilder>(w: [AB::Var; 4]) -> Word<AB::Expr> {
    Word(w.map(Into::into))
}

/// The copy and reversed-copy constraints: `x[i] := map(y)[i]`.
fn eval_copy<AB: ZKMAirBuilder>(builder: &mut AB, local: &U256CopyCols<AB::Var>, reverse: bool) {
    let code = if reverse { SyscallCode::U256_REVCOPY } else { SyscallCode::U256_COPY };
    let call = &local.call;
    builder.assert_bool(local.is_real);
    receive_call(
        builder,
        call.shard,
        call.clk,
        AB::Expr::from_u32(code.syscall_id()),
        ptr_halves::<AB>(&call.x_ptr),
        ptr_halves::<AB>(&call.y_ptr),
        local.is_real.into(),
    );
    eval_ptr(builder, &call.x_ptr, local.is_real.into());
    eval_ptr(builder, &call.y_ptr, local.is_real.into());
    let ts = call.clk + AB::Expr::ONE;
    for i in 0..8 {
        builder.eval_memory_access_trusted(
            call.shard,
            ts.clone(),
            word_addr::<AB>(&call.y_ptr, i),
            &local.y[i],
            local.is_real,
        );
        let value = if reverse {
            let src = local.y[7 - i].access.value.0;
            Word([src[3], src[2], src[1], src[0]].map(Into::into))
        } else {
            word_expr::<AB>(local.y[i].access.value.0)
        };
        builder.eval_memory_access_trusted(
            call.shard,
            ts.clone(),
            word_addr::<AB>(&call.x_ptr, i),
            &local.x[i].with_value(value),
            local.is_real,
        );
    }
}

impl<AB: ZKMAirBuilder> Air<AB> for U256CopyChip {
    fn eval(&self, builder: &mut AB) {
        let main = builder.main();
        let local = main.current_slice();
        let local: &U256CopyCols<AB::Var> = (*local).borrow();
        eval_copy(builder, local, false);
    }
}

impl<AB: ZKMAirBuilder> Air<AB> for U256RevCopyChip {
    fn eval(&self, builder: &mut AB) {
        let main = builder.main();
        let local = main.current_slice();
        let local: &U256CopyCols<AB::Var> = (*local).borrow();
        eval_copy(builder, local, true);
    }
}

impl<AB: ZKMAirBuilder> Air<AB> for U256SwapChip {
    fn eval(&self, builder: &mut AB) {
        let main = builder.main();
        let local = main.current_slice();
        let local: &U256SwapCols<AB::Var> = (*local).borrow();
        let call = &local.call;
        builder.assert_bool(local.is_real);
        receive_call(
            builder,
            call.shard,
            call.clk,
            AB::Expr::from_u32(SyscallCode::U256_SWAP.syscall_id()),
            ptr_halves::<AB>(&call.x_ptr),
            ptr_halves::<AB>(&call.y_ptr),
            local.is_real.into(),
        );
        eval_ptr(builder, &call.x_ptr, local.is_real.into());
        eval_ptr(builder, &call.y_ptr, local.is_real.into());
        let ts = call.clk + AB::Expr::ONE;
        for i in 0..8 {
            builder.eval_memory_access_trusted(
                call.shard,
                ts.clone(),
                word_addr::<AB>(&call.y_ptr, i),
                &local.y[i].with_value(word_expr::<AB>(local.x[i].prev_value.0)),
                local.is_real,
            );
            builder.eval_memory_access_trusted(
                call.shard,
                ts.clone(),
                word_addr::<AB>(&call.x_ptr, i),
                &local.x[i].with_value(word_expr::<AB>(local.y[i].prev_value.0)),
                local.is_real,
            );
        }
    }
}

impl<AB: ZKMAirBuilder> Air<AB> for U256SetChip {
    fn eval(&self, builder: &mut AB) {
        let main = builder.main();
        let local = main.current_slice();
        let local: &U256SetCols<AB::Var> = (*local).borrow();
        builder.assert_bool(local.is_real);
        let v = local.value;
        let c256 = AB::Expr::from_u32(256);
        receive_call(
            builder,
            local.shard,
            local.clk,
            AB::Expr::from_u32(SyscallCode::U256_SET.syscall_id()),
            ptr_halves::<AB>(&local.x_ptr),
            [v[0] + v[1] * c256.clone(), v[2] + v[3] * c256],
            local.is_real.into(),
        );
        eval_ptr(builder, &local.x_ptr, local.is_real.into());
        builder.slice_range_check_u8(&v, local.is_real);
        let ts = local.clk + AB::Expr::ONE;
        for i in 0..8 {
            let value = if i == 0 {
                word_expr::<AB>(v)
            } else {
                Word([AB::Expr::ZERO, AB::Expr::ZERO, AB::Expr::ZERO, AB::Expr::ZERO])
            };
            builder.eval_memory_access_trusted(
                local.shard,
                ts.clone(),
                word_addr::<AB>(&local.x_ptr, i),
                &local.x[i].with_value(value),
                local.is_real,
            );
        }
    }
}
