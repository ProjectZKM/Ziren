use core::{borrow::Borrow, mem::size_of};

use p3_air::{Air, WindowAccess};
use p3_field::{PrimeCharacteristicRing, PrimeField32};
use zkm_core_executor::{
    events::{ByteLookupEvent, ByteRecord, U256WordChipKind, U256WordEvent, U256WordOp},
    syscalls::SyscallCode,
    ByteOpcode,
};
use zkm_derive::{AlignedBorrow, PicusAnnotations};
use zkm_pcs::{
    air::{PicusInfo, ZKMAirBuilder},
    Word,
};

use super::{
    eval_ptr, populate_read, populate_store, ptr_halves, receive_call, u256_machine_air, word_addr,
    U256CallCols,
};
use crate::{
    air::{MemoryAirBuilder, WordAirBuilder},
    memory::{MemoryReadCols, MemoryStoreCols},
};

pub const NUM_U256_SHIFT_COLS: usize = size_of::<U256ShiftCols<u8>>();

/// `U256_SHL`: x := x << y, and 0 when y >= 256.
#[derive(Default)]
pub struct U256ShlChip;

/// `U256_SHR` and `U256_SAR`: x := x >> y with zero or sign fill; every bit is the fill when
/// y >= 256.
#[derive(Default)]
pub struct U256ShrChip;

/// One shift.
///
/// The amount is `y = 8 q + r` when `y < 256` (`is_small`), with `q` and `r` one-hot.  Every
/// byte `v` of `x` is split as `v 2^t = lo + 256 hi` with `lo` a byte and `hi < 2^t`, where
/// `t = r` for `SHL` and `t = 8 - r` for `SHR`/`SAR`.  `lo` is then a multiple of `2^t`, so the
/// bit-shifted bytes are bytes:
/// * `SHL`: `s[k] = lo[k] + hi[k-1]`, and result byte `k` is `s[k - q]`;
/// * `SHR`/`SAR`: `u[k] = hi[k] + lo[k+1]`, with `lo[32]` and the bytes above 31 taken from
///   the fill byte, and result byte `k` is `u[k + q]`.
#[derive(AlignedBorrow, PicusAnnotations, Default, Debug, Clone, Copy)]
#[repr(C)]
pub struct U256ShiftCols<T> {
    pub call: U256CallCols<T>,
    /// `SHL` in the `U256Shl` chip, `SHR` in the `U256Shr` chip.
    #[picus(selector)]
    pub is_plain: T,
    #[picus(selector)]
    pub is_sar: T,
    /// The words of `x`: previous value (the shifted word) and timestamps.
    pub x: [MemoryStoreCols<T>; 8],
    /// The words of `y`, the amount, read.
    pub y: [MemoryReadCols<T>; 8],
    /// Whether `y < 256`, and the inverse of the sum of the bytes 1..32 of `y`.
    pub is_small: T,
    pub high_sum_inv: T,
    /// One-hot `q` (all zero when `y >= 256`).
    pub byte_shift: [T; 32],
    /// One-hot `r`.
    pub bit_shift: [T; 8],
    pub lo: [T; 32],
    pub hi: [T; 32],
    /// The bytes of the result, written to `x`.
    pub result: [[T; 4]; 8],
    /// The sign bit of `x`, the fill bit (`is_sar * msb`) and `lo[32]` (the fill byte's low part).
    pub msb: T,
    pub fill: T,
    pub fill_lo: T,
}

/// The low part of the fill byte `0xFF`, for `t = 8 - r`: `(0xFF << t) & 0xFF`.
fn fill_lo_of(r: usize) -> u32 {
    (0xFF_u32 << (8 - r)) & 0xFF
}

impl<F: PrimeField32> U256ShiftCols<F> {
    pub fn populate(&mut self, event: &U256WordEvent, blu: &mut impl ByteRecord) {
        self.call.populate(event, blu);
        let op = event.op;
        let right = op != U256WordOp::Shl;
        self.is_plain = F::from_bool(op != U256WordOp::Sar);
        self.is_sar = F::from_bool(op == U256WordOp::Sar);
        let x: [u32; 8] = core::array::from_fn(|i| event.x_records[i].prev_value);
        let y: [u32; 8] = core::array::from_fn(|i| event.y_records[i].value);
        for i in 0..8 {
            populate_store(&mut self.x[i], event.x_records[i], blu);
            populate_read(&mut self.y[i], event.y_records[i], blu);
            self.result[i] = event.x_records[i].value.to_le_bytes().map(|b| F::from_u8(b));
        }
        let high_sum: u32 = (1..32).map(|k| (y[k / 4] >> (8 * (k % 4))) & 0xFF).sum();
        let small = high_sum == 0;
        self.is_small = F::from_bool(small);
        self.high_sum_inv = F::from_u32(high_sum).try_inverse().unwrap_or(F::ZERO);
        let amount = if small { y[0] as usize } else { 0 };
        let (q, r) = (amount / 8, amount % 8);
        self.byte_shift = [F::ZERO; 32];
        if small {
            self.byte_shift[q] = F::ONE;
        }
        self.bit_shift = core::array::from_fn(|i| F::from_bool(i == r));
        let t = if right { 8 - r } else { r };
        let mut lo = [0u8; 32];
        for k in 0..32 {
            let v = ((x[k / 4] >> (8 * (k % 4))) & 0xFF) << t;
            lo[k] = (v & 0xFF) as u8;
            self.lo[k] = F::from_u32(v & 0xFF);
            self.hi[k] = F::from_u32(v >> 8);
            blu.add_bit_range_check((v >> 8) as u16, t as u8);
        }
        blu.add_u8_range_checks(&lo);
        let msb = if right { x[7] >> 31 } else { 0 };
        self.msb = F::from_u32(msb);
        if right {
            blu.add_byte_lookup_event(ByteLookupEvent {
                opcode: ByteOpcode::MSB,
                a1: msb as u16,
                a2: 0,
                b: (x[7] >> 24) as u8,
                c: 0,
            });
        }
        let fill = u32::from(op == U256WordOp::Sar) * msb;
        self.fill = F::from_u32(fill);
        self.fill_lo = F::from_u32(fill * fill_lo_of(r));
    }
}

u256_machine_air!(
    U256ShlChip,
    "U256Shl",
    U256ShiftCols,
    NUM_U256_SHIFT_COLS,
    U256WordChipKind::Shl
);
u256_machine_air!(
    U256ShrChip,
    "U256Shr",
    U256ShiftCols,
    NUM_U256_SHIFT_COLS,
    U256WordChipKind::Shr
);

/// The constraints of both shift chips.
fn eval_shift<AB: ZKMAirBuilder>(builder: &mut AB, local: &U256ShiftCols<AB::Var>, right: bool) {
    let call = &local.call;
    builder.assert_bool(local.is_plain);
    builder.assert_bool(local.is_sar);
    let is_real: AB::Expr = local.is_plain + local.is_sar;
    builder.assert_bool(is_real.clone());
    let id = |c: SyscallCode| AB::Expr::from_u32(c.syscall_id());
    let syscall_id = if right {
        local.is_plain * id(SyscallCode::U256_SHR) + local.is_sar * id(SyscallCode::U256_SAR)
    } else {
        builder.assert_zero(local.is_sar);
        builder.assert_zero(local.msb);
        local.is_plain * id(SyscallCode::U256_SHL)
    };
    receive_call(
        builder,
        call.shard,
        call.clk,
        syscall_id,
        ptr_halves::<AB>(&call.x_ptr),
        ptr_halves::<AB>(&call.y_ptr),
        is_real.clone(),
    );
    eval_ptr(builder, &call.x_ptr, is_real.clone());
    eval_ptr(builder, &call.y_ptr, is_real.clone());

    let ts = call.clk + AB::Expr::ONE;
    for i in 0..8 {
        builder.eval_memory_access_trusted(
            call.shard,
            ts.clone(),
            word_addr::<AB>(&call.y_ptr, i),
            &local.y[i],
            is_real.clone(),
        );
        builder.eval_memory_access_trusted(
            call.shard,
            ts.clone(),
            word_addr::<AB>(&call.x_ptr, i),
            &local.x[i].with_value(Word(local.result[i].map(Into::into))),
            is_real.clone(),
        );
    }

    let x_byte = |k: usize| local.x[k / 4].prev_value.0[k % 4];
    let y_byte = |k: usize| local.y[k / 4].access.value.0[k % 4];
    let result_byte = |k: usize| local.result[k / 4][k % 4];

    let high_sum = (1..32).fold(AB::Expr::ZERO, |acc, k| acc + y_byte(k));
    builder.assert_bool(local.is_small);
    builder.assert_eq(local.is_small, is_real.clone() - high_sum.clone() * local.high_sum_inv);
    builder.assert_zero(high_sum * local.is_small);

    let mut q_sum = AB::Expr::ZERO;
    let mut q_value = AB::Expr::ZERO;
    for (j, e) in local.byte_shift.iter().enumerate() {
        builder.assert_bool(*e);
        q_sum = q_sum + *e;
        q_value = q_value + *e * AB::Expr::from_usize(8 * j);
    }
    builder.assert_eq(q_sum, local.is_small);
    let mut r_sum = AB::Expr::ZERO;
    let mut r_value = AB::Expr::ZERO;
    let mut factor = AB::Expr::ZERO;
    let mut bits = AB::Expr::ZERO;
    let mut fill_lo = AB::Expr::ZERO;
    for (r, f) in local.bit_shift.iter().enumerate() {
        builder.assert_bool(*f);
        r_sum = r_sum + *f;
        r_value = r_value + *f * AB::Expr::from_usize(r);
        let t = if right { 8 - r } else { r };
        factor = factor + *f * AB::Expr::from_u32(1 << t);
        bits = bits + *f * AB::Expr::from_usize(t);
        fill_lo = fill_lo + *f * AB::Expr::from_u32(fill_lo_of(r));
    }
    builder.assert_eq(r_sum, is_real.clone());
    builder.assert_eq(y_byte(0) * local.is_small, q_value + r_value * local.is_small);

    for k in 0..32 {
        builder.assert_eq(
            x_byte(k) * factor.clone(),
            local.lo[k] + local.hi[k] * AB::Expr::from_u32(256),
        );
        builder.send_byte(
            AB::Expr::from_u8(ByteOpcode::Range as u8),
            local.hi[k].into(),
            bits.clone(),
            AB::Expr::ZERO,
            is_real.clone(),
        );
    }
    builder.slice_range_check_u8(&local.lo, is_real.clone());

    if right {
        builder.send_byte(
            AB::Expr::from_u8(ByteOpcode::MSB as u8),
            local.msb.into(),
            x_byte(31).into(),
            AB::Expr::ZERO,
            is_real.clone(),
        );
        builder.assert_eq(local.fill, local.is_sar * local.msb);
        builder.assert_eq(local.fill_lo, fill_lo * local.fill);
        let fill_byte: AB::Expr = local.fill * AB::Expr::from_u32(0xFF);
        let shifted = |k: usize| -> AB::Expr {
            match k {
                0..31 => local.hi[k] + local.lo[k + 1],
                31 => local.hi[31] + local.fill_lo,
                _ => fill_byte.clone(),
            }
        };
        let big_fill = (is_real.clone() - local.is_small) * fill_byte.clone();
        for k in 0..32 {
            let moved =
                (0..32).fold(AB::Expr::ZERO, |acc, j| acc + local.byte_shift[j] * shifted(k + j));
            builder.assert_eq(result_byte(k), moved + big_fill.clone());
        }
    } else {
        let shifted = |k: usize| -> AB::Expr {
            if k == 0 {
                local.lo[0].into()
            } else {
                local.lo[k] + local.hi[k - 1]
            }
        };
        for k in 0..32 {
            let moved =
                (0..=k).fold(AB::Expr::ZERO, |acc, j| acc + local.byte_shift[j] * shifted(k - j));
            builder.assert_eq(result_byte(k), moved);
        }
    }
}

impl<AB: ZKMAirBuilder> Air<AB> for U256ShlChip {
    fn eval(&self, builder: &mut AB) {
        let main = builder.main();
        let local = main.current_slice();
        let local: &U256ShiftCols<AB::Var> = (*local).borrow();
        eval_shift(builder, local, false);
    }
}

impl<AB: ZKMAirBuilder> Air<AB> for U256ShrChip {
    fn eval(&self, builder: &mut AB) {
        let main = builder.main();
        let local = main.current_slice();
        let local: &U256ShiftCols<AB::Var> = (*local).borrow();
        eval_shift(builder, local, true);
    }
}
