use core::{borrow::Borrow, mem::size_of};

use p3_air::{Air, AirBuilder, WindowAccess};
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
    eval_ptr, limb16, populate_read, populate_store, ptr_halves, receive_call, u256_machine_air,
    word_addr, U256CallCols,
};
use crate::{
    air::MemoryAirBuilder,
    memory::{MemoryReadCols, MemoryStoreCols},
};

pub const NUM_U256_COMPARE_COLS: usize = size_of::<U256CompareCols<u8>>();

/// `U256_LT`, `U256_GT`, `U256_SLT`, `U256_SGT`, `U256_EQ` and `U256_ISZERO`.
///
/// With `(a, b) = (y, x)`, or `(x, y)` for `GT` and `SGT`, and `y = 0` for `ISZERO`, the chip
/// proves the 16-limb subtraction `a - b = diff - 2^256 borrow[15]` with `diff` in 16-bit limbs:
/// * `LT`, `GT`: the flag is `borrow[15]` (`a < b`);
/// * `SLT`, `SGT`: the flag is `borrow[15] xor (msb(x) xor msb(y))`;
/// * `EQ`, `ISZERO`: the flag is whether every limb of `diff` is zero.
///
/// `x` is written with the flag in word 0 and zero in words 1-7.
#[derive(Default)]
pub struct U256CompareChip;

#[derive(AlignedBorrow, PicusAnnotations, Default, Debug, Clone, Copy)]
#[repr(C)]
pub struct U256CompareCols<T> {
    pub call: U256CallCols<T>,
    #[picus(selector)]
    pub is_lt: T,
    #[picus(selector)]
    pub is_gt: T,
    #[picus(selector)]
    pub is_slt: T,
    #[picus(selector)]
    pub is_sgt: T,
    #[picus(selector)]
    pub is_eq: T,
    #[picus(selector)]
    pub is_iszero: T,
    /// The words of `x`: previous value (the operand) and timestamps.
    pub x: [MemoryStoreCols<T>; 8],
    /// The words of `y`, read (not accessed by `ISZERO`, whose `y` columns are zero).
    pub y: [MemoryReadCols<T>; 8],
    /// The 16-bit limbs of `a - b mod 2^256`.
    pub diff: [T; 16],
    pub borrow: [T; 16],
    /// The top bit of `x` and of `y` (signed compares only).
    pub msb_x: T,
    pub msb_y: T,
    /// `msb_x xor msb_y`.
    pub sign_differs: T,
    /// The inverse of the sum of `diff` (zero when the sum is zero).
    pub diff_sum_inv: T,
    pub flag: T,
}

impl<F: PrimeField32> U256CompareCols<F> {
    pub fn populate(&mut self, event: &U256WordEvent, blu: &mut impl ByteRecord) {
        use U256WordOp as Op;
        self.call.populate(event, blu);
        let op = event.op;
        self.is_lt = F::from_bool(op == Op::Lt);
        self.is_gt = F::from_bool(op == Op::Gt);
        self.is_slt = F::from_bool(op == Op::Slt);
        self.is_sgt = F::from_bool(op == Op::Sgt);
        self.is_eq = F::from_bool(op == Op::Eq);
        self.is_iszero = F::from_bool(op == Op::IsZero);

        let x: [u32; 8] = core::array::from_fn(|i| event.x_records[i].prev_value);
        let y: [u32; 8] = if op == Op::IsZero {
            [0; 8]
        } else {
            core::array::from_fn(|i| event.y_records[i].value)
        };
        for i in 0..8 {
            populate_store(&mut self.x[i], event.x_records[i], blu);
            if op != Op::IsZero {
                populate_read(&mut self.y[i], event.y_records[i], blu);
            }
        }

        let (a, b) = if matches!(op, Op::Gt | Op::Sgt) { (x, y) } else { (y, x) };
        let limb = |w: &[u32; 8], k: usize| i64::from((w[k / 2] >> (16 * (k % 2))) & 0xFFFF);
        let mut borrow = 0i64;
        let mut sum = 0u32;
        for k in 0..16 {
            let d = limb(&a, k) - limb(&b, k) - borrow;
            borrow = i64::from(d < 0);
            let d = (d + (borrow << 16)) as u32;
            self.diff[k] = F::from_u32(d);
            self.borrow[k] = F::from_u32(borrow as u32);
            sum += d;
            blu.add_u16_range_check(d as u16);
        }
        let sum = F::from_u32(sum);
        self.diff_sum_inv = sum.try_inverse().unwrap_or(F::ZERO);

        if matches!(op, Op::Slt | Op::Sgt) {
            let (mx, my) = (x[7] >> 31, y[7] >> 31);
            self.msb_x = F::from_u32(mx);
            self.msb_y = F::from_u32(my);
            self.sign_differs = F::from_u32(mx ^ my);
            for (msb, w) in [(mx, x[7]), (my, y[7])] {
                blu.add_byte_lookup_event(ByteLookupEvent {
                    opcode: ByteOpcode::MSB,
                    a1: msb as u16,
                    a2: 0,
                    b: (w >> 24) as u8,
                    c: 0,
                });
            }
        }
        self.flag = F::from_u32(event.x_records[0].value);
        debug_assert!(event.x_records[0].value <= 1);
    }
}

u256_machine_air!(
    U256CompareChip,
    "U256Compare",
    U256CompareCols,
    NUM_U256_COMPARE_COLS,
    U256WordChipKind::Compare
);

impl<AB: ZKMAirBuilder> Air<AB> for U256CompareChip {
    fn eval(&self, builder: &mut AB) {
        let main = builder.main();
        let local = main.current_slice();
        let local: &U256CompareCols<AB::Var> = (*local).borrow();
        let call = &local.call;

        let selectors =
            [local.is_lt, local.is_gt, local.is_slt, local.is_sgt, local.is_eq, local.is_iszero];
        for s in selectors {
            builder.assert_bool(s);
        }
        let is_real: AB::Expr = selectors.iter().fold(AB::Expr::ZERO, |acc, s| acc + *s);
        builder.assert_bool(is_real.clone());
        let unsigned: AB::Expr = local.is_lt + local.is_gt;
        let signed: AB::Expr = local.is_slt + local.is_sgt;
        let equality: AB::Expr = local.is_eq + local.is_iszero;
        let swap: AB::Expr = local.is_gt + local.is_sgt;

        let id = |c: SyscallCode| AB::Expr::from_u32(c.syscall_id());
        receive_call(
            builder,
            call.shard,
            call.clk,
            local.is_lt * id(SyscallCode::U256_LT)
                + local.is_gt * id(SyscallCode::U256_GT)
                + local.is_slt * id(SyscallCode::U256_SLT)
                + local.is_sgt * id(SyscallCode::U256_SGT)
                + local.is_eq * id(SyscallCode::U256_EQ)
                + local.is_iszero * id(SyscallCode::U256_ISZERO),
            ptr_halves::<AB>(&call.x_ptr),
            ptr_halves::<AB>(&call.y_ptr),
            is_real.clone(),
        );
        eval_ptr(builder, &call.x_ptr, is_real.clone());
        eval_ptr(builder, &call.y_ptr, is_real.clone() - local.is_iszero);

        let ts = call.clk + AB::Expr::ONE;
        for i in 0..8 {
            builder.eval_memory_access_trusted(
                call.shard,
                ts.clone(),
                word_addr::<AB>(&call.y_ptr, i),
                &local.y[i],
                is_real.clone() - local.is_iszero,
            );
            let value = if i == 0 {
                Word([local.flag.into(), AB::Expr::ZERO, AB::Expr::ZERO, AB::Expr::ZERO])
            } else {
                Word([AB::Expr::ZERO, AB::Expr::ZERO, AB::Expr::ZERO, AB::Expr::ZERO])
            };
            builder.eval_memory_access_trusted(
                call.shard,
                ts.clone(),
                word_addr::<AB>(&call.x_ptr, i),
                &local.x[i].with_value(value),
                is_real.clone(),
            );
            for b in local.y[i].access.value.0 {
                builder.when(local.is_iszero).assert_zero(b);
            }
        }

        let x: [[AB::Var; 4]; 8] = core::array::from_fn(|i| local.x[i].prev_value.0);
        let y: [[AB::Var; 4]; 8] = core::array::from_fn(|i| local.y[i].access.value.0);
        let base = AB::Expr::from_u32(1 << 16);
        let mut diff_sum = AB::Expr::ZERO;
        for k in 0..16 {
            let (xk, yk) = (limb16::<AB, _>(&x, k), limb16::<AB, _>(&y, k));
            let a = yk.clone() + swap.clone() * (xk.clone() - yk.clone());
            let b = xk.clone() + swap.clone() * (yk - xk);
            let borrow_in: AB::Expr =
                if k == 0 { AB::Expr::ZERO } else { local.borrow[k - 1].into() };
            builder.assert_bool(local.borrow[k]);
            builder.assert_eq(a - b - borrow_in + base.clone() * local.borrow[k], local.diff[k]);
            builder.send_byte(
                AB::Expr::from_u8(ByteOpcode::U16Range as u8),
                local.diff[k],
                AB::Expr::ZERO,
                AB::Expr::ZERO,
                is_real.clone(),
            );
            diff_sum = diff_sum + local.diff[k];
        }

        for (msb, byte) in [(local.msb_x, x[7][3]), (local.msb_y, y[7][3])] {
            builder.send_byte(
                AB::Expr::from_u8(ByteOpcode::MSB as u8),
                msb,
                byte,
                AB::Expr::ZERO,
                signed.clone(),
            );
        }
        builder.assert_eq(
            local.sign_differs,
            local.msb_x + local.msb_y - AB::Expr::TWO * local.msb_x * local.msb_y,
        );

        let below = local.borrow[15];
        builder.assert_bool(local.flag);
        builder.when(unsigned).assert_eq(local.flag, below);
        builder.when(signed).assert_eq(
            local.flag,
            below + local.sign_differs - AB::Expr::TWO * below * local.sign_differs,
        );
        builder
            .when(equality.clone())
            .assert_eq(local.flag, AB::Expr::ONE - diff_sum.clone() * local.diff_sum_inv);
        builder.when(equality).assert_zero(diff_sum * local.flag);
    }
}
