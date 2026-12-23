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
    air::{MemoryAirBuilder, WordAirBuilder},
    memory::{MemoryReadCols, MemoryStoreCols},
};

pub const NUM_U256_ADD_SUB_COLS: usize = size_of::<U256AddSubCols<u8>>();
pub const NUM_U256_BITWISE_COLS: usize = size_of::<U256BitwiseCols<u8>>();

/// `U256_ADD` (x := y + x) and `U256_SUB` (x := y - x), modulo 2^256.
#[derive(Default)]
pub struct U256AddSubChip;

/// `U256_AND`, `U256_OR`, `U256_XOR` (x := y op x) and `U256_NOT` (x := !x).
#[derive(Default)]
pub struct U256BitwiseChip;

/// One `U256_ADD` or `U256_SUB`.
///
/// Over the 16 limbs of 16 bits, with carries `c` (`c[-1] = 0`):
/// `ADD`: `y + x + c[k-1] = r + 2^16 c[k]`; `SUB`: `r + x + c[k-1] = y + 2^16 c[k]`.
#[derive(AlignedBorrow, PicusAnnotations, Default, Debug, Clone, Copy)]
#[repr(C)]
pub struct U256AddSubCols<T> {
    pub call: U256CallCols<T>,
    #[picus(selector)]
    pub is_add: T,
    #[picus(selector)]
    pub is_sub: T,
    /// The words of `x`: previous value (the operand) and timestamps.
    pub x: [MemoryStoreCols<T>; 8],
    /// The words of `y`, read.
    pub y: [MemoryReadCols<T>; 8],
    /// The bytes of the result, written to `x`.
    pub result: [[T; 4]; 8],
    pub carry: [T; 16],
}

/// One `U256_AND`, `U256_OR`, `U256_XOR` or `U256_NOT`.
#[derive(AlignedBorrow, PicusAnnotations, Default, Debug, Clone, Copy)]
#[repr(C)]
pub struct U256BitwiseCols<T> {
    pub call: U256CallCols<T>,
    #[picus(selector)]
    pub is_and: T,
    #[picus(selector)]
    pub is_or: T,
    #[picus(selector)]
    pub is_xor: T,
    #[picus(selector)]
    pub is_not: T,
    /// The words of `x`: previous value (the operand) and timestamps.
    pub x: [MemoryStoreCols<T>; 8],
    /// The words of `y`, read (not accessed by `NOT`).
    pub y: [MemoryReadCols<T>; 8],
    /// The bytes of the result, written to `x`.
    pub result: [[T; 4]; 8],
}

impl<F: PrimeField32> U256AddSubCols<F> {
    pub fn populate(&mut self, event: &U256WordEvent, blu: &mut impl ByteRecord) {
        self.call.populate(event, blu);
        self.is_add = F::from_bool(event.op == U256WordOp::Add);
        self.is_sub = F::from_bool(event.op == U256WordOp::Sub);
        let mut bytes = [0u8; 32];
        for i in 0..8 {
            populate_store(&mut self.x[i], event.x_records[i], blu);
            populate_read(&mut self.y[i], event.y_records[i], blu);
            let r = event.x_records[i].value.to_le_bytes();
            self.result[i] = r.map(|b| F::from_u8(b));
            bytes[4 * i..4 * i + 4].copy_from_slice(&r);
        }
        blu.add_u8_range_checks(&bytes);
        let limb = |w: &[u32; 8], k: usize| (w[k / 2] >> (16 * (k % 2))) & 0xFFFF;
        let x: [u32; 8] = core::array::from_fn(|i| event.x_records[i].prev_value);
        let y: [u32; 8] = core::array::from_fn(|i| event.y_records[i].value);
        let r: [u32; 8] = core::array::from_fn(|i| event.x_records[i].value);
        let mut c = 0u32;
        for k in 0..16 {
            let (lhs, rhs) = if event.op == U256WordOp::Add {
                (limb(&y, k) + limb(&x, k) + c, limb(&r, k))
            } else {
                (limb(&r, k) + limb(&x, k) + c, limb(&y, k))
            };
            c = (lhs - rhs) >> 16;
            debug_assert_eq!(lhs, rhs + (c << 16));
            self.carry[k] = F::from_u32(c);
        }
    }
}

fn byte_opcode(op: U256WordOp) -> Option<ByteOpcode> {
    match op {
        U256WordOp::And => Some(ByteOpcode::AND),
        U256WordOp::Or => Some(ByteOpcode::OR),
        U256WordOp::Xor => Some(ByteOpcode::XOR),
        _ => None,
    }
}

impl<F: PrimeField32> U256BitwiseCols<F> {
    pub fn populate(&mut self, event: &U256WordEvent, blu: &mut impl ByteRecord) {
        self.call.populate(event, blu);
        self.is_and = F::from_bool(event.op == U256WordOp::And);
        self.is_or = F::from_bool(event.op == U256WordOp::Or);
        self.is_xor = F::from_bool(event.op == U256WordOp::Xor);
        self.is_not = F::from_bool(event.op == U256WordOp::Not);
        for i in 0..8 {
            populate_store(&mut self.x[i], event.x_records[i], blu);
            let r = event.x_records[i].value.to_le_bytes();
            self.result[i] = r.map(|b| F::from_u8(b));
            if let Some(opcode) = byte_opcode(event.op) {
                populate_read(&mut self.y[i], event.y_records[i], blu);
                let x = event.x_records[i].prev_value.to_le_bytes();
                let y = event.y_records[i].value.to_le_bytes();
                for j in 0..4 {
                    blu.add_byte_lookup_event(ByteLookupEvent {
                        opcode,
                        a1: u16::from(r[j]),
                        a2: 0,
                        b: y[j],
                        c: x[j],
                    });
                }
            }
        }
    }
}

u256_machine_air!(
    U256AddSubChip,
    "U256AddSub",
    U256AddSubCols,
    NUM_U256_ADD_SUB_COLS,
    U256WordChipKind::AddSub
);
u256_machine_air!(
    U256BitwiseChip,
    "U256Bitwise",
    U256BitwiseCols,
    NUM_U256_BITWISE_COLS,
    U256WordChipKind::Bitwise
);

fn word_expr<AB: ZKMAirBuilder>(w: [AB::Var; 4]) -> Word<AB::Expr> {
    Word(w.map(Into::into))
}

impl<AB: ZKMAirBuilder> Air<AB> for U256AddSubChip {
    fn eval(&self, builder: &mut AB) {
        let main = builder.main();
        let local = main.current_slice();
        let local: &U256AddSubCols<AB::Var> = (*local).borrow();
        let call = &local.call;

        builder.assert_bool(local.is_add);
        builder.assert_bool(local.is_sub);
        let is_real: AB::Expr = local.is_add + local.is_sub;
        builder.assert_bool(is_real.clone());

        receive_call(
            builder,
            call.shard,
            call.clk,
            local.is_add * AB::Expr::from_u32(SyscallCode::U256_ADD.syscall_id())
                + local.is_sub * AB::Expr::from_u32(SyscallCode::U256_SUB.syscall_id()),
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
                &local.x[i].with_value(word_expr::<AB>(local.result[i])),
                is_real.clone(),
            );
        }
        let result_bytes: Vec<AB::Var> = local.result.iter().flatten().copied().collect();
        builder.slice_range_check_u8(&result_bytes, is_real.clone());

        let x: [[AB::Var; 4]; 8] = core::array::from_fn(|i| local.x[i].prev_value.0);
        let y: [[AB::Var; 4]; 8] = core::array::from_fn(|i| local.y[i].access.value.0);
        let base = AB::Expr::from_u32(1 << 16);
        for k in 0..16 {
            let carry_in: AB::Expr =
                if k == 0 { AB::Expr::ZERO } else { local.carry[k - 1].into() };
            let (xk, yk, rk) =
                (limb16::<AB, _>(&x, k), limb16::<AB, _>(&y, k), limb16::<AB, _>(&local.result, k));
            builder.assert_bool(local.carry[k]);
            builder.when(local.is_add).assert_eq(
                yk.clone() + xk.clone() + carry_in.clone(),
                rk.clone() + base.clone() * local.carry[k],
            );
            builder
                .when(local.is_sub)
                .assert_eq(rk + xk + carry_in, yk + base.clone() * local.carry[k]);
        }
    }
}

impl<AB: ZKMAirBuilder> Air<AB> for U256BitwiseChip {
    fn eval(&self, builder: &mut AB) {
        let main = builder.main();
        let local = main.current_slice();
        let local: &U256BitwiseCols<AB::Var> = (*local).borrow();
        let call = &local.call;

        for s in [local.is_and, local.is_or, local.is_xor, local.is_not] {
            builder.assert_bool(s);
        }
        let binary: AB::Expr = local.is_and + local.is_or + local.is_xor;
        let is_real: AB::Expr = binary.clone() + local.is_not;
        builder.assert_bool(is_real.clone());

        let id = |c: SyscallCode| AB::Expr::from_u32(c.syscall_id());
        receive_call(
            builder,
            call.shard,
            call.clk,
            local.is_and * id(SyscallCode::U256_AND)
                + local.is_or * id(SyscallCode::U256_OR)
                + local.is_xor * id(SyscallCode::U256_XOR)
                + local.is_not * id(SyscallCode::U256_NOT),
            ptr_halves::<AB>(&call.x_ptr),
            ptr_halves::<AB>(&call.y_ptr),
            is_real.clone(),
        );

        let opcode = local.is_and * ByteOpcode::AND.as_field::<AB::F>()
            + local.is_or * ByteOpcode::OR.as_field::<AB::F>()
            + local.is_xor * ByteOpcode::XOR.as_field::<AB::F>();
        eval_ptr(builder, &call.x_ptr, is_real.clone());
        eval_ptr(builder, &call.y_ptr, binary.clone());
        let ts = call.clk + AB::Expr::ONE;
        for i in 0..8 {
            builder.eval_memory_access_trusted(
                call.shard,
                ts.clone(),
                word_addr::<AB>(&call.y_ptr, i),
                &local.y[i],
                binary.clone(),
            );
            builder.eval_memory_access_trusted(
                call.shard,
                ts.clone(),
                word_addr::<AB>(&call.x_ptr, i),
                &local.x[i].with_value(word_expr::<AB>(local.result[i])),
                is_real.clone(),
            );
            for j in 0..4 {
                let (r, xb, yb) =
                    (local.result[i][j], local.x[i].prev_value.0[j], local.y[i].access.value.0[j]);
                builder.send_byte(opcode.clone(), r, yb, xb, binary.clone());
                builder.when(local.is_not).assert_eq(r, AB::Expr::from_u32(255) - xb);
            }
        }
    }
}
