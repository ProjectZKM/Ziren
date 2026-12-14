use core::borrow::Borrow;

use p3_air::{Air, AirBuilder, BaseAir, WindowAccess};
use p3_field::PrimeCharacteristicRing;
use zkm_core_executor::{syscalls::SyscallCode, ByteOpcode, Register, INPUT_FLOOR};
use zkm_pcs::{
    air::{LookupScope, ZKMAirBuilder},
    Word,
};

use super::{
    columns::{SysLinuxCols, NUM_SYS_LINUX_COLS},
    SysLinuxChip,
};
use crate::{
    air::{MemoryAirBuilder, WordAirBuilder},
    memory::MemoryCols,
    operations::{AddOperation, GtColsBytes, IsZeroOperation},
};
use zkm_pcs::air::BaseAirBuilder;

impl<F> BaseAir<F> for SysLinuxChip {
    fn width(&self) -> usize {
        NUM_SYS_LINUX_COLS
    }
}

impl<AB> Air<AB> for SysLinuxChip
where
    AB: ZKMAirBuilder,
{
    fn eval(&self, builder: &mut AB) {
        let main = builder.main();
        let local = main.current_slice();
        let local: &SysLinuxCols<AB::Var> = (*local).borrow();

        let sid: AB::Expr = local.syscall_id.into();

        IsZeroOperation::<AB::F>::eval(
            builder,
            sid.clone() - AB::Expr::from_u32(SyscallCode::SYS_MMAP as u32),
            local.decode_mmap,
            local.is_real.into(),
        );
        IsZeroOperation::<AB::F>::eval(
            builder,
            sid.clone() - AB::Expr::from_u32(SyscallCode::SYS_MMAP2 as u32),
            local.decode_mmap2,
            local.is_real.into(),
        );
        IsZeroOperation::<AB::F>::eval(
            builder,
            sid.clone() - AB::Expr::from_u32(SyscallCode::SYS_CLONE as u32),
            local.decode_clone,
            local.is_real.into(),
        );
        IsZeroOperation::<AB::F>::eval(
            builder,
            sid.clone() - AB::Expr::from_u32(SyscallCode::SYS_EXT_GROUP as u32),
            local.decode_exit_group,
            local.is_real.into(),
        );
        IsZeroOperation::<AB::F>::eval(
            builder,
            sid.clone() - AB::Expr::from_u32(SyscallCode::SYS_BRK as u32),
            local.decode_brk,
            local.is_real.into(),
        );
        IsZeroOperation::<AB::F>::eval(
            builder,
            sid.clone() - AB::Expr::from_u32(SyscallCode::SYS_FCNTL as u32),
            local.decode_fnctl,
            local.is_real.into(),
        );
        IsZeroOperation::<AB::F>::eval(
            builder,
            sid.clone() - AB::Expr::from_u32(SyscallCode::SYS_READ as u32),
            local.decode_read,
            local.is_real.into(),
        );
        IsZeroOperation::<AB::F>::eval(
            builder,
            sid.clone() - AB::Expr::from_u32(SyscallCode::SYS_WRITE as u32),
            local.decode_write,
            local.is_real.into(),
        );
        let mut nop_sum = AB::Expr::ZERO;
        for (op, code) in local.decode_nop.iter().zip(super::NOP_SYSCALLS) {
            IsZeroOperation::<AB::F>::eval(
                builder,
                sid.clone() - AB::Expr::from_u32(code as u32),
                *op,
                local.is_real.into(),
            );
            nop_sum = nop_sum + op.result;
        }
        builder.assert_eq(local.is_nop_known, nop_sum);
        builder.assert_bool(local.is_nop_known);

        // The decode results gate memory accesses and byte lookups below, so a padding row
        // must not carry any of them: an unconstrained flag there is a free lookup multiplicity.
        builder.assert_bool(local.is_real);
        for decode in [
            &local.decode_mmap,
            &local.decode_mmap2,
            &local.decode_clone,
            &local.decode_exit_group,
            &local.decode_brk,
            &local.decode_fnctl,
            &local.decode_read,
            &local.decode_write,
            &local.decode_a0_0,
            &local.decode_a0_1,
            &local.decode_a0_2,
            &local.decode_a1_1,
            &local.decode_a1_3,
        ]
        .into_iter()
        .chain(local.decode_nop.iter())
        {
            builder.when_not(local.is_real).assert_zero(decode.result);
        }

        let is_clone = local.decode_clone.result;
        let is_exit_group = local.decode_exit_group.result;
        let is_brk = local.decode_brk.result;
        let is_fnctl = local.decode_fnctl.result;
        let is_read = local.decode_read.result;
        let is_write = local.decode_write.result;

        builder.assert_eq(local.is_mmap, local.decode_mmap.result + local.decode_mmap2.result);
        builder.assert_bool(local.is_mmap);

        let recognized_sum: AB::Expr = local.is_mmap.into()
            + is_clone
            + is_exit_group
            + is_brk
            + is_fnctl
            + is_read
            + is_write;
        // Every real row is a call the executor accepts: one with semantics, or one of the
        // no-ops it lists. Any other number has no satisfying row, so the chip refuses
        // exactly what the executor refuses. A padding row is no call at all.
        builder.assert_eq(recognized_sum + local.is_nop_known, local.is_real);
        let is_nop: AB::Expr = local.is_nop_known.into();

        // Linux arguments are full u32 words. Pin their byte decomposition before
        // using the bounded encoding for exact comparisons with small constants.
        builder.slice_range_check_u8(&local.a0.0, local.is_real);
        builder.slice_range_check_u8(&local.a1.0, local.is_real);
        let a0_decode = Self::small_arg_comparison_value(local.a0.map(Into::<AB::Expr>::into));
        IsZeroOperation::<AB::F>::eval(
            builder,
            a0_decode.clone(),
            local.decode_a0_0,
            local.is_real.into(),
        );
        IsZeroOperation::<AB::F>::eval(
            builder,
            a0_decode.clone() - AB::Expr::one(),
            local.decode_a0_1,
            local.is_real.into(),
        );
        IsZeroOperation::<AB::F>::eval(
            builder,
            a0_decode - AB::Expr::two(),
            local.decode_a0_2,
            local.is_real.into(),
        );

        let a1_decode = Self::small_arg_comparison_value(local.a1.map(Into::<AB::Expr>::into));
        IsZeroOperation::<AB::F>::eval(
            builder,
            a1_decode.clone() - AB::Expr::one(),
            local.decode_a1_1,
            local.is_real.into(),
        );
        IsZeroOperation::<AB::F>::eval(
            builder,
            a1_decode - AB::Expr::from_u32(3),
            local.decode_a1_3,
            local.is_real.into(),
        );

        let is_a0_0 = local.decode_a0_0.result;
        let is_a0_1 = local.decode_a0_1.result;
        let is_a0_2 = local.decode_a0_2.result;
        let is_a1_1 = local.decode_a1_1.result;
        let is_a1_3 = local.decode_a1_3.result;

        builder.assert_eq(local.is_mmap_a0_0, local.is_mmap * is_a0_0);
        builder.assert_eq(local.is_fnctl_a1_1, is_fnctl * is_a1_1);
        builder.assert_eq(local.is_fnctl_a1_3, is_fnctl * is_a1_3);

        builder
            .when(is_brk + is_write)
            .assert_word_eq(*local.inorout.value(), local.inorout.prev_value);

        self.eval_brk(builder, local, is_brk);
        self.eval_clone(builder, local, is_clone);
        self.eval_exit_group(builder, local, is_exit_group);
        self.eval_fnctl(builder, local, is_fnctl, is_a0_0, is_a0_1, is_a0_2, is_a1_1, is_a1_3);
        self.eval_read(builder, local, is_read, is_a0_0);
        self.eval_write(builder, local, is_write);
        self.eval_mmap(builder, local, is_a0_0);
        self.eval_nop(builder, local, is_nop);

        builder.eval_memory_access(
            local.shard,
            local.clk,
            AB::Expr::from_u32(Register::A3 as u32),
            &local.output,
            local.is_real,
        );

        builder.receive_syscall(
            local.shard,
            local.clk,
            local.syscall_id,
            local.a0.reduce::<AB>(),
            local.a1.reduce::<AB>(),
            local.is_real,
            LookupScope::Local,
        );
        builder.receive_syscall_result(
            local.shard,
            local.clk,
            local.result,
            local.a0,
            local.a1,
            local.is_real,
            LookupScope::Local,
        );
    }
}

impl SysLinuxChip {
    fn eval_brk<AB: ZKMAirBuilder>(
        &self,
        builder: &mut AB,
        local: &SysLinuxCols<AB::Var>,
        is_brk: AB::Var,
    ) {
        builder.eval_memory_access(
            local.shard,
            local.clk,
            AB::Expr::from_u32(Register::BRK as u32),
            &local.inorout,
            is_brk,
        );

        GtColsBytes::<AB::F>::eval(
            builder,
            local.a0,
            *local.inorout.value(),
            is_brk,
            local.is_a0_gt_brk,
        );

        builder.when(is_brk).when(local.is_a0_gt_brk.result).assert_word_eq(local.result, local.a0);
        builder
            .when(is_brk)
            .when_not(local.is_a0_gt_brk.result)
            .assert_word_eq(local.result, local.inorout.prev_value);
        builder.send_byte(
            AB::Expr::from_u8(ByteOpcode::LTU as u8),
            AB::Expr::one(),
            local.result[3],
            AB::Expr::from_u32(INPUT_FLOOR >> 24),
            is_brk,
        );
        builder.when(is_brk).assert_word_zero(*local.output.value());
    }

    fn eval_clone<AB: ZKMAirBuilder>(
        &self,
        builder: &mut AB,
        local: &SysLinuxCols<AB::Var>,
        is_clone: AB::Var,
    ) {
        builder.when(is_clone).assert_word_zero(*local.output.value());
        builder.when(is_clone).assert_one(local.result[0]);
        builder.when(is_clone).assert_zero(local.result[1]);
        builder.when(is_clone).assert_zero(local.result[2]);
        builder.when(is_clone).assert_zero(local.result[3]);
    }

    /// Constrains an `mmap` row. Its size is `a1` rounded up to a page, and the
    /// mapping starts at the heap register when `a0` is zero, which then moves
    /// past it, and at `a0` otherwise. The start, the size and their sum all have
    /// a top byte below [`INPUT_FLOOR`]'s, so the sum does not wrap and the whole
    /// mapping lies below the input region and the stack.
    fn eval_mmap<AB: ZKMAirBuilder>(
        &self,
        builder: &mut AB,
        local: &SysLinuxCols<AB::Var>,
        is_a0_0: AB::Var,
    ) {
        let mut a1_byte1_lo = AB::Expr::zero();
        for bit in 0..4 {
            builder.when(local.is_mmap).assert_bool(local.a1_byte1_lo_bits[bit]);
            a1_byte1_lo = a1_byte1_lo + local.a1_byte1_lo_bits[bit] * AB::Expr::from_u32(1 << bit);
        }
        let mut a1_byte1_hi = AB::Expr::zero();
        for bit in 0..4 {
            builder.when(local.is_mmap).assert_bool(local.a1_byte1_hi_bits[bit]);
            a1_byte1_hi = a1_byte1_hi + local.a1_byte1_hi_bits[bit] * AB::Expr::from_u32(1 << bit);
        }
        builder.when(local.is_mmap).assert_eq(
            local.a1[1],
            a1_byte1_lo.clone() + a1_byte1_hi.clone() * AB::Expr::from_u32(16),
        );
        let page_offset: AB::Expr = local.a1[0].into() + a1_byte1_lo * AB::Expr::from_u32(256);
        IsZeroOperation::<AB::F>::eval(
            builder,
            page_offset.clone(),
            local.is_page_offset_zero,
            local.is_mmap.into(),
        );
        let is_offset_0 = local.is_page_offset_zero.result;
        let base = AB::Expr::from_u32(256);
        let sixteen = AB::Expr::from_u32(16);
        let not_aligned: AB::Expr = local.is_mmap.into() * (AB::Expr::one() - is_offset_0);
        builder.when(local.is_mmap).assert_bool(local.mmap_size_carry[0]);
        builder.when(local.is_mmap).assert_bool(local.mmap_size_carry[1]);
        builder.when(local.is_mmap).assert_zero(local.mmap_size[0]);
        builder.when(local.is_mmap).assert_eq(
            local.mmap_size[1],
            a1_byte1_hi.clone() * sixteen.clone() + not_aligned.clone() * sixteen
                - local.mmap_size_carry[0] * base.clone(),
        );
        builder.when(local.is_mmap).assert_eq(
            local.mmap_size[2],
            local.a1[2] + local.mmap_size_carry[0] - local.mmap_size_carry[1] * base,
        );
        builder
            .when(local.is_mmap)
            .assert_eq(local.mmap_size[3], local.a1[3] + local.mmap_size_carry[1]);
        builder.slice_range_check_u8(&local.mmap_size.0, local.is_mmap.into());

        let is_mmap_at_a0: AB::Expr = local.is_mmap.into() - local.is_mmap_a0_0.into();
        AddOperation::<AB::F>::eval(
            builder,
            local.inorout.prev_value,
            local.mmap_size,
            local.heap_add,
            local.is_mmap_a0_0.into(),
        );
        AddOperation::<AB::F>::eval(
            builder,
            local.a0,
            local.mmap_size,
            local.heap_add,
            is_mmap_at_a0.clone(),
        );
        let input_floor_top = AB::Expr::from_u32(INPUT_FLOOR >> 24);
        for (top_byte, multiplicity) in [
            (local.inorout.prev_value[3], local.is_mmap_a0_0.into()),
            (local.a0[3], is_mmap_at_a0),
            (local.mmap_size[3], local.is_mmap.into()),
            (local.heap_add.value[3], local.is_mmap.into()),
        ] {
            builder.send_byte(
                AB::Expr::from_u8(ByteOpcode::LTU as u8),
                AB::Expr::one(),
                top_byte,
                input_floor_top.clone(),
                multiplicity,
            );
        }

        builder
            .when(local.is_mmap_a0_0)
            .assert_word_eq(*local.inorout.value(), local.heap_add.value);
        builder.eval_memory_access(
            local.shard,
            local.clk,
            AB::Expr::from_u32(Register::HEAP as u32),
            &local.inorout,
            local.is_mmap_a0_0,
        );
        builder.when(local.is_mmap_a0_0).assert_word_eq(local.inorout.prev_value, local.result);
        builder.when(local.is_mmap).when_not(is_a0_0).assert_word_eq(local.a0, local.result);
        builder.when(local.is_mmap).assert_word_zero(*local.output.value());
    }

    fn eval_exit_group<AB: ZKMAirBuilder>(
        &self,
        builder: &mut AB,
        local: &SysLinuxCols<AB::Var>,
        is_exit_group: AB::Var,
    ) {
        builder.when(is_exit_group).assert_word_zero(*local.output.value());
        builder.when(is_exit_group).assert_word_zero(local.result);
    }

    #[allow(clippy::too_many_arguments)]
    fn eval_fnctl<AB: ZKMAirBuilder>(
        &self,
        builder: &mut AB,
        local: &SysLinuxCols<AB::Var>,
        is_fnctl: AB::Var,
        is_a0_0: AB::Var,
        is_a0_1: AB::Var,
        is_a0_2: AB::Var,
        is_a1_1: AB::Var,
        is_a1_3: AB::Var,
    ) {
        builder.when(local.is_fnctl_a1_1).when(is_a0_0).assert_word_zero(local.result);
        builder
            .when(local.is_fnctl_a1_1)
            .when(is_a0_1)
            .assert_word_eq(local.result, Word::<AB::Expr>::from(1u32));
        builder
            .when(local.is_fnctl_a1_1)
            .when(is_a0_2)
            .assert_word_eq(local.result, Word::<AB::Expr>::from(2u32));
        builder
            .when(local.is_fnctl_a1_1)
            .when_not(is_a0_0 + is_a0_1 + is_a0_2)
            .assert_word_eq(local.result, Word::<AB::Expr>::from(0xFFFFFFFFu32));

        builder.when(local.is_fnctl_a1_3).when(is_a0_0).assert_word_zero(local.result);
        builder
            .when(local.is_fnctl_a1_3)
            .when(is_a0_1 + is_a0_2)
            .assert_word_eq(local.result, Word::<AB::Expr>::from(1u32));
        builder
            .when(local.is_fnctl_a1_3)
            .when_not(is_a0_0 + is_a0_1 + is_a0_2)
            .assert_word_eq(local.result, Word::<AB::Expr>::from(0xFFFFFFFFu32));
        builder
            .when(is_fnctl)
            .when_not(is_a1_3 + is_a1_1)
            .assert_word_eq(local.result, Word::<AB::Expr>::from(0xFFFFFFFFu32));

        builder
            .when(local.is_fnctl_a1_3 + local.is_fnctl_a1_1)
            .when(is_a0_0 + is_a0_1 + is_a0_2)
            .assert_word_zero(*local.output.value());
        builder
            .when(local.is_fnctl_a1_3 + local.is_fnctl_a1_1)
            .when_not(is_a0_0 + is_a0_1 + is_a0_2)
            .assert_word_eq(*local.output.value(), Word::<AB::Expr>::from(9u32));
        builder
            .when(is_fnctl)
            .when_not(is_a1_3 + is_a1_1)
            .assert_word_eq(*local.output.value(), Word::<AB::Expr>::from(0x9u32));
    }

    fn eval_read<AB: ZKMAirBuilder>(
        &self,
        builder: &mut AB,
        local: &SysLinuxCols<AB::Var>,
        is_read: AB::Var,
        is_a0_0: AB::Var,
    ) {
        builder.when(is_read).when(is_a0_0).assert_word_zero(local.result);
        builder.when(is_read).when(is_a0_0).assert_word_zero(*local.output.value());
        builder
            .when(is_read)
            .when_not(is_a0_0)
            .assert_word_eq(local.result, Word::<AB::Expr>::from(0xFFFFFFFFu32));
        builder
            .when(is_read)
            .when_not(is_a0_0)
            .assert_word_eq(*local.output.value(), Word::<AB::Expr>::from(9));
    }

    fn eval_write<AB: ZKMAirBuilder>(
        &self,
        builder: &mut AB,
        local: &SysLinuxCols<AB::Var>,
        is_write: AB::Var,
    ) {
        builder.eval_memory_access(
            local.shard,
            local.clk,
            AB::Expr::from_u32(Register::A2 as u32),
            &local.inorout,
            is_write,
        );
        builder.when(is_write).assert_word_eq(local.result, *local.inorout.value());
        builder.when(is_write).assert_word_zero(*local.output.value());
    }

    /// A no-op call (one of `NOP_SYSCALLS`, decoded in `eval`) has a zero result and a zero
    /// output word, and touches no memory. A number that is neither a no-op nor one of the
    /// calls with semantics has no satisfying row, so the chip accepts exactly the calls the
    /// executor accepts.
    fn eval_nop<AB: ZKMAirBuilder>(
        &self,
        builder: &mut AB,
        local: &SysLinuxCols<AB::Var>,
        is_nop: AB::Expr,
    ) {
        builder.when(is_nop.clone()).assert_word_zero(*local.output.value());
        builder.when(is_nop).assert_word_zero(local.result);
    }
}
