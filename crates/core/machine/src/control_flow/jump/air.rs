use crate::memory::RegisterCols;
use std::borrow::Borrow;
use zkm_pcs::air::BaseAirBuilder;

use p3_air::{Air, AirBuilder, WindowAccess};
use p3_field::PrimeCharacteristicRing;
use zkm_core_executor::Opcode;
use zkm_pcs::air::{AirLookup, LookupScope, ZKMAirBuilder};
use zkm_pcs::LookupKind;

use crate::air::{MemoryAirBuilder, WordAirBuilder};

use crate::operations::KoalaBearWordRangeChecker;

use super::{JumpChip, JumpColumns};

impl<AB> Air<AB> for JumpChip
where
    AB: ZKMAirBuilder,
    AB::Var: Sized,
{
    /// Constrains one jump row. `is_jump`, `is_jumpi`, `is_jumpdirect` and their
    /// sum `is_real` are boolean, so a real row has exactly one selector on and
    /// `opcode` matches it; `is_jumpdirect` is zero on padding rows.
    #[inline(never)]
    fn eval(&self, builder: &mut AB) {
        let main = builder.main();
        let local = main.current_slice();
        let local: &JumpColumns<AB::Var> = (*local).borrow();

        builder.assert_bool(local.is_jump);
        builder.assert_bool(local.is_jumpi);
        builder.assert_bool(local.is_jumpdirect);
        let is_real = local.is_jump + local.is_jumpi + local.is_jumpdirect;
        builder.assert_bool(is_real.clone());

        let opcode = local.is_jump * Opcode::Jump.as_field::<AB::F>()
            + local.is_jumpi * Opcode::Jumpi.as_field::<AB::F>()
            + local.is_jumpdirect * Opcode::JumpDirect.as_field::<AB::F>();

        let _ = opcode;

        crate::frame::eval_instruction_frame(
            builder,
            &local.frame,
            local.is_jump * Opcode::Jump.as_field::<AB::F>()
                + local.is_jumpi * Opcode::Jumpi.as_field::<AB::F>()
                + local.is_jumpdirect * Opcode::JumpDirect.as_field::<AB::F>(),
            local.pc.into(),
            local.next_pc.reduce::<AB>(),
            local.next_next_pc.reduce::<AB>(),
            local.next_pc.reduce::<AB>(),
            AB::Expr::ZERO,
            is_real.clone(),
        );

        let link = *local.frame.op_a_access.value();
        builder
            .when(is_real.clone())
            .when_not(local.frame.instruction.op_a_0)
            .assert_eq(link.reduce::<AB>(), local.next_pc.reduce::<AB>() + AB::F::from_u32(4));

        KoalaBearWordRangeChecker::<AB::F>::range_check(
            builder,
            link,
            local.op_a_range_checker,
            is_real.clone(),
        );
        KoalaBearWordRangeChecker::<AB::F>::range_check(
            builder,
            local.next_pc,
            local.next_pc_range_checker,
            is_real.clone(),
        );
        KoalaBearWordRangeChecker::<AB::F>::range_check(
            builder,
            local.next_next_pc,
            local.next_next_pc_range_checker,
            is_real.clone(),
        );

        builder
            .when(is_real.clone())
            .assert_one(local.next_next_pc.reduce::<AB>() * local.next_next_pc_inv);

        builder
            .when(local.is_jump + local.is_jumpi)
            .assert_word_eq(local.next_next_pc, local.frame.op_b_val());

        crate::operations::AddOperation::<AB::F>::eval_carries_only(
            builder,
            local.next_pc,
            local.frame.op_b_val(),
            crate::operations::AddOperation { value: local.next_next_pc },
            local.is_jumpdirect.into(),
        );
        builder.slice_range_check_u8(&local.next_pc.0, local.is_jumpdirect.into());
        builder.slice_range_check_u8(&local.next_next_pc.0, local.is_jumpdirect.into());

        eval_h2(builder, local, is_real);
    }
}

/// The execution order and frame identities cross shards. Only the terminating
/// syscall's own shard can consume the live suffix as cleanup rows.
fn eval_h2<AB: ZKMAirBuilder>(
    builder: &mut AB,
    row: &JumpColumns<AB::Var>,
    real: AB::Expr,
) {
    let h = &row.h2;
    let call = row.is_call_ra;
    let ret = row.is_return_ra;
    let active = call + ret;
    let timed = active.clone() + h.halt;
    let pop = ret + h.drain;

    builder.assert_bool(h.halt);
    builder.assert_bool(h.drain);
    builder.assert_bool(real.clone() + h.halt + h.drain);
    builder.assert_bool(call);
    builder.assert_bool(ret);
    builder.assert_bool(active.clone());
    builder.when_not(real.clone()).assert_zero(call);

    // Tie the flags to the register numbers from the program lookup.
    let a = row.frame.instruction.op_a - AB::F::from_u32(31);
    let b = row.frame.instruction.op_b[0] - AB::F::from_u32(31);
    builder.assert_zero(a.clone() * call);
    builder.assert_eq(a * h.a_inv, real - call);
    builder.assert_zero(b.clone() * ret);
    builder.assert_eq(b * h.b_inv, row.is_jump - ret);

    builder.when(active.clone()).assert_eq(h.shard, row.frame.shard);
    builder.when(active.clone()).assert_eq(h.clk, crate::frame::clk_from_frame::<AB>(&row.frame));
    builder.receive(
        AirLookup::new(vec![h.shard.into(), h.clk.into()], h.halt.into(), LookupKind::ReturnHalt),
        LookupScope::Local,
    );

    // Compare (shard,clk) lexicographically. Frame clocks are 26 bits,
    // execution shards are 1..=65536. The origin is (0,0).
    builder.assert_bool(h.same);
    builder.when(timed.clone()).assert_eq(h.shard, h.shard_minus_one + AB::Expr::ONE);
    builder.slice_range_check_u16(&[h.shard_minus_one], timed.clone());
    builder.send_timestamp_range_checks(h.lo, h.hi, timed.clone());
    let diff = h.lo + h.hi * AB::F::from_u32(1 << 16);
    let mut within = builder.when(timed.clone() * h.same);
    within.assert_eq(h.shard, h.prev_shard);
    within.assert_eq(h.clk - h.prev_clk, diff + AB::Expr::ONE);
    let mut across = builder.when(timed.clone() * (AB::Expr::ONE - h.same));
    across.assert_zero(h.hi);
    across.assert_eq(h.shard - h.prev_shard, h.lo + AB::Expr::ONE);

    // One origin per terminal receipt. Every action advances the cursor,
    // even a return to an empty stack. HALT consumes the last cursor.
    builder.send(
        AirLookup::new(vec![AB::Expr::ZERO; 4], h.halt.into(), LookupKind::ReturnOrder),
        LookupScope::Global,
    );
    builder.receive(
        AirLookup::new(
            vec![h.prev_shard.into(), h.prev_clk.into(), h.top_shard.into(), row.ra_push_clk.into()],
            timed,
            LookupKind::ReturnOrder,
        ),
        LookupScope::Global,
    );
    builder.send(
        AirLookup::new(
            vec![h.shard.into(), h.clk.into(), h.after_shard.into(), h.after_clk.into()],
            active,
            LookupKind::ReturnOrder,
        ),
        LookupScope::Global,
    );

    // Frame id = time of push. A pop restores exactly that push's parent.
    builder.when(call).assert_eq(h.after_shard, h.shard);
    builder.when(call).assert_eq(h.after_clk, h.clk);
    builder.when(call).assert_eq(h.value, row.frame.op_a_access.value().reduce::<AB>());
    builder.when(ret).assert_eq(h.value, row.next_next_pc.reduce::<AB>());
    builder.send(
        AirLookup::new(
            vec![h.shard.into(), h.clk.into(), h.top_shard.into(), row.ra_push_clk.into(),
                 h.value.into()],
            call.into(),
            LookupKind::ReturnLink,
        ),
        LookupScope::Global,
    );
    builder.receive(
        AirLookup::new(
            vec![h.top_shard.into(), row.ra_push_clk.into(), h.after_shard.into(),
                 h.after_clk.into(), h.value.into()],
            pop,
            LookupKind::ReturnLink,
        ),
        LookupScope::Global,
    );

    // Cleanup has no instruction or target. Start at
    // HALT's incoming top and follow parent links to (0,0).
    let before: Vec<AB::Expr> = vec![h.top_shard.into(), row.ra_push_clk.into()];
    builder.send(
        AirLookup::new(before.clone(), h.halt.into(), LookupKind::ReturnDrain),
        LookupScope::Local,
    );
    builder.receive(
        AirLookup::new(before, h.drain.into(), LookupKind::ReturnDrain),
        LookupScope::Local,
    );
    builder.send(
        AirLookup::new(
            vec![h.after_shard.into(), h.after_clk.into()],
            h.drain.into(),
            LookupKind::ReturnDrain,
        ),
        LookupScope::Local,
    );
    builder.receive(
        AirLookup::new(vec![AB::Expr::ZERO; 2], h.halt.into(), LookupKind::ReturnDrain),
        LookupScope::Local,
    );
}
