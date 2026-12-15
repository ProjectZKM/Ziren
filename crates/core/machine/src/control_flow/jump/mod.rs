mod air;
mod columns;
mod trace;

pub use columns::*;
use p3_air::BaseAir;

#[derive(Default)]
pub struct JumpChip;

impl<F> BaseAir<F> for JumpChip {
    fn width(&self) -> usize {
        NUM_JUMP_COLS
    }
}

#[cfg(test)]
mod tests {
    use std::borrow::{Borrow, BorrowMut};

    use p3_field::{extension::QuinticTrinomialExtensionField, PrimeCharacteristicRing};
    use p3_koala_bear::KoalaBear;
    use p3_matrix::{dense::RowMajorMatrix, Matrix};
    use zkm_core_executor::{ExecutionRecord, Executor, Instruction, Opcode, Program};
    use zkm_pcs::{
        air::{LookupScope, MachineAir, ZKM_PROOF_NUM_PV_ELTS},
        constraints_hold_on_row, debug_lookups_with_all_chips,
        koala_bear_poseidon2::KoalaBearPoseidon2,
        Chip, LookupKind, StarkMachine, Word, ZKMCoreOpts,
    };

    use super::{JumpChip, JumpColumns, NUM_JUMP_COLS};
    use crate::{memory::RegisterCols, mips::MipsAir, utils::setup_logger};

    /// H2 forgery tests: the call/return link bus (`LookupKind::ReturnLink`), checked by hand
    /// against a real generated `JumpChip` trace (see `h2_check` below), not a full
    /// multi-shard proof.
    ///
    /// Builds a real call/return program: a callee (`jr $ra`, at `pc_base + 0`) and, placed far
    /// enough away that no jump instruction ever lands in another jump's own delay slot, a
    /// caller that loops twice through the SAME call site (`base+16`) into the SAME callee
    /// (`base+0`). Execution starts at `base+8` (`pc_start`, via `Program::new`'s second
    /// argument), past the callee, so the callee is reached only through the explicit jump,
    /// never by sequential fall-through. Both real calls therefore share one `link` value
    /// (`base+24 = call_pc + 8`, the real `jalr` convention confirmed empirically earlier via
    /// a throwaway diagnostic test) and differ only in `clk`.
    fn h2_loop_two_calls_program() -> (Program, u32) {
        let base: u32 = 0x0100_0000;
        let callee_pc = base;
        let call_pc = base + 16;
        let branch_pc = base + 28;
        // `execute_branch`: `next_next_pc = offset.wrapping_add(next_pc)`, `next_pc` being the
        // branch's own delay-slot address (`branch_pc + 4`) at the time it executes.
        let offset = call_pc.wrapping_sub(branch_pc + 4);
        let instructions = vec![
            Instruction::new(Opcode::Jump, 0, 31, 0, false, true),             // 0  (callee): jr $ra
            Instruction::new(Opcode::ADD, 0, 0, 0, false, true),               // 4  delay slot
            Instruction::new(Opcode::ADD, 12, 0, 2, false, true),              // 8  counter = 2 <- entry
            Instruction::new(Opcode::ADD, 8, 0, callee_pc, false, true),       // 12 t0 = callee
            Instruction::new(Opcode::Jump, 31, 8, 0, false, true),             // 16 (call): jalr ra,t0
            Instruction::new(Opcode::ADD, 0, 0, 0, false, true),               // 20 delay slot
            Instruction::new(Opcode::ADD, 12, 12, (-1i32) as u32, false, true), // 24 counter -= 1
            Instruction::new(Opcode::BNE, 12, 0, offset, false, true),         // 28 loop if counter!=0
            Instruction::new(Opcode::ADD, 0, 0, 0, false, true),               // 32 delay slot
            Instruction::new(Opcode::ADD, 0, 0, 0, false, true),               // 36 after the loop
        ];
        let link = call_pc + 8;
        (Program::new(instructions, base + 8, base), link)
    }

    /// Generates the real `JumpChip` trace for `program`, runs `edit` on every real
    /// (non-padding) row, and checks the `ReturnLink` lookup balances by hand: the same
    /// send/receive multiset check `debug_lookups` does, scoped to this one chip (the only
    /// sender and receiver of this bus). This lets a pre-mutated trace be checked directly,
    /// instead of going through the record-based `debug_lookups_with_all_chips`, which
    /// regenerates every chip's trace itself and has no seam for injecting a mutated one.
    fn h2_check(program: Program, mut edit: impl FnMut(usize, &mut JumpColumns<KoalaBear>)) -> bool {
        use std::borrow::BorrowMut;
        use zkm_pcs::air::MachineAir;

        let mut runtime = Executor::new(program, ZKMCoreOpts::default());
        runtime.run().unwrap();
        let shard = runtime.records.into_iter().next().unwrap();
        let real_rows = shard.jump_events.len();
        assert!(real_rows > 0, "test program produced no jump events");

        let mut trace = JumpChip.generate_trace(&shard, &mut Default::default()).unwrap();
        let width = NUM_JUMP_COLS;
        for i in 0..real_rows {
            let row = &mut trace.values[i * width..(i + 1) * width];
            let cols: &mut JumpColumns<KoalaBear> = row.borrow_mut();
            edit(i, cols);
        }

        let chip = Chip::<KoalaBear, JumpChip>::new(JumpChip);
        let is_return_link = |l: &&zkm_pcs::Lookup<KoalaBear>| {
            l.scope == LookupScope::Global && l.kind == LookupKind::ReturnLink
        };
        let sends: Vec<_> = chip.sends().iter().filter(is_return_link).collect();
        let receives: Vec<_> = chip.receives().iter().filter(is_return_link).collect();
        let nb_sends = sends.len();
        let lookups: Vec<_> = sends.into_iter().chain(receives).collect();
        assert_eq!(lookups.len(), 2, "JumpChip must have exactly one ReturnLink send and one receive");

        let mut balance: std::collections::BTreeMap<String, KoalaBear> = Default::default();
        for i in 0..trace.height() {
            let row: Vec<KoalaBear> = trace.values[i * width..(i + 1) * width].to_vec();
            for (m, lookup) in lookups.iter().enumerate() {
                let mult: KoalaBear = lookup.multiplicity.apply::<KoalaBear, KoalaBear>(&[], &row);
                if mult == KoalaBear::ZERO {
                    continue;
                }
                let values: Vec<KoalaBear> =
                    lookup.values.iter().map(|v| v.apply::<KoalaBear, KoalaBear>(&[], &row)).collect();
                let key = format!("{values:?}");
                let entry = balance.entry(key).or_insert(KoalaBear::ZERO);
                if m < nb_sends {
                    *entry += mult;
                } else {
                    *entry -= mult;
                }
            }
        }
        balance.values().all(|v| *v == KoalaBear::ZERO)
    }

    /// (a) Attack path: a `jr $ra` return with no preceding real call anywhere in this trace --
    /// `$ra` is loaded directly, never through a real `jalr`. No `ReturnLink` send exists at
    /// all, so the lone receive this produces cannot balance regardless of what address `$ra`
    /// holds.
    #[test]
    fn h2_forged_return_to_an_uncalled_target_is_rejected() {
        setup_logger();
        let base = 0x0100_0000;
        let instructions = vec![
            Instruction::new(Opcode::ADD, 31, 0, base + 12, false, true), // 0  $ra = base+12
            Instruction::new(Opcode::Jump, 0, 31, 0, false, true),        // 4  jr $ra (no call ever)
            Instruction::new(Opcode::ADD, 0, 0, 0, false, true),          // 8  delay slot
            Instruction::new(Opcode::ADD, 9, 0, 1, false, true),          // 12 landing pad
            Instruction::new(Opcode::ADD, 0, 0, 0, false, true),          // 16 padding
        ];
        let program = Program::new(instructions, base, base);
        let ok = h2_check(program, |_i, _cols| {});
        assert!(!ok, "a return with no real call anywhere in the trace must be rejected");
    }

    /// (b) Honest proof: two real, correctly nested call/return pairs through the same call
    /// site, untouched. Must verify -- this is the non-vacuity check: if this fails, the new
    /// bus rejects legitimate programs too.
    #[test]
    fn h2_honest_two_calls_verifies() {
        setup_logger();
        let (program, _link) = h2_loop_two_calls_program();
        let ok = h2_check(program, |_i, _cols| {});
        assert!(ok, "two honest, correctly nested call/return pairs must verify");
    }

    /// (c) The degradation case, checked for real rather than left as an argument: forge the
    /// first return's `ra_push_clk` witness to claim the SECOND real call's slot (a slot that,
    /// chronologically, does not even exist yet at this row -- the second call has not
    /// executed when the first return does), while that call's own honest return still exists
    /// and also claims it. Two receives contending for one send with that exact key -- the
    /// multiset balance must fail, even though the forged row's `target` is a real, valid link
    /// value (just the wrong one for this return).
    #[test]
    fn h2_forged_return_stealing_another_calls_slot_is_rejected() {
        setup_logger();
        let (program, link) = h2_loop_two_calls_program();
        // Both real calls share `link` (the same static call site, looped). Find their two
        // distinct real clk values from an untouched run.
        let mut runtime = Executor::new(program.clone(), ZKMCoreOpts::default());
        runtime.run().unwrap();
        let mut call_clks: Vec<u32> = runtime.records[0]
            .jump_events
            .iter()
            .filter(|ev| runtime.records[0].program.fetch(ev.pc).op_a == 31 && ev.a == link)
            .map(|ev| ev.clk)
            .collect();
        call_clks.sort_unstable();
        assert_eq!(call_clks.len(), 2, "the loop must produce exactly two real calls to this site");
        let (clk_first, clk_second) = (call_clks[0], call_clks[1]);
        // Honest pairing (from trace.rs's LIFO stack, which never holds more than one pending
        // call at a time in this program -- call-then-immediately-return, looped, not nested):
        // the first return claims the first call's own clk. Steal the SECOND call's slot for
        // it instead -- the *correct* target (`link`) is kept, only the claimed origin
        // changes. `clk_second`'s own send then has two contenders (this forged row and the
        // second, honest return, which still honestly claims `clk_second`) while `clk_first`'s
        // send goes unconsumed -- imbalanced either way, and the claim is also "from the
        // future" relative to this row (call2 has not even executed yet when return1 runs),
        // which a plain multiset lookup argument does not otherwise encode.
        let mut seen_returns = 0usize;
        let ok = h2_check(program, |_i, cols| {
            if cols.is_return_ra == KoalaBear::ONE {
                seen_returns += 1;
                if seen_returns == 1 {
                    assert_eq!(
                        cols.ra_push_clk,
                        KoalaBear::from_u32(clk_first),
                        "sanity: the honest first return really does claim the first call"
                    );
                    cols.ra_push_clk = KoalaBear::from_u32(clk_second);
                }
            }
        });
        assert!(!ok, "stealing the other real call's slot at the SAME call site must be rejected");
    }

    /// Two call sites into one callee, so the program has two real return addresses
    /// (`base + 12` and `base + 28`), both returned to, and then a halt.
    fn h2_two_call_sites_program() -> (Program, u32, u32) {
        let base = 0x0100_0000u32;
        let callee = base + 11 * 4;
        let instructions = vec![
            Instruction::new(Opcode::ADD, 8, 0, callee, false, true),
            Instruction::new(Opcode::Jump, 31, 8, 0, false, false),
            Instruction::new(Opcode::ADD, 9, 0, 1, false, true),
            Instruction::new(Opcode::ADD, 10, 0, 2, false, true),
            Instruction::new(Opcode::ADD, 8, 0, callee, false, true),
            Instruction::new(Opcode::Jump, 31, 8, 0, false, false),
            Instruction::new(Opcode::ADD, 11, 0, 3, false, true),
            Instruction::new(Opcode::ADD, 13, 0, 9, false, true),
            Instruction::new(Opcode::ADD, 14, 0, 99, false, true),
            Instruction::new(Opcode::SYSCALL, 2, 4, 5, false, false),
            Instruction::new(Opcode::ADD, 15, 0, 1, false, true),
            Instruction::new(Opcode::Jump, 0, 31, 0, false, false),
            Instruction::new(Opcode::ADD, 12, 0, 4, false, true),
        ];
        (Program::new(instructions, base, base), base + 12, base + 28)
    }

    /// Gives a return row another target the way a prover free to choose `$ra` would: the
    /// register value, the target, its inverse and the value on the frame bus move together.
    fn h2_retarget(cols: &mut JumpColumns<KoalaBear>, target: u32) {
        use p3_field::Field;
        *cols.frame.op_b_access.value_mut() = Word::from(target);
        cols.next_next_pc = Word::from(target);
        cols.next_next_pc_inv = KoalaBear::from_u32(target).inverse();
        cols.h2.value = KoalaBear::from_u32(target);
    }

    /// A return to an address no call produced. The edited row satisfies the chip's own
    /// constraints, so it is the frame lookup that refuses it; leaving the frame value
    /// behind is refused by the row itself.
    #[test]
    fn h2_return_to_an_address_no_call_produced_is_rejected() {
        setup_logger();
        let (program, first, second) = h2_two_call_sites_program();
        assert!(h2_check(program.clone(), |_i, _cols| {}));
        let target = second + 4000;
        assert_ne!(target, first);

        let mut runtime = Executor::new(program.clone(), ZKMCoreOpts::default());
        runtime.run().unwrap();
        let trace: RowMajorMatrix<KoalaBear> =
            JumpChip.generate_trace(&runtime.records[0], &mut ExecutionRecord::default()).unwrap();
        let honest = (0..trace.height())
            .map(|i| trace.row_slice(i).unwrap().to_vec())
            .find(|row| {
                let cols: &JumpColumns<KoalaBear> = row.as_slice().borrow();
                cols.is_return_ra == KoalaBear::ONE
            })
            .unwrap();
        let holds = |row: &[KoalaBear]| {
            constraints_hold_on_row::<KoalaBear, QuinticTrinomialExtensionField<KoalaBear>, _>(
                &JumpChip,
                row,
                row,
                &[KoalaBear::ZERO; ZKM_PROOF_NUM_PV_ELTS],
            )
        };
        assert!(holds(&honest));
        let mut moved = honest.clone();
        h2_retarget(moved.as_mut_slice().borrow_mut(), target);
        assert!(holds(&moved));
        let mut stale = moved.clone();
        {
            let cols: &mut JumpColumns<KoalaBear> = stale.as_mut_slice().borrow_mut();
            cols.h2.value = KoalaBear::from_u32(first);
        }
        assert!(!holds(&stale));

        let mut returns = 0;
        assert!(!h2_check(program, |_i, cols| {
            if cols.is_return_ra == KoalaBear::ONE {
                returns += 1;
                if returns == 1 {
                    h2_retarget(cols, target);
                }
            }
        }));
    }

    /// Two returns that trade their targets. Both addresses are real return addresses of
    /// this program, so a check of set membership alone would pass it.
    #[test]
    fn h2_return_to_another_call_sites_address_is_rejected() {
        setup_logger();
        let (program, first, second) = h2_two_call_sites_program();
        let mut returns = 0;
        assert!(!h2_check(program, |_i, cols| {
            if cols.is_return_ra == KoalaBear::ONE {
                returns += 1;
                h2_retarget(cols, if returns == 1 { second } else { first });
            }
        }));
    }

    #[test]
    fn jump_without_link_balances_the_byte_bus_above_2_24() {
        setup_logger();
        let base = 0x0100_0000;
        let instructions = vec![
            Instruction::new(Opcode::ADD, 8, 0, base + 12, false, true),
            Instruction::new(Opcode::Jump, 0, 8, 0, false, true),
            Instruction::new(Opcode::ADD, 9, 0, 1, false, true),
            Instruction::new(Opcode::ADD, 10, 0, 2, false, true),
        ];
        let program = Program::new(instructions, base, base);
        let mut runtime = Executor::new(program.clone(), ZKMCoreOpts::default());
        runtime.run().unwrap();
        let machine: StarkMachine<KoalaBearPoseidon2, MipsAir<KoalaBear>> =
            MipsAir::machine(KoalaBearPoseidon2::new());
        let (pkey, _) = machine.setup(&program);
        machine.generate_dependencies(&mut runtime.records, &ZKMCoreOpts::default(), None).unwrap();
        assert!(!runtime.records[0].jump_events.is_empty());
        for shard in runtime.records {
            assert!(debug_lookups_with_all_chips::<KoalaBearPoseidon2, MipsAir<KoalaBear>>(
                &machine,
                &pkey,
                &[shard],
                vec![LookupKind::Byte],
                LookupScope::Local,
            ));
        }
    }

    /// A register jump to address 0 would end execution the way a halt does,
    /// so a jump row whose target is 0 must not satisfy the chip.
    #[test]
    fn jump_to_address_zero_is_rejected() {
        type F = KoalaBear;
        let base = 0x1000;
        let instructions = vec![
            Instruction::new(Opcode::ADD, 8, 0, base + 12, false, true),
            Instruction::new(Opcode::Jump, 0, 8, 0, false, true),
            Instruction::new(Opcode::ADD, 9, 0, 1, false, true),
            Instruction::new(Opcode::ADD, 10, 0, 2, false, true),
        ];
        let mut runtime =
            Executor::new(Program::new(instructions, base, base), ZKMCoreOpts::default());
        runtime.run().unwrap();
        let record = runtime.records.iter().find(|r| !r.jump_events.is_empty()).unwrap();
        let trace: RowMajorMatrix<F> =
            JumpChip.generate_trace(record, &mut ExecutionRecord::default()).unwrap();
        let mut row = (0..trace.height())
            .map(|i| trace.row_slice(i).unwrap().to_vec())
            .find(|row| {
                let cols: &JumpColumns<F> = row.as_slice().borrow();
                cols.is_jump == F::ONE
            })
            .unwrap();
        let holds = |row: &[F]| {
            constraints_hold_on_row::<F, QuinticTrinomialExtensionField<F>, _>(
                &JumpChip,
                row,
                row,
                &[F::ZERO; ZKM_PROOF_NUM_PV_ELTS],
            )
        };
        assert!(holds(&row));

        let cols: &mut JumpColumns<F> = row.as_mut_slice().borrow_mut();
        cols.next_next_pc = Word::from(0u32);
        *cols.frame.op_b_access.value_mut() = Word::from(0u32);
        assert!(!holds(&row));
    }
}

#[cfg(test)]
mod h2_continuity {
    use super::JumpChip;
    use crate::syscall::instructions::SyscallInstrsChip;
    use p3_field::{extension::QuinticTrinomialExtensionField, PrimeCharacteristicRing, PrimeField32};
    use std::borrow::Borrow;
    use p3_koala_bear::KoalaBear as F;
    use p3_matrix::dense::RowMajorMatrix;
    use std::collections::BTreeMap;
    use zkm_core_executor::{ExecutionRecord, Executor, Instruction, Opcode, Program};
    use zkm_pcs::{
        air::{LookupScope, MachineAir}, constraints_hold_on_row, Chip, LookupKind, ZKMCoreOpts,
    };

    // Read both directions before the machine defers its global lookups.
    // Namespace local tuples by record, global tuples by the whole execution.
    type Counts = BTreeMap<(usize, LookupKind, Vec<u32>), i64>;

    fn collect(
        trace: &RowMajorMatrix<F>,
        ops: &[zkm_pcs::Lookup<F>],
        record: usize,
        side: i64,
        counts: &mut Counts,
    ) {
        for lookup in ops {
            let scope = match lookup.kind {
                LookupKind::ReturnOrder | LookupKind::ReturnLink => {
                    assert!(lookup.scope == LookupScope::Global);
                    0
                }
                LookupKind::ReturnHalt | LookupKind::ReturnDrain => {
                    assert!(lookup.scope == LookupScope::Local);
                    record + 1
                }
                _ => continue,
            };
            for row in trace.values.chunks_exact(trace.width) {
                let n = lookup.multiplicity.apply::<F, F>(&[], row).as_canonical_u32();
                if n == 0 {
                    continue;
                }
                let tuple = lookup.values.iter()
                    .map(|v| v.apply::<F, F>(&[], row).as_canonical_u32()).collect();
                *counts.entry((scope, lookup.kind, tuple)).or_default() += side * i64::from(n);
            }
        }
    }

    #[test]
    fn h2_split_return_and_halt_with_two_live_frames() {
        let base = 0x10000;
        let nop = Instruction::new(Opcode::ADD, 0, 0, 0, false, true);
        let call = |offset: u32| Instruction::new(Opcode::Jumpi, 31, base + offset, 0, true, true);
        let program = Program::new(vec![
            call(16), nop, // Return to +8 from +16.
            call(24), nop, // Begin the two live calls.
            Instruction::new(Opcode::Jump, 0, 31, 0, false, true), nop,
            call(32), nop,
            Instruction::new(Opcode::SYSCALL, 2, 4, 5, false, false),
        ], base, base);
        let opts = ZKMCoreOpts {
            element_threshold: 1, shard_batch_size: 1, shard_size: 1024,
            ..ZKMCoreOpts::default()
        };
        let mut exec = Executor::new(program, opts);
        exec.run().unwrap();
        let records: Vec<_> = exec.records.iter().filter(|r| !r.cpu_events.is_empty()).collect();
        assert_eq!(records.len(), 5);
        assert_eq!(records[1].h2_start.top(), (1, 0));
        assert_eq!(records[4].h2_start.frames.len(), 2);
        assert!(records[4].jump_events.is_empty());
        assert_eq!(check_balances(&records), [3, 1, 1, 2]);
    }

    #[test]
    fn h2_bundled_guest_with_clock_resets() {
        let elf = std::fs::read(concat!(
            env!("CARGO_MANIFEST_DIR"), "/../../prover/elf/mipsel-zkm-zkvm-elf"
        )).unwrap();
        let mut exec = Executor::new(
            Program::from(&elf).unwrap(),
            ZKMCoreOpts { shard_size: 1024, shard_batch_size: 2, ..ZKMCoreOpts::default() },
        );
        exec.write_stdin(&500u32);
        exec.run().unwrap();
        let records: Vec<_> = exec.records.iter().filter(|r| !r.cpu_events.is_empty()).collect();
        assert!(records.len() > 1);
        assert!(records.iter().any(|r| !r.h2_start.frames.is_empty()));
        assert_eq!(check_balances(&records), [13, 11, 1, 2]);
    }

    fn check_balances(records: &[&ExecutionRecord]) -> [usize; 4] {
        type EF = QuinticTrinomialExtensionField<F>;
        let mut totals = [0; 4];
        let jump = Chip::<F, JumpChip>::new(JumpChip);
        let syscall = Chip::<F, SyscallInstrsChip>::new(SyscallInstrsChip);
        let mut counts = Counts::new();
        for (i, &r) in records.iter().enumerate() {
            assert_eq!(r.public_values.execution_shard as usize, i + 1);
            if !<JumpChip as MachineAir<F>>::included(&JumpChip, r) {
                continue;
            }
            let trace: RowMajorMatrix<F> =
                JumpChip.generate_trace(r, &mut ExecutionRecord::default()).unwrap();
            for row in trace.values.chunks_exact(trace.width) {
                assert!(constraints_hold_on_row::<F, EF, _>(&JumpChip, row, row, &[]));
                let c: &super::JumpColumns<F> = row.borrow();
                let bits = [c.is_call_ra, c.is_return_ra, c.h2.halt, c.h2.drain];
                for (n, bit) in totals.iter_mut().zip(bits) {
                    *n += (bit == F::ONE) as usize;
                }
            }
            collect(&trace, jump.sends(), i, 1, &mut counts);
            collect(&trace, jump.receives(), i, -1, &mut counts);
            if !r.syscall_events.is_empty() {
                let sys: RowMajorMatrix<F> =
                    SyscallInstrsChip.generate_trace(r, &mut ExecutionRecord::default()).unwrap();
                collect(&sys, syscall.sends(), i, 1, &mut counts);
            }
        }
        for kind in [LookupKind::ReturnOrder, LookupKind::ReturnLink,
                     LookupKind::ReturnHalt, LookupKind::ReturnDrain] {
            assert!(counts.keys().any(|k| k.1 == kind));
        }
        assert!(counts.values().all(|&n| n == 0), "{counts:?}");
        totals
    }
}
