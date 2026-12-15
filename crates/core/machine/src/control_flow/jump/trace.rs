use std::borrow::BorrowMut;

use itertools::Itertools;
use p3_field::PrimeField32;
use p3_matrix::dense::RowMajorMatrix;
use rayon::iter::{ParallelBridge, ParallelIterator};
use zkm_core_executor::{
    events::{ByteRecord, JumpEvent},
    syscalls::SyscallCode,
    ExecutionRecord, H2Id, Opcode, Program,
};
use zkm_pcs::{air::MachineAir, PicusInfo, Word};

use crate::{
    memory::RegisterCols,
    utils::{next_multiple_of_32, zeroed_f_vec},
    CoreChipError,
};

use super::{JumpChip, JumpColumns, NUM_JUMP_COLS};

impl<F: PrimeField32> MachineAir<F> for JumpChip {
    type Record = ExecutionRecord;

    type Program = Program;

    type Error = CoreChipError;

    fn name(&self) -> String {
        "Jump".to_string()
    }

    fn picus_info(&self) -> PicusInfo {
        JumpColumns::<u8>::picus_info()
    }

    fn num_rows(&self, input: &Self::Record) -> Option<usize> {
        let nb_rows = next_multiple_of_32(
            if terminal(input).is_some() { plan(input).len() } else { input.jump_events.len() },
            None,
            <JumpChip as MachineAir<F>>::name(self).as_str(),
        );
        Some(nb_rows)
    }

    fn generate_trace(
        &self,
        input: &ExecutionRecord,
        output: &mut ExecutionRecord,
    ) -> Result<RowMajorMatrix<F>, Self::Error> {
        let chunk_size = std::cmp::max((input.jump_events.len()) / num_cpus::get(), 1);
        let steps = plan(input);
        let padded_nb_rows = next_multiple_of_32(steps.len(), None, "Jump");
        let mut values = zeroed_f_vec(padded_nb_rows * NUM_JUMP_COLS);

        let blu_events = values
            .chunks_mut(chunk_size * NUM_JUMP_COLS)
            .enumerate()
            .par_bridge()
            .map(|(i, rows)| {
                let mut blu: zkm_core_executor::events::ByteLookupMap = Default::default();
                rows.chunks_mut(NUM_JUMP_COLS).enumerate().for_each(|(j, row)| {
                    let idx = i * chunk_size + j;
                    let cols: &mut JumpColumns<F> = row.borrow_mut();

                    if idx < input.jump_events.len() {
                        let event = &input.jump_events[idx];
                        self.event_to_row(
                            event,
                            cols,
                            &mut blu,
                            &input.program,
                            input.public_values.execution_shard,
                        );
                    } else {
                        cols.frame.populate_dependency();
                    }
                    if let Some(Some(step)) = steps.get(idx) {
                        step.populate(cols, &mut blu);
                    }
                });
                blu
            })
            .collect::<Vec<_>>();

        output.add_byte_lookup_events_from_maps(blu_events.iter().collect_vec());

        Ok(RowMajorMatrix::new(values, NUM_JUMP_COLS))
    }

    fn included(&self, shard: &Self::Record) -> bool {
        !shard.jump_events.is_empty() || terminal(shard).is_some()
    }
}

impl JumpChip {
    /// Create a row from an event.
    fn event_to_row<F: PrimeField32>(
        &self,
        event: &JumpEvent,
        cols: &mut JumpColumns<F>,
        blu: &mut zkm_core_executor::events::ByteLookupMap,
        program: &zkm_core_executor::Program,
        shard: u32,
    ) {
        cols.frame.populate_from_jump(event, program, shard, blu);

        let instr = program.fetch(event.pc);
        cols.is_call_ra = F::from_bool(instr.op_a == 31);
        cols.h2.a_inv = (F::from_u8(instr.op_a) - F::from_u32(31)).try_inverse().unwrap_or(F::ZERO);
        if instr.opcode == Opcode::Jump {
            cols.h2.b_inv = (F::from_u32(instr.op_b) - F::from_u32(31))
                .try_inverse().unwrap_or(F::ZERO);
        }

        cols.pc = F::from_u32(event.pc);
        cols.is_jump = F::from_bool(matches!(event.opcode, Opcode::Jump));
        cols.is_jumpi = F::from_bool(matches!(event.opcode, Opcode::Jumpi));
        cols.is_jumpdirect = F::from_bool(matches!(event.opcode, Opcode::JumpDirect));

        let link = u32::from_le_bytes(
            cols.frame.op_a_access.value().0.map(|x| x.as_canonical_u32() as u8),
        );
        cols.op_a_range_checker.populate(blu, link);
        cols.next_pc = Word::from(event.next_pc);
        cols.next_pc_range_checker.populate(blu, event.next_pc);
        cols.next_next_pc = Word::from(event.next_next_pc);
        cols.next_next_pc_range_checker.populate(blu, event.next_next_pc);
        cols.next_next_pc_inv = F::from_u32(event.next_next_pc).inverse();
        // The register number the jump reads, not its value: `jr $ra` and `jalr` through $ra.
        cols.is_return_ra = F::from_bool(
            matches!(event.opcode, Opcode::Jump) && program.fetch(event.pc).op_b == 31,
        );
        if matches!(event.opcode, Opcode::JumpDirect) {
            crate::operations::AddOperation::<F>::default()
                .populate_carries_only(event.next_pc, event.b);
            blu.add_u8_range_checks(&event.next_pc.to_le_bytes());
            blu.add_u8_range_checks(&event.next_next_pc.to_le_bytes());
        }
    }
}

fn terminal(input: &ExecutionRecord) -> Option<H2Id> {
    input.syscall_events.iter().find_map(|ev| {
        let id = ev.a_record.prev_value & 0xffff;
        (id == SyscallCode::HALT.syscall_id() || id == SyscallCode::SYS_EXT_GROUP.syscall_id())
            .then_some((ev.shard, ev.clk))
    })
}

#[derive(Clone, Copy, Default)]
struct Step {
    halt: bool,
    drain: bool,
    time: H2Id,
    prev: H2Id,
    top: H2Id,
    after: H2Id,
    value: u32,
}

/// Walk jump events once in execution order before filling the rows in parallel.
/// An ordinary shard boundary neither pops frames nor creates any endpoint.
fn plan(input: &ExecutionRecord) -> Vec<Option<Step>> {
    let mut stack = input.h2_start.clone();
    let mut steps = Vec::with_capacity(input.jump_events.len());
    for event in input.jump_events.iter() {
        let ins = input.program.fetch(event.pc);
        let call = ins.op_a == 31;
        if !call && !(ins.opcode == Opcode::Jump && ins.op_b == 31) {
            steps.push(None);
            continue;
        }
        let time = (input.public_values.execution_shard, event.clk);
        let prev = stack.last;
        let top = stack.top();
        stack.step(&ins, time, event.a);
        steps.push(Some(Step {
            time,
            prev,
            top,
            after: stack.top(),
            value: if call { event.a } else { event.next_next_pc },
            ..Step::default()
        }));
    }
    if let Some(time) = terminal(input) {
        steps.push(Some(Step {
            halt: true,
            time,
            prev: stack.last,
            top: stack.top(),
            ..Step::default()
        }));
        while let Some((top, value)) = stack.frames.pop() {
            steps.push(Some(Step {
                drain: true,
                top,
                after: stack.top(),
                value,
                ..Step::default()
            }));
        }
    }
    steps
}

impl Step {
    fn populate<F: PrimeField32>(&self, row: &mut JumpColumns<F>, blu: &mut impl ByteRecord) {
        let h = &mut row.h2;
        h.halt = F::from_bool(self.halt);
        h.drain = F::from_bool(self.drain);
        h.top_shard = F::from_u32(self.top.0);
        row.ra_push_clk = F::from_u32(self.top.1);
        h.after_shard = F::from_u32(self.after.0);
        h.after_clk = F::from_u32(self.after.1);
        h.value = F::from_u32(self.value);
        if self.drain {
            return;
        }
        h.shard = F::from_u32(self.time.0);
        h.clk = F::from_u32(self.time.1);
        h.prev_shard = F::from_u32(self.prev.0);
        h.prev_clk = F::from_u32(self.prev.1);
        let same = self.time.0 == self.prev.0;
        let delta = if same {
            self.time.1.wrapping_sub(self.prev.1)
        } else {
            self.time.0.wrapping_sub(self.prev.0)
        };
        let gap = delta.wrapping_sub(1);
        let lo = gap as u16;
        let hi = ((gap >> 16) & crate::air::TIMESTAMP_HIGH_LIMB_MASK) as u16;
        let shard_minus_one = self.time.0.wrapping_sub(1) as u16;
        h.same = F::from_bool(same);
        h.lo = F::from_u16(lo);
        h.hi = F::from_u16(hi);
        h.shard_minus_one = F::from_u16(shard_minus_one);
        blu.add_u16_range_check(shard_minus_one);
        blu.add_u16_range_check(lo);
        blu.add_bit_range_check(hi, crate::air::TIMESTAMP_HIGH_LIMB_BITS);
    }
}
