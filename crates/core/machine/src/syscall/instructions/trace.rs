use std::borrow::BorrowMut;
use zkm_pcs::PicusInfo;

use itertools::Itertools;
use p3_field::PrimeField32;
use p3_matrix::dense::RowMajorMatrix;
use rayon::iter::{ParallelBridge, ParallelIterator};
use zkm_core_executor::{
    events::{ByteRecord, SyscallEvent},
    syscalls::SyscallCode,
    ExecutionRecord, Program,
};
use zkm_pcs::air::MachineAir;

use crate::{
    utils::{next_multiple_of_32, zeroed_f_vec},
    CoreChipError,
};

use super::{
    columns::{SyscallInstrColumns, NUM_SYSCALL_INSTR_COLS},
    SyscallInstrsChip,
};

impl<F: PrimeField32> MachineAir<F> for SyscallInstrsChip {
    type Record = ExecutionRecord;

    type Program = Program;

    type Error = CoreChipError;

    fn name(&self) -> String {
        "SyscallInstrs".to_string()
    }

    fn picus_info(&self) -> PicusInfo {
        SyscallInstrColumns::<u8>::picus_info()
    }

    fn num_rows(&self, input: &Self::Record) -> Option<usize> {
        let nb_rows = next_multiple_of_32(
            input.syscall_events.len(),
            None,
            <SyscallInstrsChip as MachineAir<F>>::name(self).as_str(),
        );
        Some(nb_rows)
    }

    fn generate_trace(
        &self,
        input: &ExecutionRecord,
        output: &mut ExecutionRecord,
    ) -> Result<RowMajorMatrix<F>, Self::Error> {
        let chunk_size = std::cmp::max((input.syscall_events.len()) / num_cpus::get(), 1);
        let padded_nb_rows = <SyscallInstrsChip as MachineAir<F>>::num_rows(self, input).unwrap();
        let mut values = zeroed_f_vec(padded_nb_rows * NUM_SYSCALL_INSTR_COLS);

        let blu_events = values
            .chunks_mut(chunk_size * NUM_SYSCALL_INSTR_COLS)
            .enumerate()
            .par_bridge()
            .map(|(i, rows)| {
                let mut blu: zkm_core_executor::events::ByteLookupMap = Default::default();
                rows.chunks_mut(NUM_SYSCALL_INSTR_COLS).enumerate().for_each(|(j, row)| {
                    let idx = i * chunk_size + j;
                    let cols: &mut SyscallInstrColumns<F> = row.borrow_mut();

                    if idx < input.syscall_events.len() {
                        let event = &input.syscall_events[idx];
                        self.event_to_row(event, cols, &mut blu, &input.program);
                    }
                });
                blu
            })
            .collect::<Vec<_>>();

        output.add_byte_lookup_events_from_maps(blu_events.iter().collect_vec());

        for row in input.commit_chain_rows()?.into_iter().flatten() {
            let row = &mut values[row * NUM_SYSCALL_INSTR_COLS..][..NUM_SYSCALL_INSTR_COLS];
            let cols: &mut SyscallInstrColumns<F> = row.borrow_mut();
            cols.counted = F::ONE;
        }

        Ok(RowMajorMatrix::new(values, NUM_SYSCALL_INSTR_COLS))
    }

    fn included(&self, shard: &Self::Record) -> bool {
        !shard.syscall_events.is_empty()
    }
}

impl SyscallInstrsChip {
    fn event_to_row<F: PrimeField32>(
        &self,
        event: &SyscallEvent,
        cols: &mut SyscallInstrColumns<F>,
        blu: &mut impl ByteRecord,
        program: &zkm_core_executor::Program,
    ) {
        cols.frame.populate_from_syscall(event, program, blu);

        cols.is_real = F::ONE;
        cols.pc = F::from_u32(event.pc);
        cols.next_pc = F::from_u32(event.next_pc);
        cols.state_recv_next_pc = F::from_u32(event.recv_next_pc);

        cols.op_a_value = event.a_record.value.into();
        cols.syscall_id = F::from_u32(event.syscall_id);
        let syscall_id = F::from_u32(event.a_record.prev_value & 0xffff);
        let num_cycles = cols.frame.op_a_access.prev_value[3];

        cols.num_extra_cycles = num_cycles;
        cols.is_halt = F::from_bool(
            syscall_id == F::from_u32(SyscallCode::HALT.syscall_id())
                || syscall_id == F::from_u32(SyscallCode::SYS_EXT_GROUP.syscall_id()),
        );

        cols.is_sys_linux = F::from_bool(event.a_record.prev_value & 0x0ff00 != 0);

        let prev_a_bytes = event.a_record.prev_value.to_le_bytes();
        blu.add_u8_range_check(prev_a_bytes[2], prev_a_bytes[3]);
        let is_halt_val = cols.is_halt == F::ONE;

        cols.is_prev_a1_zero.populate_from_field_element(F::from_u8(prev_a_bytes[1]));

        cols.is_enter_unconstrained.populate_from_field_element(
            syscall_id - F::from_u32(SyscallCode::ENTER_UNCONSTRAINED.syscall_id()),
        );

        cols.is_hint_len.populate_from_field_element(
            syscall_id - F::from_u32(SyscallCode::SYSHINTLEN.syscall_id()),
        );

        cols.is_halt_check
            .populate_from_field_element(syscall_id - F::from_u32(SyscallCode::HALT.syscall_id()));

        cols.is_exit_group_check.populate_from_field_element(
            syscall_id - F::from_u32(SyscallCode::SYS_EXT_GROUP.syscall_id()),
        );

        cols.is_commit.populate_from_field_element(
            syscall_id - F::from_u32(SyscallCode::COMMIT.syscall_id()),
        );

        cols.is_commit_deferred_proofs.populate_from_field_element(
            syscall_id - F::from_u32(SyscallCode::COMMIT_DEFERRED_PROOFS.syscall_id()),
        );
        for (code, op) in [
            (SyscallCode::EXIT_UNCONSTRAINED, &mut cols.is_exit_unconstrained),
            (SyscallCode::SYSHINTREAD, &mut cols.is_hint_read),
            (SyscallCode::SYSVERIFY, &mut cols.is_sysverify),
            (SyscallCode::WRITE, &mut cols.is_write),
            (SyscallCode::VERIFY_ZKM_PROOF, &mut cols.is_verify_zkm_proof),
        ] {
            op.populate_from_field_element(syscall_id - F::from_u32(code.syscall_id()));
        }
        let local_calls = [
            SyscallCode::HALT,
            SyscallCode::WRITE,
            SyscallCode::ENTER_UNCONSTRAINED,
            SyscallCode::EXIT_UNCONSTRAINED,
            SyscallCode::SYSHINTLEN,
            SyscallCode::SYSHINTREAD,
            SyscallCode::SYSVERIFY,
            SyscallCode::COMMIT,
            SyscallCode::COMMIT_DEFERRED_PROOFS,
            SyscallCode::VERIFY_ZKM_PROOF,
        ];
        cols.is_known_local =
            F::from_bool(local_calls.iter().any(|c| syscall_id == F::from_u32(c.syscall_id())));

        if syscall_id == F::from_u32(SyscallCode::COMMIT.syscall_id())
            || syscall_id == F::from_u32(SyscallCode::COMMIT_DEFERRED_PROOFS.syscall_id())
        {
            let digest_idx = cols.frame.op_b_val().to_u32() as usize;
            cols.index_bitmap[digest_idx] = F::ONE;
        }

        let is_commit_deferred =
            syscall_id == F::from_u32(SyscallCode::COMMIT_DEFERRED_PROOFS.syscall_id());
        let send_to_precompile = prev_a_bytes[2] == 1;
        let op_b_needs_check = send_to_precompile || is_halt_val;
        let op_c_needs_check = send_to_precompile || is_commit_deferred;

        if op_b_needs_check {
            cols.op_b_check = F::ONE;
            cols.op_b_range_check.populate(blu, event.arg1);
        }
        if op_c_needs_check {
            cols.op_c_check = F::ONE;
            cols.op_c_range_check.populate(blu, event.arg2);
        }
    }
}
