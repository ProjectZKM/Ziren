#pragma once

#include "frame.hpp"
#include "prelude.hpp"
#include "utils.hpp"

namespace zkm_core_machine_sys::syscall_instrs {
    template<class F>
    __ZKM_HOSTDEV__ void event_to_row(
        const SyscallEvent& event,
        SyscallInstrColumns<F>& cols,
        const InstructionFfi& instruction,
        const uint32_t shard,  // unused: a syscall event carries its own shard
        const bool counted  // this row is one of `ExecutionRecord::commit_chain_rows`
    ) {
        (void)shard;
        cols.counted = F::from_bool(counted);
        // Every row is a real instruction owning its frame.
        frame::populate_from_syscall_r<F>(cols.frame, event, instruction, event.shard);

        cols.is_real = F::one();
        cols.pc = F::from_canonical_u32(event.pc);
        cols.next_pc = F::from_canonical_u32(event.next_pc);
        cols.state_recv_next_pc = F::from_canonical_u32(event.recv_next_pc);

        write_word_from_u32<F>(cols.op_a_value, event.a_record.value);
        cols.syscall_id = F::from_canonical_u32(event.syscall_id);
        F syscall_id = F::from_canonical_u32(event.a_record.prev_value & 0xffff);
        F num_cycles = cols.frame.op_a_access.prev_value._0[3];

        cols.num_extra_cycles = num_cycles;
        cols.is_halt = F::from_bool(
            syscall_id == F::from_canonical_u32(to_syscall_id(SyscallCode::HALT))
                || syscall_id == F::from_canonical_u32(to_syscall_id(SyscallCode::SYS_EXT_GROUP))
        );

        cols.is_sys_linux = F::from_bool((event.a_record.prev_value & 0x0ff00u) != 0);

        auto prev_a_bytes = u32_to_le_bytes(event.a_record.prev_value);
        // Only a precompile call range-checks its arguments, as in
        // `SyscallInstrsChip::event_to_row`: the byte lookups the check sends are
        // counted from the host rows, so a Linux call (nonzero byte 1) must not
        // set the flags.
        bool send_to_precompile = prev_a_bytes[2] == 1;
        bool is_halt_val = cols.is_halt == F::one();

        // Populate is_prev_a1_zero for bidirectional is_sys_linux constraint.
        populate_is_zero_operation(
            cols.is_prev_a1_zero,
            F::from_canonical_u8(prev_a_bytes[1])
        );

        // Populate `is_enter_unconstrained`.
        populate_is_zero_operation(
            cols.is_enter_unconstrained,
            syscall_id - F::from_canonical_u32(to_syscall_id(SyscallCode::ENTER_UNCONSTRAINED))
        );

        // Populate `is_hint_len`.
        populate_is_zero_operation(
            cols.is_hint_len,
            syscall_id - F::from_canonical_u32(to_syscall_id(SyscallCode::SYSHINTLEN))
        );

        // Populate `is_halt`.
        populate_is_zero_operation(
            cols.is_halt_check,
            syscall_id - F::from_canonical_u32(to_syscall_id(SyscallCode::HALT))
        );

        // Populate `is_exit_group`.
        populate_is_zero_operation(
            cols.is_exit_group_check,
            syscall_id - F::from_canonical_u32(to_syscall_id(SyscallCode::SYS_EXT_GROUP))
        );

        // Populate `is_commit`.
        populate_is_zero_operation(
            cols.is_commit,
            syscall_id - F::from_canonical_u32(to_syscall_id(SyscallCode::COMMIT))
        );

        // Populate `is_commit_deferred_proofs`.
        populate_is_zero_operation(
            cols.is_commit_deferred_proofs,
            syscall_id - F::from_canonical_u32(to_syscall_id(SyscallCode::COMMIT_DEFERRED_PROOFS))
        );

        // The other calls handled without a table, and whether the row is one of the ten:
        // mirrors `SyscallInstrsChip::event_to_row` (instructions/trace.rs).
        populate_is_zero_operation(
            cols.is_exit_unconstrained,
            syscall_id - F::from_canonical_u32(to_syscall_id(SyscallCode::EXIT_UNCONSTRAINED))
        );
        populate_is_zero_operation(
            cols.is_hint_read,
            syscall_id - F::from_canonical_u32(to_syscall_id(SyscallCode::SYSHINTREAD))
        );
        populate_is_zero_operation(
            cols.is_sysverify,
            syscall_id - F::from_canonical_u32(to_syscall_id(SyscallCode::SYSVERIFY))
        );
        populate_is_zero_operation(
            cols.is_write,
            syscall_id - F::from_canonical_u32(to_syscall_id(SyscallCode::WRITE))
        );
        populate_is_zero_operation(
            cols.is_verify_zkm_proof,
            syscall_id - F::from_canonical_u32(to_syscall_id(SyscallCode::VERIFY_ZKM_PROOF))
        );
        {
            const SyscallCode local_calls[] = {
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
            };
            bool known_local = false;
            for (const SyscallCode c : local_calls) {
                known_local = known_local || syscall_id == F::from_canonical_u32(to_syscall_id(c));
            }
            cols.is_known_local = known_local ? F::one() : F::zero();
        }

        // If the syscall is `COMMIT` or `COMMIT_DEFERRED_PROOFS`, set the index bitmap and
        // digest word.
        if (syscall_id == F::from_canonical_u32(to_syscall_id(SyscallCode::COMMIT))
            || syscall_id == F::from_canonical_u32(to_syscall_id(SyscallCode::COMMIT_DEFERRED_PROOFS)))
        {
            cols.index_bitmap[event.arg1] = F::one();
        }

        // Populate unified KoalaBear range check flags and columns.
        bool is_commit_deferred =
            syscall_id == F::from_canonical_u32(to_syscall_id(SyscallCode::COMMIT_DEFERRED_PROOFS));
        bool op_b_needs_check = send_to_precompile || is_halt_val;
        bool op_c_needs_check = send_to_precompile || is_commit_deferred;

        if (op_b_needs_check) {
            cols.op_b_check = F::one();
            populate_range_checker(cols.op_b_range_check, event.arg1);
        }
        if (op_c_needs_check) {
            cols.op_c_check = F::one();
            populate_range_checker(cols.op_c_range_check, event.arg2);
        }
    }
}  // namespace zkm::syscall_instrs
