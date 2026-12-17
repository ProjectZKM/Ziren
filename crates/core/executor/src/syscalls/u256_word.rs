use crate::{
    events::{u256_word_result, MemoryWriteRecord, U256WordChipKind, U256WordEvent, U256WordOp},
    syscalls::{Syscall, SyscallCode, SyscallContext},
    ExecutionError, ExecutorMode, MipsAirId, Opcode,
};

/// The `U256_*` syscalls: 256-bit word operations on the slots at `a0` (x) and `a1` (y).
///
/// They are proved in the shard of the `syscall` instruction, so every access goes to the
/// core shard's local memory (`None` local map) and the event goes to
/// [`crate::ExecutionRecord::u256_word_events`], not to the deferred precompile events.
/// Every access is at `clk + 1`.
pub(crate) struct U256WordSyscall;

/// The bytes of one U256 word operand: eight 32-bit words.
pub const U256_WORD_OPERAND_BYTES: u32 = 32;

/// The lowest address a slot may start at: above the registers and every reserved address
/// (the program is loaded at `0x10000` and above).  The chips check it.
pub const U256_WORD_MIN_ADDR: u32 = super::PRECOMPILE_PTR_MIN;

/// The highest address a slot may start at: the slot ends at `0x7F00_0000`, below the
/// KoalaBear modulus, so no word address wraps.  The chips check it.
pub const U256_WORD_MAX_ADDR: u32 = super::PRECOMPILE_PTR_END - U256_WORD_OPERAND_BYTES;

/// The chip that proves the operations of `kind`.
#[must_use]
pub fn u256_word_air(kind: U256WordChipKind) -> MipsAirId {
    match kind {
        U256WordChipKind::Copy => MipsAirId::U256Copy,
        U256WordChipKind::Swap => MipsAirId::U256Swap,
        U256WordChipKind::RevCopy => MipsAirId::U256RevCopy,
        U256WordChipKind::Set => MipsAirId::U256Set,
        U256WordChipKind::AddSub => MipsAirId::U256AddSub,
        U256WordChipKind::Bitwise => MipsAirId::U256Bitwise,
        U256WordChipKind::Compare => MipsAirId::U256Compare,
        U256WordChipKind::Shl => MipsAirId::U256Shl,
        U256WordChipKind::Shr => MipsAirId::U256Shr,
    }
}

/// The KoalaBear modulus: the `syscall` instruction range-checks both arguments of a table
/// syscall below it.
const ARG_BOUND: u32 = 0x7F00_0001;

fn check_slot(ptr: u32) -> Result<(), ExecutionError> {
    if !ptr.is_multiple_of(4) || !(U256_WORD_MIN_ADDR..=U256_WORD_MAX_ADDR).contains(&ptr) {
        return Err(ExecutionError::InvalidMemoryAccess(Opcode::SYSCALL, ptr));
    }
    Ok(())
}

/// The checks the chips make on the arguments of a `U256_*` call: the `x` slot (and the `y`
/// slot of a call that reads one) aligned and within
/// [`U256_WORD_MIN_ADDR`]..=[`U256_WORD_MAX_ADDR`], the two slots apart, and `a1` below the
/// KoalaBear modulus.
fn check_args(
    syscall_code: SyscallCode,
    x_ptr: u32,
    arg2: u32,
) -> Result<U256WordOp, ExecutionError> {
    let op = U256WordOp::from_code(syscall_code)
        .ok_or(ExecutionError::UnsupportedSyscall(syscall_code as u32))?;
    check_slot(x_ptr)?;
    if arg2 >= ARG_BOUND {
        return Err(ExecutionError::InvalidMemoryAccess(Opcode::SYSCALL, arg2));
    }
    if op.reads_y() {
        check_slot(arg2)?;
        if x_ptr < arg2 + 32 && arg2 < x_ptr + 32 {
            return Err(ExecutionError::InvalidMemoryAccess(Opcode::SYSCALL, arg2));
        }
    }
    Ok(op)
}

impl Syscall for U256WordSyscall {
    fn execute(
        &self,
        rt: &mut SyscallContext,
        syscall_code: SyscallCode,
        arg1: u32,
        arg2: u32,
    ) -> Result<Option<u32>, ExecutionError> {
        let op = check_args(syscall_code, arg1, arg2)?;
        let x_ptr = arg1;

        let clk = rt.clk;
        rt.clk += 1;
        let ts = rt.clk;
        let shard = rt.current_shard();

        let x: [u32; 8] = core::array::from_fn(|i| rt.rt.word_traced(x_ptr + 4 * i as u32));
        let mut y = [0u32; 8];
        let mut y_records = [MemoryWriteRecord::default(); 8];
        if op.reads_y() {
            for i in 0..8 {
                let addr = arg2 + 4 * i as u32;
                if op == U256WordOp::Swap {
                    y[i] = rt.rt.word_traced(addr);
                    y_records[i] = rt.rt.mw(addr, x[i], shard, ts, None);
                } else {
                    let r = rt.rt.mr(addr, shard, ts, None);
                    y[i] = r.value;
                    y_records[i] = MemoryWriteRecord {
                        value: r.value,
                        shard: r.shard,
                        timestamp: r.timestamp,
                        prev_value: r.value,
                        prev_shard: r.prev_shard,
                        prev_timestamp: r.prev_timestamp,
                    };
                }
            }
        }

        let result = u256_word_result(op, &x, &y, arg2);
        let x_records: [MemoryWriteRecord; 8] =
            core::array::from_fn(|i| rt.rt.mw(x_ptr + 4 * i as u32, result[i], shard, ts, None));

        let executor = &mut *rt.rt;
        if !executor.unconstrained && !executor.skip_replay_bookkeeping {
            executor.split_acct.add_air(u256_word_air(op.chip()), 1);
        }
        if !executor.unconstrained && executor.executor_mode == ExecutorMode::Trace {
            executor.record.u256_word_events.push(U256WordEvent {
                shard,
                clk,
                op,
                x_ptr,
                arg2,
                x_records,
                y_records,
            });
        }
        Ok(None)
    }

    fn num_extra_cycles(&self) -> u32 {
        1
    }
}
