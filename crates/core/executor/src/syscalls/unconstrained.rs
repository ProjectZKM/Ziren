use hashbrown::HashMap;

use crate::{state::ForkState, ExecutionError, ExecutorMode};

use super::{Syscall, SyscallCode, SyscallContext};

pub(crate) struct EnterUnconstrainedSyscall;

impl Syscall for EnterUnconstrainedSyscall {
    fn execute(
        &self,
        ctx: &mut SyscallContext,
        _: SyscallCode,
        _: u32,
        _: u32,
    ) -> Result<Option<u32>, ExecutionError> {
        if ctx.rt.unconstrained {
            panic!("Unconstrained block is already active.");
        }
        ctx.rt.unconstrained = true;
        ctx.rt.unconstrained_state = ForkState {
            global_clk: ctx.rt.state.global_clk,
            clk: ctx.rt.state.clk,
            pc: ctx.rt.state.pc,
            next_pc: ctx.rt.state.next_pc,
            memory_diff: HashMap::default(),
            record: std::mem::take(&mut ctx.rt.record),
            op_record: std::mem::take(&mut ctx.rt.memory_accesses),
            executor_mode: ctx.rt.executor_mode,
        };
        ctx.rt.executor_mode = ExecutorMode::Simple;
        if let Some(flat) = ctx.rt.flat_mem.as_deref_mut() {
            flat.enter_unconstrained();
        }
        Ok(Some(1))
    }
}

pub(crate) struct ExitUnconstrainedSyscall;

impl Syscall for ExitUnconstrainedSyscall {
    fn execute(
        &self,
        ctx: &mut SyscallContext,
        _: SyscallCode,
        _: u32,
        _: u32,
    ) -> Result<Option<u32>, ExecutionError> {
        // Outside a block the call does nothing and, as its proof requires, keeps `$v0`.
        if !ctx.rt.unconstrained {
            return Ok(None);
        }
        ctx.rt.state.global_clk = ctx.rt.unconstrained_state.global_clk;
        ctx.rt.state.clk = ctx.rt.unconstrained_state.clk;
        ctx.rt.state.pc = ctx.rt.unconstrained_state.pc;
        ctx.next_pc = ctx.rt.unconstrained_state.next_pc;
        for (addr, value) in ctx.rt.unconstrained_state.memory_diff.drain() {
            match value {
                Some(value) => {
                    ctx.rt.state.memory.insert(addr, value);
                }
                None => {
                    ctx.rt.state.memory.remove(addr);
                }
            }
        }
        ctx.rt.record = std::mem::take(&mut ctx.rt.unconstrained_state.record);
        ctx.rt.memory_accesses = std::mem::take(&mut ctx.rt.unconstrained_state.op_record);
        ctx.rt.executor_mode = ctx.rt.unconstrained_state.executor_mode;
        ctx.rt.unconstrained = false;
        if let Some(flat) = ctx.rt.flat_mem.as_deref_mut() {
            flat.exit_unconstrained();
        }
        ctx.rt.unconstrained_state = ForkState::default();
        Ok(Some(0))
    }
}
