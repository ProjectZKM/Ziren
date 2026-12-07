//! `MipsTranspiler` impl for the x86_64 backend.
//!
//! The capability traits (`ComputeInstructions`, etc.) live in
//! [`super::instruction_impl`]. This file supplies the function prologue
//! and epilogue and the register spill and load sequences.

use dynasmrt::{dynasm, DynasmApi};

use super::TranspilerBackend;
use crate::instructions::MipsTranspiler;

impl MipsTranspiler for TranspilerBackend {}

impl TranspilerBackend {
    /// Emit the function prologue: push callee-saved regs, load
    /// `*mut JitContext` (passed in `rdi` per SysV ABI) into the
    /// pinned `CONTEXT` register.  Driver-called once at program
    /// start.
    pub fn emit_prologue(&mut self) {
        dynasm!(self.assembler ; .arch x64
            ; push rbx
            ; push rbp
            ; push r12
            ; push r13
            ; push r14
            ; push r15
            ; mov  Rq(super::CONTEXT), rdi
            ; mov  Rq(super::JUMP_TABLE), [Rq(super::CONTEXT) + super::JUMP_TABLE_OFFSET]
            ; mov  Rq(super::MEMORY_PTR), [Rq(super::CONTEXT) + super::MEMORY_OFFSET]
        );
    }

    /// Emit the function epilogue: pop callee-saved regs, return.
    /// Driver-called once at program end.
    pub fn emit_epilogue(&mut self) {
        dynasm!(self.assembler ; .arch x64
            ; pop r15
            ; pop r14
            ; pop r13
            ; pop r12
            ; pop rbp
            ; pop rbx
            ; ret
        );
    }

    /// Spill all 36 MIPS registers into `ctx.registers[..]`.  Driver
    /// call before the epilogue when the host needs the final state.
    pub fn emit_spill_all_registers(&mut self) {
        for i in 0u8..36 {
            let reg = crate::risc::MipsRegister::from_u8(i);
            if reg == crate::risc::MipsRegister::Zero {
                continue;
            }
            self.emit_spill_register_to_ctx(reg);
        }
    }

    /// Load all 36 MIPS registers from `ctx.registers[..]`.  Driver
    /// call after the prologue to seed the XMM register file from
    /// the host-visible context state.
    pub fn emit_load_all_registers(&mut self) {
        for i in 0u8..36 {
            let reg = crate::risc::MipsRegister::from_u8(i);
            if reg == crate::risc::MipsRegister::Zero {
                continue;
            }
            self.emit_load_register_from_ctx(reg);
        }
    }
}
