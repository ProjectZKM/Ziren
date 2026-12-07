//! x86_64 backend.
//!
//! The register layout is hand-pinned by the constants below; the
//! per-opcode lowering lives in `instruction_impl`.

use std::mem::offset_of;

use crate::context::JitContext;

mod instruction_impl;
pub mod producer;
mod transpiler;

/// First scratch register (callee-saved).
pub(crate) const TEMP_A: u8 = dynasmrt::x64::Rq::RBX as u8;

/// Second scratch register (callee-saved).
pub(crate) const TEMP_B: u8 = dynasmrt::x64::Rq::RBP as u8;

/// Memory pointer (caller-saved — re-loaded after extern calls).
pub(crate) const MEMORY_PTR: u8 = dynasmrt::x64::Rq::R10 as u8;

/// JitContext pointer (callee-saved).
pub(crate) const CONTEXT: u8 = dynasmrt::x64::Rq::R12 as u8;

/// Jump table pointer (callee-saved).
pub(crate) const JUMP_TABLE: u8 = dynasmrt::x64::Rq::R13 as u8;

// The register and `JitContext`-offset maps below are DELIBERATELY COMPLETE:
// they mirror the x86 backend's ABI and the `JitContext` layout in full, so the
// assignment can be read in one place.  Several entries have no current call
// site (`TRACE_BUF`, `GLOBAL_CLK`, `CLOCK_OR_SAVED_STACK_PTR`, and the
// `PC`/`NEXT_PC`/`NEXT_NEXT_PC`/`CLK`/`GLOBAL_CLK`/`LAST_EXECUTED_PC`
// offsets).  Do NOT delete the unused ones:
// a PARTIAL offset map is a trap -- the next person adds `PC_OFFSET` back next
// to a surviving `GLOBAL_CLK_OFFSET` and cannot tell which of the rest exist.
mod _abi_map_is_complete_on_purpose {}

/// Trace buffer pointer (callee-saved).
#[allow(dead_code)]
pub(crate) const TRACE_BUF: u8 = dynasmrt::x64::Rq::R14 as u8;

/// Global clk (callee-saved).
#[allow(dead_code)]
pub(crate) const GLOBAL_CLK: u8 = dynasmrt::x64::Rq::RSI as u8;

/// Per-shard clk OR saved RSP across extern calls.
#[allow(dead_code)]
pub(crate) const CLOCK_OR_SAVED_STACK_PTR: u8 = dynasmrt::x64::Rq::R15 as u8;

/// Offset of `pc` in `JitContext`.
#[allow(dead_code)]
pub(crate) const PC_OFFSET: i32 = offset_of!(JitContext, pc) as i32;
/// Offset of `next_pc`.
#[allow(dead_code)]
pub(crate) const NEXT_PC_OFFSET: i32 = offset_of!(JitContext, next_pc) as i32;
/// Offset of `next_next_pc`.
#[allow(dead_code)]
pub(crate) const NEXT_NEXT_PC_OFFSET: i32 = offset_of!(JitContext, next_next_pc) as i32;
/// Offset of `clk`.
#[allow(dead_code)]
pub(crate) const CLK_OFFSET: i32 = offset_of!(JitContext, clk) as i32;
/// Offset of `global_clk`.
#[allow(dead_code)]
pub(crate) const GLOBAL_CLK_OFFSET: i32 = offset_of!(JitContext, global_clk) as i32;
/// Offset of `memory` pointer.
pub(crate) const MEMORY_OFFSET: i32 = offset_of!(JitContext, memory) as i32;
/// Offset of `registers` array.
pub(crate) const REGISTERS_OFFSET: i32 = offset_of!(JitContext, registers) as i32;
/// Offset of `exit_code`, the reason the function returned to the host.
pub(crate) const EXIT_CODE_OFFSET: i32 = offset_of!(JitContext, exit_code) as i32;
/// Bound for the indirect-dispatch index — see [`JitContext::jump_table_len`].
pub(crate) const JUMP_TABLE_LEN_OFFSET: i32 = offset_of!(JitContext, jump_table_len) as i32;
/// Where an out-of-range dispatch target is recorded.
pub(crate) const BAD_JUMP_TARGET_OFFSET: i32 = offset_of!(JitContext, bad_jump_target) as i32;
/// `exit_code` written when the dispatch bounds check trips.  The
/// `0x4000_0000` bit marks it as an ERROR exit rather than a halt, which
/// is what the host's `state.exited` gate already keys on.
pub const JIT_EXIT_BAD_JUMP: u32 = 0x4000_0BAD;
/// Offset of `jump_table` (an `Option<NonNull<*const u8>>` — niche-optimized
/// to a raw pointer where None == null).  The prologue loads this into
/// the `JUMP_TABLE` GPR so indirect MIPS jumps can lookup their target.
pub(crate) const JUMP_TABLE_OFFSET: i32 = offset_of!(JitContext, jump_table) as i32;
/// Offset of the delayed branch / jump target (set by branch & jump
/// instructions, rolled into [`JitContext::pending_jump_at_start`] at
/// the start of the delay-slot instruction).
pub(crate) const DELAYED_JUMP_TARGET_OFFSET: i32 =
    offset_of!(JitContext, delayed_jump_target) as i32;
/// Offset of the snapshot taken at the start of the current
/// instruction.  See [`JitContext::pending_jump_at_start`] for the
/// 1-cycle delay-slot rolling discipline.
pub(crate) const PENDING_JUMP_AT_START_OFFSET: i32 =
    offset_of!(JitContext, pending_jump_at_start) as i32;
/// Offset of the "last executed PC" tracker.
#[allow(dead_code)]
pub(crate) const LAST_EXECUTED_PC_OFFSET: i32 = offset_of!(JitContext, last_executed_pc) as i32;

// The minimal-trace producer's fields (see [`producer`]).
/// Offset of `reg_stamps`.
pub(crate) const REG_STAMPS_OFFSET: i32 = offset_of!(JitContext, reg_stamps) as i32;
/// Offset of `oracle_tail`.
pub(crate) const ORACLE_TAIL_OFFSET: i32 = offset_of!(JitContext, oracle_tail) as i32;
/// Offset of `oracle_end`.
pub(crate) const ORACLE_END_OFFSET: i32 = offset_of!(JitContext, oracle_end) as i32;
/// Offset of `clk_shard`.
pub(crate) const CLK_SHARD_OFFSET: i32 = offset_of!(JitContext, clk_shard) as i32;
/// Offset of `area_left`.
pub(crate) const AREA_LEFT_OFFSET: i32 = offset_of!(JitContext, area_left) as i32;
/// Offset of `height_left`.
pub(crate) const HEIGHT_LEFT_OFFSET: i32 = offset_of!(JitContext, height_left) as i32;
/// Offset of `touched`.
pub(crate) const TOUCHED_OFFSET: i32 = offset_of!(JitContext, touched) as i32;
/// Offset of `clk_limit`.
pub(crate) const CLK_LIMIT_OFFSET: i32 = offset_of!(JitContext, clk_limit) as i32;
/// Offset of `shard`.
pub(crate) const SHARD_OFFSET: i32 = offset_of!(JitContext, shard) as i32;
/// See [`JitContext::undo_tail`].
pub(crate) const UNDO_TAIL_OFFSET: i32 = offset_of!(JitContext, undo_tail) as i32;
/// See [`JitContext::undo_end`].
pub(crate) const UNDO_END_OFFSET: i32 = offset_of!(JitContext, undo_end) as i32;

/// Producer `exit_code`s. The `0x5000_0000` prefix keeps them apart from
/// the halt sentinels and [`JIT_EXIT_BAD_JUMP`]; none of these is an
/// error by itself -- the host decides what each means at `ctx.pc`.
///
/// The shard limit: the instruction that just completed (`ctx.pc` is its
/// successor) put the shard at one of the executor's split bounds.
pub const JIT_EXIT_SHARD_LIMIT: u32 = 0x5000_0001;
/// The oracle vector is full; `ctx.pc` is the memory instruction that
/// could not push (nothing of it executed).
pub const JIT_EXIT_ORACLE_FULL: u32 = 0x5000_0002;
/// Execution fell off the end of the program (`ctx.pc` is one past it).
pub const JIT_EXIT_FALL_OFF: u32 = 0x5000_0003;
/// The host trampoline (a syscall or a trapping instruction handed to the
/// interpreter) ended the run: the program finished, or the interpreter
/// step reached a shard limit, or it failed. The host knows which.
pub const JIT_EXIT_HOST: u32 = 0x5000_0004;

/// Where each MIPS register physically lives during JIT execution.
///
/// `Zero` reads as 0, writes are dropped.  `Gpr` is a real x86_64 GPR
/// (used for hot frequently-touched MIPS regs).  `Xmm(idx, half)`
/// packs two MIPS regs into one XMM register: `half=0` → low 64 bits,
/// `half=1` → high 64 bits.  The lower 32 bits of each half hold the
/// MIPS register value (zero-extended).
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum Location {
    /// Always-zero register (`$zero`).  No storage.
    Zero,
    /// XMM register `idx` (0..=15), half `half` (0 = low 64 bits, 1 = high).
    Xmm(u8, u8),
    /// x86_64 general-purpose register.
    Gpr(u8),
    /// Backed directly by `ctx.registers[idx]` (slow path: load/store
    /// every access).  Used for BRK / HEAP since they have no XMM
    /// slot left after RA/Hi/Lo took the last 3 — they're touched
    /// only by syscalls (sysmmap) so the per-access mov is cheap.
    Mem(u8),
}

/// Static MIPS-register → physical-location map.
///
/// `$zero` → `Zero`; `$ra` (idx 31) → R14 GPR (frequently-touched);
/// 30 remaining GPRs (1..30) pack into XMM0..XMM14 (2 per XMM = 30 slots);
/// HI (idx 32) → XMM15 lo;  LO (idx 33) → XMM15 hi.
///
/// We HAVE to keep RA out of the XMM packing — there are 33 non-zero
/// registers (1..33) but only 32 XMM half-slots (16 XMMs × 2), so one
/// register must spill to a GPR.  RA is the natural pick because it's
/// touched on every JAL/JR/RET sequence; keeping it in a GPR avoids a
/// MOVD/PINSRD on each call boundary.  Earlier versions of this table
/// erroneously packed RA into the XMM grid, which pushed LO into the
/// non-existent XMM16 slot and silently corrupted XMM0 (where AT/V0
/// live) on every DIV/DIVU/MOD/MODU.
pub(crate) const LOCATION: [Location; 36] = {
    let mut t = [Location::Zero; 36];
    let mut i: u8 = 1;
    let mut xmm: u8 = 0;
    let mut half: u8 = 0;
    while i <= 30 {
        // Pack indices 1..=30 into XMM0..XMM14 (2 per XMM).
        t[i as usize] = Location::Xmm(xmm, half);
        if half == 0 {
            half = 1;
        } else {
            half = 0;
            xmm += 1;
        }
        i += 1;
    }
    // RA at index 31 → dedicated GPR (R14, the unused TRACE_BUF slot).
    t[31] = Location::Gpr(dynasmrt::x64::Rq::R14 as u8);
    // HI / LO go in XMM15.
    t[32] = Location::Xmm(15, 0);
    t[33] = Location::Xmm(15, 1);
    // BRK / HEAP go directly through ctx.registers — no XMM slot
    // available, but they're only touched by sysmmap syscalls so
    // the per-access load/store is acceptable.
    t[34] = Location::Mem(34);
    t[35] = Location::Mem(35);
    t
};

/// The dynasm-rt assembler backend; the per-opcode methods live in
/// `instruction_impl`.
pub struct TranspilerBackend {
    /// Underlying assembler.
    pub(crate) assembler: dynasmrt::x64::Assembler,

    /// Jump table built incrementally — index = MIPS PC / 4,
    /// value = byte offset into the assembled buffer.
    pub(crate) jump_table: Vec<usize>,

    /// Shared exit label, bound just before the spill and epilogue.
    pub(crate) exit_label: Option<dynasmrt::DynamicLabel>,

    /// True after [`Self::bind_exit_label`] has executed; `finalize`
    /// binds the label if the caller did not.
    pub(crate) exit_label_bound: bool,

    /// Base MIPS PC of the program: the pc of jump table entry 0.
    pub(crate) pc_base: u32,

    /// The host function the producer's interpreter stub calls.
    pub(crate) syscall_handler: Option<crate::SyscallHandler>,
}

impl TranspilerBackend {
    /// New empty backend.
    ///
    /// # Errors
    ///
    /// Returns `Err` if dynasm fails to allocate its initial buffer.
    pub fn new() -> std::io::Result<Self> {
        let mut assembler = dynasmrt::x64::Assembler::new()?;
        let exit_label = assembler.new_dynamic_label();
        Ok(Self {
            assembler,
            jump_table: Vec::new(),
            exit_label: Some(exit_label),
            exit_label_bound: false,
            pc_base: 0,
            syscall_handler: None,
        })
    }

    /// Set the program's `pc_base`, the pc of jump table entry 0. Must be
    /// called before the first instruction is lowered.
    pub fn set_pc_base(&mut self, pc_base: u32) {
        self.pc_base = pc_base;
    }

    /// Emit an indirect jump to the JIT entry for the MIPS pc held in
    /// `ctx.pc` -- the resume dispatch of a function that is re-entered
    /// wherever its last exit left off.
    pub fn emit_dispatch_to_ctx_pc(&mut self) {
        use dynasmrt::{dynasm, DynasmApi, DynasmLabelApi};
        let pc_base = self.pc_base;
        let exit_lbl = self.exit_label.expect("exit label set in `new`");
        dynasm!(self.assembler ; .arch x64
            ; mov eax, DWORD [Rq(CONTEXT) + PC_OFFSET]
            ; sub eax, DWORD pc_base as i32
            ; shr eax, 2
            ; cmp eax, DWORD [Rq(CONTEXT) + JUMP_TABLE_LEN_OFFSET]
            ; jae >bad_entry_dispatch
            ; jmp QWORD [Rq(JUMP_TABLE) + rax * 8]
            ; bad_entry_dispatch:
            ; mov eax, DWORD [Rq(CONTEXT) + PC_OFFSET]
            ; mov DWORD [Rq(CONTEXT) + BAD_JUMP_TARGET_OFFSET], eax
            ; mov DWORD [Rq(CONTEXT) + EXIT_CODE_OFFSET], DWORD JIT_EXIT_BAD_JUMP as i32
            ; jmp =>exit_lbl
        );
    }

    /// Emit a "trap" stub for UNIMPL: write the sentinel exit code
    /// `0xDEAD_C0DE`. The producer runs UNIMPL in the interpreter and
    /// never emits this stub.
    pub fn emit_unimpl_trap(&mut self) {
        use dynasmrt::{dynasm, DynasmApi};
        dynasm!(self.assembler ; .arch x64
            ; mov DWORD [Rq(CONTEXT) + EXIT_CODE_OFFSET], DWORD 0xDEAD_C0DEu32 as i32
        );
    }

    /// Bind the shared exit label.  The driver calls this between
    /// emitting the last instruction and the spill / epilogue tail.
    /// Idempotent: callers that drive the assembler directly without
    /// invoking the driver-orchestrated wrapper can rely on
    /// [`Self::finalize`] auto-binding it.
    pub fn bind_exit_label(&mut self) {
        use dynasmrt::{dynasm, DynasmLabelApi};
        if self.exit_label_bound {
            return;
        }
        if let Some(lbl) = self.exit_label {
            dynasm!(self.assembler ; .arch x64 ; =>lbl);
            self.exit_label_bound = true;
        }
    }

    /// Emit code that loads MIPS register `reg` into x86 `dst_gpr`,
    /// always as a 32-bit zero-extended value.
    pub(crate) fn emit_register_load(&mut self, reg: crate::risc::MipsRegister, dst_gpr: u8) {
        use dynasmrt::{dynasm, DynasmApi};
        let loc = LOCATION[reg.index() as usize];
        match loc {
            Location::Zero => {
                dynasm!(self.assembler ; .arch x64 ; xor Rd(dst_gpr), Rd(dst_gpr));
            }
            Location::Gpr(g) => {
                dynasm!(self.assembler ; .arch x64 ; mov Rd(dst_gpr), Rd(g));
            }
            Location::Xmm(xmm, half) => {
                if half == 0 {
                    dynasm!(self.assembler ; .arch x64 ; movd Rd(dst_gpr), Rx(xmm));
                } else {
                    dynasm!(self.assembler ; .arch x64 ; pextrd Rd(dst_gpr), Rx(xmm), 2);
                }
            }
            Location::Mem(idx) => {
                let off = REGISTERS_OFFSET + (idx as i32) * 4;
                dynasm!(self.assembler ; .arch x64
                    ; mov Rd(dst_gpr), DWORD [Rq(CONTEXT) + off]
                );
            }
        }
    }

    /// Emit code that stores x86 `src_gpr` (low 32 bits) into MIPS
    /// register `reg`.  Writes to `$zero` are silently dropped.
    pub(crate) fn emit_register_store(&mut self, reg: crate::risc::MipsRegister, src_gpr: u8) {
        use dynasmrt::{dynasm, DynasmApi};
        let loc = LOCATION[reg.index() as usize];
        match loc {
            Location::Zero => {}
            Location::Gpr(g) => {
                dynasm!(self.assembler ; .arch x64 ; mov Rd(g), Rd(src_gpr));
            }
            Location::Xmm(xmm, half) => {
                if half == 0 {
                    dynasm!(self.assembler ; .arch x64 ; pinsrd Rx(xmm), Rd(src_gpr), 0);
                } else {
                    dynasm!(self.assembler ; .arch x64 ; pinsrd Rx(xmm), Rd(src_gpr), 2);
                }
            }
            Location::Mem(idx) => {
                let off = REGISTERS_OFFSET + (idx as i32) * 4;
                dynasm!(self.assembler ; .arch x64
                    ; mov DWORD [Rq(CONTEXT) + off], Rd(src_gpr)
                );
            }
        }
    }

    /// Emit code that loads either a register or an immediate operand
    /// into x86 `dst_gpr`.
    pub(crate) fn emit_operand_load(&mut self, op: crate::risc::MipsOperand, dst_gpr: u8) {
        use dynasmrt::{dynasm, DynasmApi};
        match op {
            crate::risc::MipsOperand::Reg(r) => self.emit_register_load(r, dst_gpr),
            crate::risc::MipsOperand::Imm(imm) => {
                dynasm!(self.assembler ; .arch x64 ; mov Rd(dst_gpr), DWORD imm as i32);
            }
        }
    }

    /// Emit code that spills MIPS register `reg` into the
    /// `ctx.registers[reg]` slot so the host can observe its value
    /// after the JIT'd function returns.  Used by tests and by the
    /// epilogue path when the host needs the final register file.
    pub(crate) fn emit_spill_register_to_ctx(&mut self, reg: crate::risc::MipsRegister) {
        use dynasmrt::{dynasm, DynasmApi};
        self.emit_register_load(reg, TEMP_A);
        let offset = REGISTERS_OFFSET + (reg.index() as i32) * 4;
        dynasm!(self.assembler ; .arch x64
            ; mov DWORD [Rq(CONTEXT) + offset], Rd(TEMP_A)
        );
    }

    /// Emit code that loads MIPS register `reg` FROM the context
    /// slot (inverse of [`Self::emit_spill_register_to_ctx`]).
    /// Used by the prologue path to restore register state from a
    /// previous run.
    pub(crate) fn emit_load_register_from_ctx(&mut self, reg: crate::risc::MipsRegister) {
        use dynasmrt::{dynasm, DynasmApi};
        let offset = REGISTERS_OFFSET + (reg.index() as i32) * 4;
        dynasm!(self.assembler ; .arch x64
            ; mov Rd(TEMP_A), DWORD [Rq(CONTEXT) + offset]
        );
        self.emit_register_store(reg, TEMP_A);
    }
}
