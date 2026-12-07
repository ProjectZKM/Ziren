//! `MipsTranspiler` traits — the per-opcode lowering API.
//!
//! Each capability trait covers one MIPS instruction class.  Backends
//! (currently `backends/x86`) implement them by emitting native code
//! through `dynasm-rt`.

use crate::risc::{MipsOperand, MipsRegister};

/// Compute (ALU + shift + bit-extract + multiply/divide) instructions.
pub trait ComputeInstructions {
    /// `rd = rs + rt` (32-bit, two's complement).
    fn add(&mut self, rd: MipsRegister, rs: MipsOperand, rt: MipsOperand);

    /// `rd = rs - rt` (32-bit).
    fn sub(&mut self, rd: MipsRegister, rs: MipsOperand, rt: MipsOperand);

    /// `LO = (rs * rt)[31:0]; HI = (rs * rt)[63:32]` (signed).
    fn mult(&mut self, rs: MipsRegister, rt: MipsRegister);

    /// `LO = (rs * rt)[31:0]; HI = (rs * rt)[63:32]` (unsigned).
    fn multu(&mut self, rs: MipsRegister, rt: MipsRegister);

    /// Bitwise AND (32-bit).
    fn and(&mut self, rd: MipsRegister, rs: MipsOperand, rt: MipsOperand);

    /// Bitwise OR.
    fn or(&mut self, rd: MipsRegister, rs: MipsOperand, rt: MipsOperand);

    /// Bitwise XOR.
    fn xor(&mut self, rd: MipsRegister, rs: MipsOperand, rt: MipsOperand);

    /// Bitwise NOR.
    fn nor(&mut self, rd: MipsRegister, rs: MipsRegister, rt: MipsRegister);

    /// Logical left shift (`rd = rt << shamt`).
    fn sll(&mut self, rd: MipsRegister, rt: MipsRegister, shamt: u8);

    /// Logical right shift.
    fn srl(&mut self, rd: MipsRegister, rt: MipsRegister, shamt: u8);

    /// Arithmetic right shift (sign-preserving).
    fn sra(&mut self, rd: MipsRegister, rt: MipsRegister, shamt: u8);

    /// Variable logical left shift: `rd = rt << (rs mod 32)`.
    fn sllv(&mut self, rd: MipsRegister, rt: MipsRegister, rs: MipsRegister);
    /// Variable logical right shift: `rd = rt >> (rs mod 32)`, zero-fill.
    fn srlv(&mut self, rd: MipsRegister, rt: MipsRegister, rs: MipsRegister);
    /// Variable arithmetic right shift: `rd = rt >> (rs mod 32)`, sign-fill.
    fn srav(&mut self, rd: MipsRegister, rt: MipsRegister, rs: MipsRegister);

    /// Set on less-than, signed: `rd = [rs <_s rt]`.
    fn slt(&mut self, rd: MipsRegister, rs: MipsOperand, rt: MipsOperand);
    /// Set on less-than, unsigned: `rd = [rs <_u rt]`.
    fn sltu(&mut self, rd: MipsRegister, rs: MipsOperand, rt: MipsOperand);

    /// Count leading zeros of `rs` into `rd`.
    fn clz(&mut self, rd: MipsRegister, rs: MipsRegister);
    /// Count leading ones of `rs` into `rd`.
    fn clo(&mut self, rd: MipsRegister, rs: MipsRegister);

    /// 3-operand multiply (Ziren MUL — `rd = (rs * rt) & 0xFFFF_FFFF`).
    fn mul3(&mut self, rd: MipsRegister, rs: MipsRegister, rt: MipsRegister);

    /// Right-rotate by `shamt` bits.
    fn ror(&mut self, rd: MipsRegister, rt: MipsRegister, shamt: u8);

    /// Right-rotate by `rs[4:0]` bits (variable rotate, MIPS RORV).
    fn rorv(&mut self, rd: MipsRegister, rt: MipsRegister, rs: MipsRegister);

    /// `(HI:LO) += rs * rt` signed (MADD).
    fn madd(&mut self, rs: MipsRegister, rt: MipsRegister);
    /// `(HI:LO) += rs * rt` unsigned (MADDU).
    fn maddu(&mut self, rs: MipsRegister, rt: MipsRegister);
    /// `(HI:LO) -= rs * rt` signed (MSUB).
    fn msub(&mut self, rs: MipsRegister, rt: MipsRegister);
    /// `(HI:LO) -= rs * rt` unsigned (MSUBU).
    fn msubu(&mut self, rs: MipsRegister, rt: MipsRegister);

    /// Word-swap-bytes within halfwords (`rd = wsbh(rt)`).
    fn wsbh(&mut self, rd: MipsRegister, rt: MipsRegister);

    /// Bitfield extract: `rd = (rs >> pos) & ((1 << size) - 1)`.
    fn ext(&mut self, rd: MipsRegister, rs: MipsRegister, pos: u8, size: u8);

    /// Bitfield insert: `rd[pos+size-1:pos] = rs[size-1:0]`.
    fn ins(&mut self, rd: MipsRegister, rs: MipsRegister, pos: u8, size: u8);

    /// Sign-extend byte: `rd = sext_8(rt[7:0])`.
    fn sext_b(&mut self, rd: MipsRegister, rt: MipsRegister);
    /// Sign-extend half-word: `rd = sext_16(rt[15:0])`.
    fn sext_h(&mut self, rd: MipsRegister, rt: MipsRegister);
}

/// Branch / jump instructions.  All MIPS branches have a delay slot —
/// the instruction at `pc + 4` always executes regardless of the
/// branch outcome.  The transpiler is responsible for ordering emits
/// so the delay slot's native code is reached before `next_next_pc`
/// is consumed.
pub trait ControlFlowInstructions {
    /// Unconditional jump to `target_pc`.
    fn j(&mut self, target_pc: u32);

    /// Jump-and-link: `ra = pc + 8; pc = target_pc`.
    fn jal(&mut self, target_pc: u32);

    /// Jump register: `pc = rs`.
    fn jr(&mut self, rs: MipsRegister);

    /// Jump-and-link register: `rd = pc + 8; pc = rs`.
    fn jalr(&mut self, rd: MipsRegister, rs: MipsRegister);

    /// Branch if equal.  Taken branches set `pc = pc + 4 + (offset << 2)`;
    /// this target rule is shared by the five predicates below.
    ///
    /// `if rs == rt`.
    fn beq(&mut self, rs: MipsRegister, rt: MipsRegister, offset: i32);
    /// `if rs != rt`.
    fn bne(&mut self, rs: MipsRegister, rt: MipsRegister, offset: i32);
    /// `if rs <=_s 0`.
    fn blez(&mut self, rs: MipsRegister, offset: i32);
    /// `if rs >_s 0`.
    fn bgtz(&mut self, rs: MipsRegister, offset: i32);
    /// `if rs <_s 0`.
    fn bltz(&mut self, rs: MipsRegister, offset: i32);
    /// `if rs >=_s 0`.
    fn bgez(&mut self, rs: MipsRegister, offset: i32);

    /// Branch-and-link if `rs <_s 0`.  `ra = pc + 8` is written whether or
    /// not the branch is taken, as for `bgezal`.
    fn bltzal(&mut self, rs: MipsRegister, offset: i32);
    /// Branch-and-link if `rs >=_s 0`; `ra = pc + 8` unconditionally.
    fn bgezal(&mut self, rs: MipsRegister, offset: i32);

    /// Indirect jump via low PC bits (Ziren `Jumpi`).  `target_pc` is
    /// the absolute target the driver pre-computed.
    fn jumpi(&mut self, target_pc: u32);

    /// Direct jump (Ziren `JumpDirect`) — semantically identical to
    /// `J` in the lowering.
    fn jump_direct(&mut self, target_pc: u32);
}

/// System / trap / move-co-processor instructions.
pub trait SystemInstructions {
    /// UNIMPL trap: set a sentinel exit code. Lowered via
    /// `emit_unimpl_trap` on the x86 backend.
    fn unimpl_trap(&mut self);

    /// `rd = HI`.
    fn mfhi(&mut self, rd: MipsRegister);

    /// `rd = LO`.
    fn mflo(&mut self, rd: MipsRegister);

    /// `HI = rs`.
    fn mthi(&mut self, rs: MipsRegister);

    /// `LO = rs`.
    fn mtlo(&mut self, rs: MipsRegister);

    /// Conditional move on zero: `if rt == 0: rd = rs`.
    fn movz(&mut self, rd: MipsRegister, rs: MipsRegister, rt: MipsRegister);
    /// Conditional move on non-zero: `if rt != 0: rd = rs`.
    fn movn(&mut self, rd: MipsRegister, rs: MipsRegister, rt: MipsRegister);

    /// Move conditional on equality (Ziren `MEQ`): `if rs == rt: rd = rs1`.
    fn meq(&mut self, rd: MipsRegister, rs: MipsRegister, rt: MipsRegister);
    /// Move conditional on inequality (Ziren `MNE`).
    fn mne(&mut self, rd: MipsRegister, rs: MipsRegister, rt: MipsRegister);
}

/// The lowering API a backend implements: every per-class capability.
///
/// One concrete implementation per backend (currently `x86`). Memory
/// accesses, the division family, `TEQ` and `SYSCALL` are not part of it:
/// the producer emits those itself, with its bound checks and trap sites.
pub trait MipsTranspiler:
    ComputeInstructions + ControlFlowInstructions + SystemInstructions + Sized
{
}
