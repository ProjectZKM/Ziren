use p3_field::PrimeField;
use std::{iter::once, mem::size_of, vec::IntoIter};
use zkm_core_executor::{Instruction, Register};
use zkm_derive::AlignedBorrow;
use zkm_pcs::Word;

pub const NUM_INSTRUCTION_COLS: usize = size_of::<InstructionCols<u8>>();

/// The column layout for instructions.
#[derive(AlignedBorrow, Clone, Copy, Default, Debug)]
#[repr(C)]
pub struct InstructionCols<T> {
    /// The opcode for this cycle.
    pub opcode: T,

    /// The first operand for this instruction.
    pub op_a: T,

    /// The second operand for this instruction.
    pub op_b: Word<T>,

    /// The third operand for this instruction.
    pub op_c: Word<T>,

    /// Flags to indicate if op_a is register 0.
    pub op_a_0: T,

    /// Whether op_b is an immediate value.
    pub imm_b: T,

    /// Whether op_c is an immediate value.
    pub imm_c: T,
}

impl<F: PrimeField> InstructionCols<F> {
    pub fn populate(&mut self, instruction: &Instruction) {
        self.opcode = instruction.opcode.as_field::<F>();
        self.op_a = F::from_u32(instruction.op_a as u32);
        self.op_b = instruction.op_b.into();
        self.op_c = instruction.op_c.into();

        self.op_a_0 = F::from_bool(instruction.op_a == Register::ZERO as u8);
        self.imm_b = F::from_bool(instruction.imm_b);
        self.imm_c = F::from_bool(instruction.imm_c);
    }
}

/// The columns of an instruction on an instruction row: [`InstructionCols`] without the opcode.
///
/// The opcode the row sends on the `Program` bus is its chip's selector expression (a linear
/// combination of boolean selector columns), so it needs no column of its own.
#[derive(AlignedBorrow, Clone, Copy, Default, Debug)]
#[repr(C)]
pub struct FrameInstructionCols<T> {
    /// The first operand for this instruction.
    pub op_a: T,

    /// The second operand for this instruction.
    pub op_b: Word<T>,

    /// The third operand for this instruction.
    pub op_c: Word<T>,

    /// Flags to indicate if op_a is register 0.
    pub op_a_0: T,

    /// Whether op_b is an immediate value.
    pub imm_b: T,

    /// Whether op_c is an immediate value.
    pub imm_c: T,
}

impl<F: PrimeField> FrameInstructionCols<F> {
    pub fn populate(&mut self, instruction: &Instruction) {
        self.op_a = F::from_u32(instruction.op_a as u32);
        self.op_b = instruction.op_b.into();
        self.op_c = instruction.op_c.into();

        self.op_a_0 = F::from_bool(instruction.op_a == Register::ZERO as u8);
        self.imm_b = F::from_bool(instruction.imm_b);
        self.imm_c = F::from_bool(instruction.imm_c);
    }
}

impl<T: Copy> FrameInstructionCols<T> {
    /// The `Program`-bus tuple of the instruction, with `opcode` in the opcode slot.
    pub fn with_opcode<E: From<T>>(&self, opcode: E) -> InstructionCols<E> {
        InstructionCols {
            opcode,
            op_a: self.op_a.into(),
            op_b: self.op_b.map(Into::into),
            op_c: self.op_c.map(Into::into),
            op_a_0: self.op_a_0.into(),
            imm_b: self.imm_b.into(),
            imm_c: self.imm_c.into(),
        }
    }
}

impl<T> IntoIterator for InstructionCols<T> {
    type Item = T;
    type IntoIter = IntoIter<T>;

    fn into_iter(self) -> Self::IntoIter {
        once(self.opcode)
            .chain(once(self.op_a))
            .chain(self.op_b)
            .chain(self.op_c)
            .chain(once(self.op_a_0))
            .chain(once(self.imm_b))
            .chain(once(self.imm_c))
            .collect::<Vec<_>>()
            .into_iter()
    }
}
