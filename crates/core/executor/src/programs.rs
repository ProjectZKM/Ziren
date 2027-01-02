//! MIPS ELFs used for testing.

#[allow(missing_docs)]
pub mod tests {
    use crate::{Instruction, Opcode, Program};

    use test_artifacts::{
        FIBONACCI_ELF, HEAP_ELF, HELLO_WORLD_ELF, KECCAK_SPONGE_ELF, KECCAK_WRITER_ELF,
        MAX_MEMORY_ELF, MEM_ROUTINES_ELF, PANIC_ELF, SECP256R1_ADD_ELF, SECP256R1_DOUBLE_ELF,
        SHA3_CHAIN_ELF, U256XU2048_MUL_ELF, UNCONSTRAINED_ELF,
    };

    #[must_use]
    pub fn simple_program() -> Program {
        let instructions = vec![
            Instruction::new(Opcode::ADD, 29, 0, 5, false, true),
            Instruction::new(Opcode::ADD, 30, 0, 37, false, true),
            Instruction::new(Opcode::ADD, 31, 30, 29, false, false),
        ];
        Program::new(instructions, 0, 0)
    }

    /// Get the fibonacci program.
    ///
    /// # Panics
    ///
    /// This function will panic if the program fails to load.
    #[must_use]
    pub fn fibonacci_program() -> Program {
        Program::from(FIBONACCI_ELF).unwrap()
    }

    /// Get the max_memory program.
    ///
    /// # Panics
    ///
    /// This function will panic if the program fails to load.
    #[must_use]
    pub fn max_memory_program() -> Program {
        Program::from(MAX_MEMORY_ELF).unwrap()
    }

    /// Get the program that checks the digests of `Keccak256Writer`.
    ///
    /// # Panics
    ///
    /// This function will panic if the program fails to load.
    #[must_use]
    pub fn keccak_writer_program() -> Program {
        Program::from(KECCAK_WRITER_ELF).unwrap()
    }

    /// Get the program that checks the guest memcpy and memset.
    ///
    /// # Panics
    ///
    /// This function will panic if the program fails to load.
    #[must_use]
    pub fn mem_routines_program() -> Program {
        Program::from(MEM_ROUTINES_ELF).unwrap()
    }

    /// Get the program that checks the guest's heap.
    ///
    /// # Panics
    ///
    /// This function will panic if the program fails to load.
    #[must_use]
    pub fn heap_program() -> Program {
        Program::from(HEAP_ELF).unwrap()
    }

    /// Get the hello world program.
    ///
    /// # Panics
    ///
    /// This function will panic if the program fails to load.
    #[must_use]
    pub fn hello_world_program() -> Program {
        Program::from(HELLO_WORLD_ELF).unwrap()
    }

    /// Get the sha3-chain program.
    ///
    /// # Panics
    ///
    /// This function will panic if the program fails to load.
    #[must_use]
    pub fn sha3_chain_program() -> Program {
        Program::from(SHA3_CHAIN_ELF).unwrap()
    }

    /// Get the secp256r1 add program.
    ///
    /// # Panics
    ///
    /// This function will panic if the program fails to load.
    #[must_use]
    pub fn secp256r1_add_program() -> Program {
        Program::from(SECP256R1_ADD_ELF).unwrap()
    }

    /// Get the secp256r1 double program.
    ///
    /// # Panics
    ///
    /// This function will panic if the program fails to load.
    #[must_use]
    pub fn secp256r1_double_program() -> Program {
        Program::from(SECP256R1_DOUBLE_ELF).unwrap()
    }

    /// Get the u256x2048 mul program.
    ///
    /// # Panics
    ///
    /// This function will panic if the program fails to load.
    #[must_use]
    pub fn u256xu2048_mul_program() -> Program {
        Program::from(U256XU2048_MUL_ELF).unwrap()
    }

    /// Get the SSZ withdrawals program.
    ///
    /// # Panics
    ///
    /// This function will panic if the program fails to load.
    #[must_use]
    pub fn ssz_withdrawals_program() -> Program {
        Program::from(KECCAK_SPONGE_ELF).unwrap()
    }

    /// Get the unconstrained program.
    ///
    /// # Panics
    ///
    /// This function will panic if the program fails to load.
    #[must_use]
    pub fn unconstrained_program() -> Program {
        Program::from(UNCONSTRAINED_ELF).unwrap()
    }

    /// Get the panic program.
    ///
    /// # Panics
    ///
    /// This function will panic if the program fails to load.
    #[must_use]
    pub fn panic_program() -> Program {
        Program::from(PANIC_ELF).unwrap()
    }

    #[must_use]
    #[allow(clippy::unreadable_literal)]
    pub fn simple_memory_program() -> Program {
        let instructions = vec![
            Instruction::new(Opcode::ADD, 29, 0, 0x12348765, false, true),
            Instruction::new(Opcode::SW, 29, 0, 0x27654320, false, true),
            Instruction::new(Opcode::LW, 28, 0, 0x27654320, false, true),
            Instruction::new(Opcode::LBU, 27, 0, 0x27654320, false, true),
            Instruction::new(Opcode::LBU, 26, 0, 0x27654321, false, true),
            Instruction::new(Opcode::LBU, 25, 0, 0x27654322, false, true),
            Instruction::new(Opcode::LBU, 24, 0, 0x27654323, false, true),
            Instruction::new(Opcode::LB, 23, 0, 0x27654320, false, true),
            Instruction::new(Opcode::LB, 22, 0, 0x27654321, false, true),
            Instruction::new(Opcode::LHU, 21, 0, 0x27654320, false, true),
            Instruction::new(Opcode::LHU, 20, 0, 0x27654322, false, true),
            Instruction::new(Opcode::LH, 19, 0, 0x27654320, false, true),
            Instruction::new(Opcode::LH, 18, 0, 0x27654322, false, true),
            Instruction::new(Opcode::ADD, 17, 0, 0x38276525, false, true),
            Instruction::new(Opcode::SW, 29, 0, 0x43627530, false, true),
            Instruction::new(Opcode::SB, 17, 0, 0x43627530, false, true),
            Instruction::new(Opcode::LW, 16, 0, 0x43627530, false, true),
            Instruction::new(Opcode::SB, 17, 0, 0x43627531, false, true),
            Instruction::new(Opcode::LW, 15, 0, 0x43627530, false, true),
            Instruction::new(Opcode::SB, 17, 0, 0x43627532, false, true),
            Instruction::new(Opcode::LW, 14, 0, 0x43627530, false, true),
            Instruction::new(Opcode::SB, 17, 0, 0x43627533, false, true),
            Instruction::new(Opcode::LW, 13, 0, 0x43627530, false, true),
            Instruction::new(Opcode::SW, 29, 0, 0x43627530, false, true),
            Instruction::new(Opcode::SH, 17, 0, 0x43627530, false, true),
            Instruction::new(Opcode::LW, 12, 0, 0x43627530, false, true),
            Instruction::new(Opcode::SH, 17, 0, 0x43627532, false, true),
            Instruction::new(Opcode::LW, 11, 0, 0x43627530, false, true),
        ];
        Program::new(instructions, 0, 0)
    }

    pub fn other_memory_program() -> Program {
        let instructions = vec![
            Instruction::new(Opcode::ADD, 29, 0, (1 << 20) + (1 << 15) + (1 << 6) - 1, false, true),
            Instruction::new(Opcode::ADD, 27, 0, 25, false, true),
            Instruction::new(
                Opcode::ADD,
                25,
                0,
                (1 << 28) + (1 << 12) + (1 << 18) - 1,
                false,
                true,
            ),
            Instruction::new(Opcode::ADD, 17, 0, 0x43627530, false, true),
            Instruction::new(Opcode::ADD, 22, 0, 22, false, true),
            Instruction::new(Opcode::ADD, 10, 0, 15, false, true),
            Instruction::new(Opcode::LWR, 29, 27, 1, false, true),
            Instruction::new(Opcode::LWL, 29, 27, 1, false, true),
            Instruction::new(Opcode::LL, 29, 27, 3, false, true),
            Instruction::new(Opcode::ADD, 15, 0, (1 << 20) + (1 << 15) + (1 << 6) - 1, false, true),
            Instruction::new(Opcode::SWL, 15, 22, 2, false, true),
            Instruction::new(Opcode::SWR, 15, 22, 2, false, true),
            Instruction::new(Opcode::SWL, 26, 10, 2, false, true),
            Instruction::new(Opcode::SWR, 26, 10, 2, false, true),
            Instruction::new(Opcode::LWR, 29, 27, 0, false, true),
            Instruction::new(Opcode::LWL, 29, 27, 0, false, true),
        ];
        Program::new(instructions, 0, 0)
    }

    /// The program of [`test_artifacts::zero_tail_elf`].
    ///
    /// # Panics
    ///
    /// Panics as [`test_artifacts::zero_tail_elf`] does.
    #[must_use]
    pub fn zero_tail_program(tail_words: u32) -> Program {
        Program::from(&test_artifacts::zero_tail_elf(tail_words)).unwrap()
    }

    /// The pc of the programs below, which store at `0x2000_0000`.
    const SYSCALL_PROGRAM_PC: u32 = 0x1000_0000;

    fn li(register: u8, value: u32) -> Instruction {
        Instruction::new(Opcode::ADD, register, 0, value, false, true)
    }

    fn syscall() -> Instruction {
        Instruction::new(Opcode::SYSCALL, 2, 4, 5, false, false)
    }

    /// A program that makes the call `code` with arguments `a0` and `a1` in the delay slot of
    /// a branch (`jump == false`) or a jump, over an instruction that sets `$8`, to one that
    /// sets `$9`.
    #[must_use]
    pub fn syscall_in_delay_slot_program(code: u32, a0: u32, a1: u32, jump: bool) -> Program {
        let transfer = if jump {
            // To instruction 7.
            Instruction::new(Opcode::Jumpi, 0, SYSCALL_PROGRAM_PC + 4 * 7, 0, true, true)
        } else {
            // From the delay slot, two instructions ahead.
            Instruction::new(Opcode::BEQ, 0, 0, 8, false, true)
        };
        let instructions = vec![
            li(10, 3),
            li(2, code),
            li(4, a0),
            li(5, a1),
            transfer,
            syscall(),
            li(8, 1),
            li(9, 1),
        ];
        Program::new(instructions, SYSCALL_PROGRAM_PC, SYSCALL_PROGRAM_PC)
    }

    /// A program that enters an unconstrained block in the delay slot of a taken branch. Both
    /// the block and the program after it start at the target; `$8` is set only by the
    /// instruction the branch skips, `$9` only in the block and `$11` only after it.
    #[must_use]
    pub fn unconstrained_in_delay_slot_program() -> Program {
        let instructions = vec![
            li(2, 3),
            Instruction::new(Opcode::BEQ, 0, 0, 8, false, true),
            syscall(),
            li(8, 1),
            // The target: past the block if `$v0` is zero.
            Instruction::new(Opcode::BEQ, 2, 0, 16, false, true),
            li(10, 2),
            li(9, 1),
            li(2, 4),
            syscall(),
            li(11, 1),
        ];
        Program::new(instructions, SYSCALL_PROGRAM_PC, SYSCALL_PROGRAM_PC)
    }

    /// A program that calls `EXIT_UNCONSTRAINED` outside an unconstrained block and copies
    /// the `$v0` it leaves to `$8`.
    #[must_use]
    pub fn exit_outside_unconstrained_program() -> Program {
        let instructions =
            vec![li(2, 4), syscall(), Instruction::new(Opcode::ADD, 8, 2, 0, false, true)];
        Program::new(instructions, SYSCALL_PROGRAM_PC, SYSCALL_PROGRAM_PC)
    }

    /// A program that permutes the state `[0, .., word, .., 0]` with `word` at `index`.
    #[must_use]
    pub fn poseidon2_word_program(index: u32, word: u32) -> Program {
        let state = 0x2000_0000;
        let instructions = vec![
            li(8, word),
            Instruction::new(Opcode::SW, 8, 0, state + 4 * index, false, true),
            li(2, 0x00_01_00_30),
            li(4, state),
            li(5, 0),
            syscall(),
        ];
        Program::new(instructions, SYSCALL_PROGRAM_PC, SYSCALL_PROGRAM_PC)
    }

    /// A program that writes `x` at `0x2000_0000` and `y` at `0x2000_0400`, makes the call
    /// `code` with the two pointers and loads the first eight words at `0x2000_0000` to
    /// `$16..$23`.
    #[must_use]
    pub fn two_operand_call_program(code: u32, x: &[u32], y: &[u32]) -> Program {
        let y_ptr = 0x2000_0400;
        let mut instructions = Vec::new();
        store_words(&mut instructions, y_ptr, y);
        instructions.extend(pointer_call_program(code, x, y_ptr).instructions);
        Program::new(instructions, SYSCALL_PROGRAM_PC, SYSCALL_PROGRAM_PC)
    }

    /// A program that writes `words` at `0x2000_0000`, makes the call `code` with that pointer
    /// and `a1`, and loads the first eight words there to `$16..$23`.
    #[must_use]
    pub fn pointer_call_program(code: u32, words: &[u32], a1: u32) -> Program {
        let ptr = 0x2000_0000;
        let mut instructions = Vec::new();
        store_words(&mut instructions, ptr, words);
        instructions.extend([li(2, code), li(4, ptr), li(5, a1), syscall()]);
        for i in 0..8 {
            let addr = ptr + 4 * u32::from(i);
            instructions.push(Instruction::new(Opcode::LW, 16 + i, 0, addr, false, true));
        }
        Program::new(instructions, SYSCALL_PROGRAM_PC, SYSCALL_PROGRAM_PC)
    }

    /// A program that multiplies the 256-bit number at `a` by the 2048-bit number at `b` and
    /// writes the low 2048 bits at `lo` and the high 256 bits at `hi`.
    #[must_use]
    pub fn u256x2048_mul_program((a, b, lo, hi): (u32, u32, u32, u32)) -> Program {
        let mut instructions = Vec::new();
        store_words(&mut instructions, a, &[3; 8]);
        instructions.extend([li(2, 0x01_01_00_2F), li(4, a), li(5, b), li(6, lo), li(7, hi)]);
        instructions.push(syscall());
        Program::new(instructions, SYSCALL_PROGRAM_PC, SYSCALL_PROGRAM_PC)
    }

    fn store_words(instructions: &mut Vec<Instruction>, ptr: u32, words: &[u32]) {
        for (i, word) in words.iter().enumerate() {
            instructions.push(li(8, *word));
            let addr = ptr + 4 * i as u32;
            instructions.push(Instruction::new(Opcode::SW, 8, 0, addr, false, true));
        }
    }
}
