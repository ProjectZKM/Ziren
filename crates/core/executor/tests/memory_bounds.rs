//! A guest address above `MAX_MEMORY` is an execution error, not a host panic; `MAX_MEMORY`
//! itself is ordinary memory, as the memory AIR accepts it.
use zkm_core_executor::{
    ExecutionError, Executor, Instruction, Opcode, Program, Register, MAX_MEMORY,
};
use zkm_pcs::ZKMCoreOpts;

fn addi(rd: Register, rs: Register, imm: u32) -> Instruction {
    Instruction::new(Opcode::ADD, rd as u8, rs as u32, imm, false, true)
}

/// `t0 = addr; op t1, 0(t0); halt(0)`.
fn access(op: Opcode, addr: u32) -> Program {
    Program::new(
        vec![
            addi(Register::T0, Register::ZERO, addr),
            Instruction::new(op, Register::T1 as u8, Register::T0 as u32, 0, false, true),
            addi(Register::V0, Register::ZERO, 0),
            addi(Register::A0, Register::ZERO, 0),
            Instruction::new(Opcode::SYSCALL, 0, 0, 0, false, true),
        ],
        0,
        0,
    )
}

/// A load or a store above `MAX_MEMORY` is `MemoryOutOfBoundsAccess`, for the other bytes of
/// the word at the bound, one word past it and far outside the memory tables, on the engine
/// `run_fast` picks and in the interpreter; addresses at and below the bound are accessible.
#[test]
fn an_access_beyond_max_memory_is_an_error() {
    let max = MAX_MEMORY as u32;
    for op in [Opcode::LW, Opcode::LB, Opcode::LWL, Opcode::SW, Opcode::SB, Opcode::SWR] {
        for (addr, in_range) in [
            (max - 4, true),
            (max, true),
            (max + 1, false),
            (max + 3, false),
            (max + 4, false),
            (max + 0x10_0000, false),
            (0x9000_0000, false),
            (0xFFFF_FFFC, false),
        ] {
            for interpreter in [false, true] {
                let mut runtime = Executor::new(access(op, addr), ZKMCoreOpts::default());
                runtime.force_interpreter = interpreter;
                let res = runtime.run_fast();
                if in_range {
                    assert!(res.is_ok(), "{op:?} at {addr:#x}, interpreter {interpreter}: {res:?}");
                } else {
                    assert!(
                        matches!(res, Err(ExecutionError::MemoryOutOfBoundsAccess(a)) if a == u64::from(addr)),
                        "{op:?} at {addr:#x}, interpreter {interpreter}: {res:?}"
                    );
                }
            }
        }
    }
}

/// `t0 = MAX_MEMORY; t1 = value; sw t1, 0(t0); lw t2, 0(t0); halt(0)`.
fn store_then_load_top_word(value: u32) -> Program {
    Program::new(
        vec![
            addi(Register::T0, Register::ZERO, MAX_MEMORY as u32),
            addi(Register::T1, Register::ZERO, value),
            Instruction::new(Opcode::SW, Register::T1 as u8, Register::T0 as u32, 0, false, true),
            Instruction::new(Opcode::LW, Register::T2 as u8, Register::T0 as u32, 0, false, true),
            addi(Register::V0, Register::ZERO, 0),
            addi(Register::A0, Register::ZERO, 0),
            Instruction::new(Opcode::SYSCALL, 0, 0, 0, false, true),
        ],
        0,
        0,
    )
}

/// The word at `MAX_MEMORY` holds what is stored there, on both engines.
#[test]
fn the_word_at_max_memory_holds_a_store() {
    for interpreter in [false, true] {
        let mut runtime =
            Executor::new(store_then_load_top_word(0x1234_5678), ZKMCoreOpts::default());
        runtime.force_interpreter = interpreter;
        runtime.run_fast().unwrap();
        assert_eq!(runtime.register(Register::T2), 0x1234_5678, "interpreter {interpreter}");
    }
}
