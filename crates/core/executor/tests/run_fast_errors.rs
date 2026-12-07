//! The errors `run_fast` reports for a guest that traps, calls an unknown syscall, exits
//! with a code, or makes a syscall inside an unconstrained block: the same on the native
//! producer and in the interpreter.
use zkm_core_executor::{ExecutionError, Executor, Instruction, Opcode, Program, Register};
use zkm_pcs::ZKMCoreOpts;

/// `run_fast` on the engine it picks (the native producer where there is one) and in the
/// interpreter.
fn on_both_engines(program: &Program) -> [(&'static str, Result<(), ExecutionError>); 2] {
    [("default engine", false), ("interpreter", true)].map(|(engine, interpreter)| {
        let mut runtime = Executor::new(program.clone(), ZKMCoreOpts::default());
        runtime.force_interpreter = interpreter;
        (engine, runtime.run_fast())
    })
}

/// `t0 = 7; teq t0, t0` (what Go's `UNDEF` is: `teq $0, $0`), then instructions that must
/// never run.
fn trapping_program() -> Program {
    let mut instrs = vec![
        Instruction::new(Opcode::ADD, Register::T0 as u8, 0, 7, false, true),
        Instruction::new(Opcode::TEQ, Register::T0 as u8, Register::T0 as u32, 0, false, true),
    ];
    while instrs.len() < 600 {
        instrs.push(Instruction::new(
            Opcode::ADD,
            Register::T1 as u8,
            Register::T1 as u32,
            1,
            false,
            true,
        ));
    }
    Program::new(instrs, 0, 0)
}

#[test]
fn teq_trap_is_an_error() {
    for (engine, res) in on_both_engines(&trapping_program()) {
        assert!(matches!(res, Err(ExecutionError::ExceptionOrTrap())), "{engine}: {res:?}");
    }
}

/// A syscall code no handler serves.
const UNKNOWN_SYSCALL: u32 = 0x0101_00EE;

/// `v0 = UNKNOWN_SYSCALL; syscall`, then instructions that must never run.
fn unknown_syscall_program() -> Program {
    let mut instrs = vec![
        Instruction::new(Opcode::ADD, Register::V0 as u8, 0, UNKNOWN_SYSCALL, false, true),
        Instruction::new(
            Opcode::SYSCALL,
            Register::V0 as u8,
            Register::A0 as u32,
            Register::A1 as u32,
            false,
            false,
        ),
    ];
    while instrs.len() < 600 {
        instrs.push(Instruction::new(
            Opcode::ADD,
            Register::T1 as u8,
            Register::T1 as u32,
            1,
            false,
            true,
        ));
    }
    Program::new(instrs, 0, 0)
}

/// A syscall with no handler is `UnsupportedSyscall`.
#[test]
fn unknown_syscall_is_an_error() {
    for (engine, res) in on_both_engines(&unknown_syscall_program()) {
        assert!(
            matches!(res, Err(ExecutionError::UnsupportedSyscall(UNKNOWN_SYSCALL))),
            "{engine}: {res:?}"
        );
    }
}

/// `exit_group` (Linux syscall 4246).
const SYS_EXIT_GROUP: u32 = 4246;
/// `HALT`.
const SYS_HALT: u32 = 0;

/// `syscall(v0 = code, a0 = arg)`.
fn syscall(code: u32, arg: u32) -> [Instruction; 3] {
    [
        Instruction::new(Opcode::ADD, Register::V0 as u8, 0, code, false, true),
        Instruction::new(Opcode::ADD, Register::A0 as u8, 0, arg, false, true),
        Instruction::new(
            Opcode::SYSCALL,
            Register::V0 as u8,
            Register::A0 as u32,
            Register::A1 as u32,
            false,
            false,
        ),
    ]
}

/// `exit_group(exit_code)`, then `halt(7)` that must never run, then padding.
fn exit_group_program(exit_code: u32) -> Program {
    let mut instrs = Vec::new();
    instrs.extend(syscall(SYS_EXIT_GROUP, exit_code));
    instrs.extend(syscall(SYS_HALT, 7));
    while instrs.len() < 600 {
        instrs.push(Instruction::new(
            Opcode::ADD,
            Register::T1 as u8,
            Register::T1 as u32,
            1,
            false,
            true,
        ));
    }
    Program::new(instrs, 0, 0)
}

/// `exit_group` ends the program as `HALT` does: exit code 0 is a clean end, any other is
/// `HaltWithNonZeroExitCode`.
#[test]
fn exit_group_halts() {
    for (exit_code, expected) in [(0, Ok(())), (3, Err(3))] {
        for (engine, res) in on_both_engines(&exit_group_program(exit_code)) {
            match expected {
                Ok(()) => assert!(res.is_ok(), "{engine}, exit_group({exit_code}): {res:?}"),
                Err(code) => assert!(
                    matches!(res, Err(ExecutionError::HaltWithNonZeroExitCode(c)) if c == code),
                    "{engine}, exit_group({exit_code}): {res:?}"
                ),
            }
        }
    }
}

/// `ENTER_UNCONSTRAINED`.
const SYS_ENTER_UNCONSTRAINED: u32 = 3;
/// `EXIT_UNCONSTRAINED`.
const SYS_EXIT_UNCONSTRAINED: u32 = 4;

/// `enter_unconstrained; halt(0); exit_unconstrained; halt(0)`, then padding. The first
/// `halt` is inside the unconstrained block.
fn syscall_in_unconstrained_program() -> Program {
    let mut instrs = Vec::new();
    instrs.extend(syscall(SYS_ENTER_UNCONSTRAINED, 0));
    instrs.extend(syscall(SYS_HALT, 0));
    instrs.extend(syscall(SYS_EXIT_UNCONSTRAINED, 0));
    instrs.extend(syscall(SYS_HALT, 0));
    while instrs.len() < 600 {
        instrs.push(Instruction::new(
            Opcode::ADD,
            Register::T1 as u8,
            Register::T1 as u32,
            1,
            false,
            true,
        ));
    }
    Program::new(instrs, 0, 0)
}

/// Inside an unconstrained block only `WRITE` and `EXIT_UNCONSTRAINED` are allowed: any
/// other syscall is `InvalidSyscallUsage`.
#[test]
fn syscall_in_unconstrained_block_is_an_error() {
    for (engine, res) in on_both_engines(&syscall_in_unconstrained_program()) {
        assert!(
            matches!(res, Err(ExecutionError::InvalidSyscallUsage(c)) if c == SYS_HALT as u64),
            "{engine}: {res:?}"
        );
    }
}
