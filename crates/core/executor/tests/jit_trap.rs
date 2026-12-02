//! A `teq` trap is reported the same way by both engines. The interpreter returns
//! `ExceptionOrTrap`; the JIT path of `run_fast` used to turn its trap exit into a clean
//! end of execution (`Ok`, the program not exited, no public values), so a guest that
//! trapped looked like a successful execution to `execute()`.
use zkm_core_executor::{ExecutionError, Executor, Instruction, Opcode, Program, Register};
use zkm_pcs::ZKMCoreOpts;

/// `t0 = 7; teq t0, t0` (what Go's `UNDEF` is: `teq $0, $0`), then instructions that must
/// never run (padding to the size the JIT takes a program at, as the parity tests do).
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
fn a_teq_trap_is_an_error_on_the_jit_path_as_on_the_interpreter() {
    std::env::remove_var("ZIREN_DISABLE_JIT"); // the JIT, where it exists (x86_64 linux)
    let mut jit = Executor::new(trapping_program(), ZKMCoreOpts::default());
    let err = jit.run_fast().unwrap_err();
    assert!(matches!(err, ExecutionError::ExceptionOrTrap()), "jit path: {err:?}");

    std::env::set_var("ZIREN_DISABLE_JIT", "1");
    let mut interp = Executor::new(trapping_program(), ZKMCoreOpts::default());
    let err = interp.run_fast().unwrap_err();
    assert!(matches!(err, ExecutionError::ExceptionOrTrap()), "interpreter: {err:?}");
    std::env::remove_var("ZIREN_DISABLE_JIT");
}

/// A syscall code no handler serves.
const UNKNOWN_SYSCALL: u32 = 0x0101_00EE;

/// `v0 = UNKNOWN_SYSCALL; syscall`, then padding to the size the JIT takes a program at.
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

/// A syscall with no handler is `UnsupportedSyscall` on both engines. The JIT path used to
/// take it for a normal halt and return `Ok`.
#[test]
fn an_unknown_syscall_is_an_error_on_the_jit_path_as_on_the_interpreter() {
    // interpreter
    std::env::set_var("ZIREN_DISABLE_JIT", "1");
    let mut interp = Executor::new(unknown_syscall_program(), ZKMCoreOpts::default());
    let res = interp.run_fast();
    assert!(
        matches!(res, Err(ExecutionError::UnsupportedSyscall(UNKNOWN_SYSCALL))),
        "interpreter: {res:?}"
    );

    // JIT
    std::env::remove_var("ZIREN_DISABLE_JIT");
    let mut jit = Executor::new(unknown_syscall_program(), ZKMCoreOpts::default());
    let res = jit.run_fast();
    assert!(
        matches!(res, Err(ExecutionError::UnsupportedSyscall(UNKNOWN_SYSCALL))),
        "jit path: {res:?}"
    );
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

/// `exit_group(exit_code)`, then `halt(7)` that must never run, then padding to the size
/// the JIT takes a program at.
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

/// `exit_group` ends the program on both engines, as `HALT` does: exit code 0 is a clean
/// end, any other is `HaltWithNonZeroExitCode`. The JIT path used to run on past it.
#[test]
fn exit_group_halts_on_the_jit_path_as_on_the_interpreter() {
    for (exit_code, expected) in [(0, Ok(())), (3, Err(3))] {
        for disable_jit in [true, false] {
            if disable_jit {
                std::env::set_var("ZIREN_DISABLE_JIT", "1");
            } else {
                std::env::remove_var("ZIREN_DISABLE_JIT");
            }
            let engine = if disable_jit { "interpreter" } else { "jit path" };
            let mut runtime = Executor::new(exit_group_program(exit_code), ZKMCoreOpts::default());
            let res = runtime.run_fast();
            match expected {
                Ok(()) => assert!(res.is_ok(), "{engine}, exit_group({exit_code}): {res:?}"),
                Err(code) => assert!(
                    matches!(res, Err(ExecutionError::HaltWithNonZeroExitCode(c)) if c == code),
                    "{engine}, exit_group({exit_code}): {res:?}"
                ),
            }
        }
    }
    std::env::remove_var("ZIREN_DISABLE_JIT");
}

/// `ENTER_UNCONSTRAINED`.
const SYS_ENTER_UNCONSTRAINED: u32 = 3;
/// `EXIT_UNCONSTRAINED`.
const SYS_EXIT_UNCONSTRAINED: u32 = 4;

/// `enter_unconstrained; halt(0); exit_unconstrained; halt(0)`, then padding to the size
/// the JIT takes a program at. The first `halt` is inside the unconstrained block.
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
/// other syscall is `InvalidSyscallUsage` on both engines. The JIT path used to run it.
#[test]
fn a_syscall_in_an_unconstrained_block_is_an_error_on_the_jit_path_as_on_the_interpreter() {
    for disable_jit in [true, false] {
        if disable_jit {
            std::env::set_var("ZIREN_DISABLE_JIT", "1");
        } else {
            std::env::remove_var("ZIREN_DISABLE_JIT");
        }
        let engine = if disable_jit { "interpreter" } else { "jit path" };
        let mut runtime = Executor::new(syscall_in_unconstrained_program(), ZKMCoreOpts::default());
        let res = runtime.run_fast();
        assert!(
            matches!(res, Err(ExecutionError::InvalidSyscallUsage(c)) if c == SYS_HALT as u64),
            "{engine}: {res:?}"
        );
    }
    std::env::remove_var("ZIREN_DISABLE_JIT");
}
