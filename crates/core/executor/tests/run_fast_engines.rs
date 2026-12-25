//! `run_fast` runs a program on the native minimal-trace producer where there is one and in
//! the interpreter elsewhere. These tests run both engines on the same program and hold the
//! producer to what the interpreter returns.
use zkm_core_executor::{syscalls::SyscallCode, Executor, Instruction, Opcode, Program, Register};
use zkm_pcs::ZKMCoreOpts;

/// What a caller of `run_fast` can observe afterwards.
#[derive(Debug, PartialEq)]
struct Outcome {
    result: String,
    exited: bool,
    global_clk: u64,
    public_values: Vec<u8>,
    registers: Vec<u32>,
    instructions: u64,
    syscalls: Vec<u64>,
    cycle_tracker: Vec<(String, u64)>,
}

fn run(program: &Program, feed: &dyn Fn(&mut Executor<'_>), interpreter: bool) -> Outcome {
    let mut rt = Executor::new(program.clone(), ZKMCoreOpts::default());
    rt.force_interpreter = interpreter;
    feed(&mut rt);
    let batches = || {
        zkm_core_executor::jit_producer::PRODUCER_BATCHES.load(std::sync::atomic::Ordering::Relaxed)
    };
    let before = batches();
    let result = format!("{:?}", rt.run_fast());
    if cfg!(all(target_arch = "x86_64", target_os = "linux")) && !interpreter {
        assert!(batches() > before, "the producer declined the program: interpreter on both sides");
    }
    let mut cycle_tracker: Vec<_> = rt.report.cycle_tracker.clone().into_iter().collect();
    cycle_tracker.sort();
    Outcome {
        result,
        exited: rt.state.exited,
        global_clk: rt.state.global_clk,
        public_values: rt.state.public_values_stream.clone(),
        registers: (0..36u8).map(|i| rt.register(Register::from(i))).collect(),
        instructions: rt.report.total_instruction_count(),
        syscalls: rt.report.syscall_counts.values().copied().collect(),
        cycle_tracker,
    }
}

fn both(program: &Program, feed: &dyn Fn(&mut Executor<'_>)) -> Outcome {
    let interpreter = run(program, feed, true);
    let producer = run(program, feed, false);
    assert_eq!(producer, interpreter);
    interpreter
}

/// Guests with ALU loops, memory traffic, precompile syscalls, hints and an unconstrained
/// block end in the same state on both engines.
#[test]
fn guests_end_in_the_interpreters_state() {
    let no_input: &dyn Fn(&mut Executor<'_>) = &|_| {};
    let elf = |elf: &[u8]| Program::from(elf).unwrap();

    let fib = both(&elf(test_artifacts::FIBONACCI_ELF), &|rt| rt.write_stdin(&1000u32));
    assert_eq!(fib.result, "Ok(())");
    assert!(!fib.public_values.is_empty());

    let input = vec![7u8; 4096];
    let digest =
        hex::decode("c9ac7b0624824f844f6c7f3d50fab9741a8914e878467e8daaedca143a34d90b").unwrap();
    let sha2 = both(&elf(test_artifacts::SHA2_RUST_ELF), &|rt| {
        rt.write_stdin(&digest);
        rt.write_stdin(&input);
    });
    assert_eq!(sha2.result, "Ok(())");
    assert_eq!(sha2.public_values, digest);

    for guest in [
        test_artifacts::SHA3_CHAIN_ELF,
        test_artifacts::KECCAK_SPONGE_ELF,
        test_artifacts::SECP256K1_MUL_ELF,
        test_artifacts::UNCONSTRAINED_ELF,
    ] {
        assert_eq!(both(&elf(guest), no_input).result, "Ok(())");
    }
}

/// A program with a zero-filled tail larger than the image table can hold reads zero from
/// the tail on both engines.
#[test]
fn a_zero_tail_reads_as_zero_on_both_engines() {
    let program = Program::from(&test_artifacts::zero_tail_elf((1 << 22) + 16)).unwrap();
    let outcome = both(&program, &|_| {});
    assert_eq!(outcome.result, "Ok(())");
    assert_eq!(outcome.registers[Register::A0 as usize], 0);
}

fn addi(rd: Register, rs: Register, imm: u32) -> Instruction {
    Instruction::new(Opcode::ADD, rd as u8, rs as u32, imm, false, true)
}

fn syscall() -> Instruction {
    Instruction::new(Opcode::SYSCALL, 0, 0, 0, false, true)
}

/// The report counts every instruction a program ran: 600 additions and the three
/// instructions of `HALT`.
#[test]
fn the_report_counts_every_instruction() {
    let mut instrs = vec![addi(Register::T1, Register::T1, 1); 600];
    instrs.extend([addi(Register::V0, Register::ZERO, 0), addi(Register::A0, Register::ZERO, 0)]);
    instrs.push(syscall());
    let outcome = both(&Program::new(instrs, 0, 0), &|_| {});
    assert!(outcome.exited);
    assert_eq!(outcome.instructions, 603);
}

/// A cycle-tracker scope around 100 additions measures them on both engines: the scope
/// opens and closes in `WRITE` syscalls, which read the clock the native code kept.
#[test]
fn a_cycle_tracker_scope_measures_the_native_instructions() {
    const START: u32 = 0x1_0000;
    const END: u32 = 0x1_0100;
    let start = b"cycle-tracker-report-start: scope\n";
    let end = b"cycle-tracker-report-end: scope\n";
    let write = |addr: u32, len: usize| {
        [
            addi(Register::V0, Register::ZERO, SyscallCode::WRITE as u32),
            addi(Register::A0, Register::ZERO, 1),
            addi(Register::A1, Register::ZERO, addr),
            addi(Register::A2, Register::ZERO, len as u32),
            syscall(),
        ]
    };
    let mut instrs = write(START, start.len()).to_vec();
    instrs.extend(std::iter::repeat_n(addi(Register::T1, Register::T1, 1), 100));
    instrs.extend(write(END, end.len()));
    instrs.extend([addi(Register::V0, Register::ZERO, 0), addi(Register::A0, Register::ZERO, 0)]);
    instrs.push(syscall());
    let mut program = Program::new(instrs, 0, 0);
    for (base, bytes) in [(START, &start[..]), (END, &end[..])] {
        for (i, chunk) in bytes.chunks(4).enumerate() {
            let mut word = [0u8; 4];
            word[..chunk.len()].copy_from_slice(chunk);
            program.image.insert(base + 4 * i as u32, u32::from_le_bytes(word));
        }
    }
    let outcome = both(&program, &|_| {});
    let scope = outcome.cycle_tracker.iter().find(|(name, _)| name == "scope");
    assert!(scope.is_some_and(|(_, cycles)| *cycles >= 100), "{:?}", outcome.cycle_tracker);
}
