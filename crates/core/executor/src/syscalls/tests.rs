//! Calls whose result the interpreter, the native producer, the checkpoint run and the replay
//! of its chunks must agree on, and agree on with the chips.

use std::sync::Arc;

use p3_field::PrimeField32;
use p3_koala_bear::KoalaBear;
use zkm_pcs::ZKMCoreOpts;

use super::SyscallCode;
use crate::{
    minimal_trace::MinimalTrace,
    programs::tests::{
        exit_outside_unconstrained_program, poseidon2_word_program, syscall_in_delay_slot_program,
        unconstrained_in_delay_slot_program,
    },
    tracing_vm::drive_tracing_vm_parallel,
    ExecutionError, ExecutionRecord, Executor, ExecutorMode, Program, Register,
};

/// The registers at the end of `program`, the same in every mode of execution, or the error
/// every mode gives.
fn run_in_every_mode(program: &Program) -> Result<[u32; 32], String> {
    let opts = ZKMCoreOpts::default();
    let end = |exec: &mut Executor<'_>, result: Result<(), ExecutionError>| {
        result.map_err(|err| format!("{err:?}"))?;
        Ok(std::array::from_fn(|i| exec.register(Register::from(i as u8))))
    };

    let mut traced = Executor::new(program.clone(), opts);
    let result = traced.run();
    let expected: Result<[u32; 32], String> = end(&mut traced, result);

    // No event, on the native producer where there is one, and on the interpreter.
    for force_interpreter in [false, true] {
        let mut exec = Executor::new(program.clone(), opts);
        exec.force_interpreter = force_interpreter;
        if cfg!(all(target_arch = "x86_64", target_os = "linux")) && !force_interpreter {
            exec.executor_mode = ExecutorMode::Simple;
            exec.flat_mem = Some(Box::new(crate::flat_mem::FlatMem::new().unwrap()));
            exec.minimal_trace_collector = Some(MinimalTrace::default());
            assert!(crate::jit_producer::available(&mut exec), "no native producer");
            exec.flat_mem = None;
            exec.minimal_trace_collector = None;
        }
        let result = exec.run_fast();
        assert_eq!(end(&mut exec, result), expected, "interpreter = {force_interpreter}");
    }

    // The checkpoint run and the run that emits only chunks, then the replay of the chunks.
    for minimal in [false, true] {
        let mut exec = Executor::new(program.clone(), opts);
        exec.minimal_trace_collector = Some(MinimalTrace::default());
        let mut chunks = Vec::new();
        let result = loop {
            let done = if minimal {
                exec.execute_minimal()
            } else {
                exec.execute_state(false).map(|(_, done)| done)
            };
            if matches!(done, Ok(true)) {
                exec.seal_minimal_trace_final_memory();
            }
            chunks.append(&mut exec.drain_sealed_chunks());
            match done {
                Ok(true) => break Ok(()),
                Ok(false) => {}
                Err(err) => break Err(err),
            }
        };
        assert_eq!(end(&mut exec, result), expected, "minimal = {minimal}");
        if expected.is_ok() {
            let trace = MinimalTrace { chunks, ..Default::default() };
            let replayed =
                drive_tracing_vm_parallel(Arc::new(program.clone()), opts, &trace).unwrap();
            assert_eq!(events(&replayed), events(&traced.records), "minimal = {minimal}");
        }
    }
    expected
}

/// The instruction and syscall events of a run, without the records' order.
fn events(records: &[ExecutionRecord]) -> Vec<Vec<u8>> {
    let mut events: Vec<Vec<u8>> = Vec::new();
    for record in records {
        events.extend(record.cpu_events.iter().map(|e| bincode::serialize(e).unwrap()));
        events.extend(record.syscall_events.iter().map(|e| bincode::serialize(e).unwrap()));
        events.extend(
            record.precompile_events.all_events().map(|(e, _)| bincode::serialize(e).unwrap()),
        );
    }
    events.sort();
    events
}

/// A call in a delay slot continues at the target of the branch or jump, whether or not it has
/// a table or extra cycles.
#[test]
fn a_call_in_a_delay_slot_continues_at_the_target() {
    for (code, a0, v0) in [
        (SyscallCode::SYS_GETTID, 0, 0),
        (SyscallCode::SYS_CLONE, 0, 1),
        (SyscallCode::SHA_EXTEND, 0x2000_0000, SyscallCode::SHA_EXTEND as u32),
        (SyscallCode::POSEIDON2_PERMUTE, 0x2000_0000, SyscallCode::POSEIDON2_PERMUTE as u32),
        (SyscallCode::EXIT_UNCONSTRAINED, 0, SyscallCode::EXIT_UNCONSTRAINED as u32),
    ] {
        for jump in [false, true] {
            let program = syscall_in_delay_slot_program(code as u32, a0, 0, jump);
            let registers = run_in_every_mode(&program).unwrap();
            assert_eq!(registers[2], v0, "{code}, jump = {jump}");
            assert_eq!(registers[8], 0, "{code}, jump = {jump}: the skipped instruction ran");
            assert_eq!(registers[9], 1, "{code}, jump = {jump}: the target did not run");
        }
    }
}

/// An unconstrained block entered in a delay slot starts at the target, and so does the program
/// when the block ends.
#[test]
fn an_unconstrained_block_entered_in_a_delay_slot_returns_to_the_target() {
    let registers = run_in_every_mode(&unconstrained_in_delay_slot_program()).unwrap();
    assert_eq!(registers[2], 0);
    assert_eq!(registers[8], 0, "the skipped instruction ran");
    assert_eq!(registers[9], 0, "the block's registers are kept");
    assert_eq!(registers[11], 1);
}

/// The chip receives `pc + 4` as the next pc of a halt.
#[test]
fn a_halt_in_the_delay_slot_of_a_taken_branch_is_refused() {
    for code in [SyscallCode::HALT, SyscallCode::SYS_EXT_GROUP] {
        for jump in [false, true] {
            let program = syscall_in_delay_slot_program(code as u32, 0, 0, jump);
            let pc = program.pc_base + 4 * 5;
            assert_eq!(
                run_in_every_mode(&program),
                Err(format!("{:?}", ExecutionError::HaltInDelaySlot(pc))),
                "{code}, jump = {jump}"
            );
        }

        // A branch not taken leaves `pc + 4` pending.
        let mut program = syscall_in_delay_slot_program(code as u32, 0, 0, false);
        program.instructions[4].op_a = 10;
        let registers = run_in_every_mode(&program).unwrap();
        assert_eq!((registers[8], registers[9]), (0, 0), "{code}");
    }
}

/// The chip proves every input word of the permutation below the KoalaBear modulus.
#[test]
fn a_poseidon2_input_word_above_the_modulus_is_refused() {
    let modulus = KoalaBear::ORDER_U32;
    for index in 0..16 {
        run_in_every_mode(&poseidon2_word_program(index, modulus - 1)).unwrap();
        for word in [modulus, u32::MAX] {
            let refused =
                ExecutionError::ElementNotCanonical(word.to_string(), modulus.to_string());
            assert_eq!(
                run_in_every_mode(&poseidon2_word_program(index, word)),
                Err(format!("{refused:?}")),
                "word {index} = {word}"
            );
        }
    }
}

/// `EXIT_UNCONSTRAINED` outside an unconstrained block keeps `$v0`, as the chip does.
#[test]
fn exit_unconstrained_outside_a_block_keeps_v0() {
    let registers = run_in_every_mode(&exit_outside_unconstrained_program()).unwrap();
    assert_eq!(registers[2], SyscallCode::EXIT_UNCONSTRAINED as u32);
    assert_eq!(registers[8], SyscallCode::EXIT_UNCONSTRAINED as u32);
}
