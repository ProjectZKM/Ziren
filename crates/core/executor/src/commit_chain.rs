//! The rule on a program that halts: the shard that holds its `HALT` or
//! `exit_group` also holds a `COMMIT` of each of the eight words of the public
//! values digest and a `COMMIT_DEFERRED_PROOFS` of each of the eight words of
//! the deferred proofs digest.
//!
//! The commit rows are all that ties a shard's public digests to the guest, so
//! the `SyscallInstrs` chip has no satisfying trace for a shard that halts
//! without them (see `SyscallInstrsChip::eval_commit_chain`). The executor
//! keeps the run of commits and the halt in one shard: before a `COMMIT` of
//! word 0 it closes the shard if [`COMMIT_RESERVE_CYCLES`] more instructions
//! could reach a shard limit (`Executor::commit_cut_due`). It does so at every
//! `COMMIT` of word 0, so the last one starts the run: the other fifteen
//! words have to follow it, also those that were committed before.

use serde::{Deserialize, Serialize};
use thiserror::Error;
use zkm_pcs::{POSEIDON_NUM_WORDS, PV_DIGEST_NUM_WORDS};

use crate::{syscalls::SyscallCode, ExecutionRecord, Instruction, Opcode, Register};

/// The digest words a program commits before it halts: the public values
/// digest at `0..8`, the deferred proofs digest at `8..16`.
pub const COMMIT_CHAIN_LEN: usize = PV_DIGEST_NUM_WORDS + POSEIDON_NUM_WORDS;

/// The instructions a shard has room for after it took a `COMMIT` of word 0:
/// the sixteen commits, the halt, and the code between them. The Rust and Go
/// guest libraries need a few hundred.
pub const COMMIT_RESERVE_CYCLES: u32 = 1 << 12;

/// The trace cells the instructions of the reserve add at most. An `INS` adds
/// the most, 858 cells on its own chip and the ones it looks up, and a load or
/// a store at most one `MemoryLocal` row.
pub(crate) const COMMIT_RESERVE_AREA: u64 = 1024 * COMMIT_RESERVE_CYCLES as u64;

/// The rows the instructions of the reserve add to one chip at most: an `INS`
/// adds four to `ShiftRight`.
pub(crate) const COMMIT_RESERVE_ROWS: u64 = 4 * COMMIT_RESERVE_CYCLES as u64;

/// A shard halts without a commit of every digest word.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Error, Serialize, Deserialize)]
#[error(
    "the shard that halts does not commit {}: a guest must COMMIT the eight words of the public \
     values digest, word 0 first, and COMMIT_DEFERRED_PROOFS the eight words of the deferred \
     proofs digest, and then halt within {COMMIT_RESERVE_CYCLES} instructions of the first; a \
     COMMIT of word 0 again starts this over",
    missing_words(*.missing)
)]
pub struct IncompleteCommitError {
    /// Bit `i` is set if word `i` of the sixteen is not committed.
    pub missing: u16,
}

fn missing_words(missing: u16) -> String {
    let words = |range: std::ops::Range<usize>| {
        range
            .clone()
            .filter(|i| missing >> i & 1 == 1)
            .map(|i| (i - range.start).to_string())
            .collect::<Vec<_>>()
            .join(", ")
    };
    [
        (words(0..PV_DIGEST_NUM_WORDS), "the public values digest"),
        (words(PV_DIGEST_NUM_WORDS..COMMIT_CHAIN_LEN), "the deferred proofs digest"),
    ]
    .into_iter()
    .filter(|(words, _)| !words.is_empty())
    .map(|(words, digest)| format!("word(s) {words} of {digest}"))
    .collect::<Vec<_>>()
    .join(" and ")
}

/// Whether the syscall `code` ends the program.
#[must_use]
pub const fn is_halting_syscall(code: u32) -> bool {
    code == SyscallCode::HALT as u32 || code == SyscallCode::SYS_EXT_GROUP as u32
}

/// The instructions that commit the sixteen digest words in order, for a program built by hand:
/// one that halts has to run them before.
#[must_use]
pub fn commit_instructions(words: [u32; COMMIT_CHAIN_LEN]) -> Vec<Instruction> {
    let set = |r: Register, value| Instruction::new(Opcode::ADD, r as u8, 0, value, false, true);
    (0..COMMIT_CHAIN_LEN)
        .flat_map(|i| {
            let (code, index) = match i.checked_sub(PV_DIGEST_NUM_WORDS) {
                None => (SyscallCode::COMMIT, i),
                Some(index) => (SyscallCode::COMMIT_DEFERRED_PROOFS, index),
            };
            [
                set(Register::V0, code as u32),
                set(Register::A0, index as u32),
                set(Register::A1, words[i]),
                Instruction::new(Opcode::SYSCALL, 2, 4, 5, false, false),
            ]
        })
        .collect()
}

impl ExecutionRecord {
    /// The rows of the `SyscallInstrs` table that the commit chain counts: for
    /// each of the sixteen digest words, the position in `syscall_events` of
    /// its last commit. `None` if the shard does not halt, and then the table
    /// counts no row.
    ///
    /// A halt ends the program, so it is the last syscall of its shard.
    ///
    /// # Errors
    ///
    /// Returns an error if the shard halts without a commit of every word: it
    /// has no satisfying trace.
    pub fn commit_chain_rows(
        &self,
    ) -> Result<Option<[usize; COMMIT_CHAIN_LEN]>, IncompleteCommitError> {
        let Some(last) = self.syscall_events.last() else { return Ok(None) };
        if !is_halting_syscall(last.a_record.prev_value) {
            return Ok(None);
        }
        let mut rows = [0; COMMIT_CHAIN_LEN];
        let mut missing = u16::MAX;
        for (row, event) in self.syscall_events.iter().enumerate().rev() {
            let (first, len) = match event.a_record.prev_value {
                code if code == SyscallCode::COMMIT as u32 => (0, PV_DIGEST_NUM_WORDS),
                code if code == SyscallCode::COMMIT_DEFERRED_PROOFS as u32 => {
                    (PV_DIGEST_NUM_WORDS, POSEIDON_NUM_WORDS)
                }
                _ => continue,
            };
            let index = event.arg1 as usize;
            if index < len && missing >> (first + index) & 1 == 1 {
                rows[first + index] = row;
                missing &= !(1 << (first + index));
                if missing == 0 {
                    return Ok(Some(rows));
                }
            }
        }
        Err(IncompleteCommitError { missing })
    }
}

#[cfg(test)]
mod tests {
    use std::sync::Arc;

    use enum_map::Enum;
    use zkm_pcs::ZKMCoreOpts;

    use super::*;
    use crate::{
        executor::{charge_instruction, CORE_SHARD_CLK_LIMIT, CORE_SHARD_HEIGHT_THRESHOLD},
        minimal_trace::{MinimalTrace, TraceChunk},
        programs::tests::{fibonacci_program, hello_world_program, sha3_chain_program},
        tracing_vm::{trace_chunk, trace_chunk_pieces},
        Executor, MipsAirId, Program,
    };

    fn set(r: Register, value: u32) -> Instruction {
        Instruction::new(Opcode::ADD, r as u8, 0, value, false, true)
    }

    fn work(n: usize) -> impl Iterator<Item = Instruction> {
        std::iter::repeat_n(Instruction::new(Opcode::ADD, 9, 9, 1, false, true), n)
    }

    fn halt(code: SyscallCode) -> [Instruction; 3] {
        [
            set(Register::V0, code as u32),
            set(Register::A0, 0),
            Instruction::new(Opcode::SYSCALL, 2, 4, 5, false, false),
        ]
    }

    /// `before` additions, the sixteen commits with `between` additions after each, and the halt.
    fn program(before: usize, between: usize, code: SyscallCode) -> Program {
        let commits = commit_instructions(std::array::from_fn(|i| i as u32 + 1));
        let mut instructions: Vec<_> = work(before).collect();
        for commit in commits.chunks(4) {
            instructions.extend_from_slice(commit);
            instructions.extend(work(between));
        }
        instructions.extend(halt(code));
        Program::new(instructions, 0x1000, 0x1000)
    }

    /// The default options with the default area budget, whatever `ELEMENT_THRESHOLD` the
    /// environment sets.
    fn default_area() -> ZKMCoreOpts {
        ZKMCoreOpts { element_threshold: zkm_pcs::ELEMENT_THRESHOLD, ..Default::default() }
    }

    /// Shards of 2^14 cycles by the cycle budget, one to a batch of two, without the ramp.
    fn opts() -> ZKMCoreOpts {
        ZKMCoreOpts { shard_size: 1 << 14, shard_batch_size: 2, ..Default::default() }
    }

    fn executor(program: &Program, opts: ZKMCoreOpts, ramp: u32) -> Executor<'static> {
        let mut exec = Executor::new(program.clone(), opts);
        exec.ramp_shards = ramp;
        exec
    }

    /// The execution shards of a run that traces as it cuts.
    fn traced(program: &Program, opts: ZKMCoreOpts, ramp: u32) -> Vec<ExecutionRecord> {
        let mut exec = executor(program, opts, ramp);
        exec.run().unwrap();
        exec.records.into_iter().filter(|r| !r.cpu_events.is_empty()).collect()
    }

    /// The shards of a checkpoint pass, each batch traced from its checkpoint by an executor
    /// with the default ramp, as `trace_checkpoint` does.
    fn checkpointed(program: &Program, opts: ZKMCoreOpts, ramp: u32) -> Vec<ExecutionRecord> {
        let mut exec = executor(program, opts, ramp);
        let mut records = Vec::new();
        loop {
            let (state, done) = exec.execute_state(false).unwrap();
            let mut trace = Executor::recover(program.clone(), state, opts);
            let (batch, trace_done) = trace.execute_record(true).unwrap();
            assert_eq!(done, trace_done, "the trace of a batch ends where the batch does");
            records.extend(batch.into_iter().filter(|r| !r.cpu_events.is_empty()));
            if done {
                return records;
            }
        }
    }

    /// The chunks of a minimal-trace pass.
    fn chunks(
        program: &Program,
        opts: ZKMCoreOpts,
        ramp: u32,
        interpreter: bool,
        pieces: u32,
    ) -> Vec<TraceChunk> {
        let mut exec = executor(program, opts, ramp);
        exec.force_interpreter = interpreter;
        exec.replay_piece_cycles = pieces;
        exec.minimal_trace_collector = Some(MinimalTrace::default());
        let mut chunks = Vec::new();
        loop {
            let done = exec.execute_minimal().unwrap();
            if done {
                exec.seal_minimal_trace_final_memory();
            }
            chunks.append(&mut exec.drain_sealed_chunks());
            if done {
                return chunks;
            }
        }
    }

    /// The first pc and the instructions of each shard, and the rows its chain counts.
    type Cut = (u32, usize, Result<Option<[usize; COMMIT_CHAIN_LEN]>, IncompleteCommitError>);

    fn cuts(records: &[ExecutionRecord]) -> Vec<Cut> {
        records
            .iter()
            .map(|r| (r.cpu_events[0].pc, r.cpu_events.len(), r.commit_chain_rows()))
            .collect()
    }

    /// The cuts of every producer, which have to agree: tracing as it cuts, a checkpoint pass
    /// with a trace per batch, and the minimal-trace pass of the interpreter and of the native
    /// producer, replayed whole and in pieces.
    fn every_producer(program: &Program, opts: ZKMCoreOpts, ramp: u32) -> Vec<Cut> {
        let expected = cuts(&traced(program, opts, ramp));
        assert_eq!(cuts(&checkpointed(program, opts, ramp)), expected, "checkpoints");
        for pieces in [0, 700] {
            let interpreted = chunks(program, opts, ramp, true, pieces);
            let native = chunks(program, opts, ramp, false, pieces);
            assert_eq!(interpreted, native, "the native producer, a piece per {pieces} cycles");
            let arc = Arc::new(program.clone());
            for replay in [trace_chunk, trace_chunk_pieces] {
                let records = native
                    .iter()
                    .map(|chunk| replay(arc.clone(), opts, chunk).unwrap())
                    .collect::<Vec<_>>();
                assert_eq!(cuts(&records), expected, "replay, a piece per {pieces} cycles");
            }
        }
        expected
    }

    /// A final run of commits that would cross a shard limit moves to the next shard whole, in
    /// every producer, and one with room stays in the shard it starts in.
    #[test]
    fn the_final_commits_and_the_halt_share_a_shard() {
        let limit = (4 << 14) / 5;
        let reserve = COMMIT_RESERVE_CYCLES as usize;
        for code in [SyscallCode::HALT, SyscallCode::SYS_EXT_GROUP] {
            for (before, shards) in [
                (100, 1),
                (limit - reserve - 100, 1),
                (limit - reserve + 100, 2),
                (limit - 1000, 2),
                (limit - 20, 2),
                (2 * limit - 1000, 3),
            ] {
                let cuts = every_producer(&program(before, 200, code), opts(), 0);
                assert_eq!(cuts.len(), shards, "{before} instructions before the commits");
                let (last, others) = cuts.split_last().unwrap();
                assert!(last.2.unwrap().is_some());
                assert!(others.iter().all(|cut| cut.2 == Ok(None)));
                let first_commit = 0x1000 + 4 * (before as u32 + 3);
                if shards > 1 {
                    assert_eq!(last.0, first_commit, "{before}: the shard starts at the commit");
                }
            }
        }
    }

    /// The same for the trace-area budget, and for a ramp shard's fraction of it: the cut
    /// follows the budget the shard really has.
    #[test]
    fn the_area_budget_keeps_room_for_the_final_commits() {
        let opts = ZKMCoreOpts {
            element_threshold: 64_000_000,
            shard_batch_size: 2,
            ..Default::default()
        };
        let run = program(110_000, 200, SyscallCode::HALT);
        // The additions take 3.3M cells. 64M cells have room for the reserve after them, and the
        // sixteenth that the first ramp shard gets does not.
        assert_eq!(every_producer(&run, opts, 0).len(), 1);
        let ramped = every_producer(&run, opts, 8);
        assert_eq!(ramped.len(), 2);
        assert!(ramped.last().unwrap().2.unwrap().is_some());
    }

    /// A trace of a checkpoint follows its boundaries when there are none: the ramp of the
    /// tracing executor does not cut a batch that the checkpoint pass, without a ramp, did not.
    #[test]
    fn a_checkpoint_without_a_boundary_is_traced_as_one_shard() {
        let opts = ZKMCoreOpts {
            element_threshold: 64_000_000,
            shard_batch_size: 1,
            ..Default::default()
        };
        let run = program(200_000, 0, SyscallCode::HALT);
        assert_eq!(checkpointed(&run, opts, 0).len(), 1);
    }

    /// Earlier commits of word 0 may close shards too; the shard that halts is complete.
    #[test]
    fn repeated_commits_close_shards_harmlessly() {
        let mut instructions: Vec<_> = Vec::new();
        for _ in 0..3 {
            instructions.extend(work(11_000));
            instructions.extend(commit_instructions([7; COMMIT_CHAIN_LEN]));
        }
        instructions.extend(halt(SyscallCode::HALT));
        let cuts = every_producer(&Program::new(instructions, 0x1000, 0x1000), opts(), 0);
        assert!(cuts.len() >= 3);
        assert!(cuts.last().unwrap().2.unwrap().is_some());
    }

    /// The halting shard has to hold the commits itself: commits in an earlier shard, or some of
    /// them only, are an error that names the missing words and the rule.
    #[test]
    fn an_incomplete_halting_shard_is_an_error() {
        let commits = commit_instructions([0; COMMIT_CHAIN_LEN]);
        let run = |parts: &[&[Instruction]]| {
            let instructions = parts.concat();
            cuts(&traced(&Program::new(instructions, 0x1000, 0x1000), opts(), 0)).pop().unwrap().2
        };
        let end = halt(SyscallCode::HALT);
        let gap: Vec<_> = work(15_000).collect();
        assert_eq!(run(&[&commits, &gap, &end]), Err(IncompleteCommitError { missing: u16::MAX }));
        assert_eq!(run(&[&end]), Err(IncompleteCommitError { missing: u16::MAX }));
        assert!(run(&[&commits, &end]).unwrap().is_some());

        // Without word 3 of the public values digest and word 5 of the deferred proofs digest.
        let partial = [&commits[..12], &commits[16..52], &commits[56..]].concat();
        let error = run(&[&partial, &end]).unwrap_err();
        assert_eq!(error.missing, 1 << 3 | 1 << 13);
        let message = error.to_string();
        for part in [
            "word(s) 3 of the public values digest and word(s) 5 of the deferred proofs digest",
            "word 0 first",
            "within 4096 instructions",
        ] {
            assert!(message.contains(part), "{message}");
        }
        // A program that does not halt commits nothing.
        assert_eq!(run(&[&gap]), Ok(None));
    }

    /// A `COMMIT` of word 0 again starts the run over, since the shard may close in front of it:
    /// the words committed before it do not count, and the ones that follow it do.
    #[test]
    fn word_zero_again_starts_the_commits_over() {
        let commits = commit_instructions([0; COMMIT_CHAIN_LEN]);
        let last_cut = |rest: &[Instruction]| {
            let mut instructions: Vec<_> = work(8_800).collect();
            instructions.extend_from_slice(&commits[..8]);
            instructions.extend(work(500));
            instructions.extend_from_slice(&commits[..4]);
            instructions.extend_from_slice(rest);
            instructions.extend(halt(SyscallCode::HALT));
            let program = Program::new(instructions, 0x1000, 0x1000);
            every_producer(&program, opts(), 0).pop().unwrap().2
        };
        assert_eq!(last_cut(&commits[8..]), Err(IncompleteCommitError { missing: 1 << 1 }));
        assert!(last_cut(&commits[4..]).unwrap().is_some());
    }

    /// Two commits of a word count once.
    #[test]
    fn a_repeated_commit_counts_once() {
        let commits = commit_instructions([0; COMMIT_CHAIN_LEN]);
        let instructions = [&commits[..], &commits[8..12], &halt(SyscallCode::HALT)].concat();
        let record = traced(&Program::new(instructions, 0x1000, 0x1000), opts(), 0).pop().unwrap();
        let mut rows = record.commit_chain_rows().unwrap().unwrap();
        assert_eq!(rows[2], 16);
        rows.sort_unstable();
        assert!(rows.windows(2).all(|w| w[0] < w[1]));
    }

    /// The reserve bounds what its instructions add to a shard, and a shard that just opened has
    /// room for it under the default options, the smallest ramp shard included.
    #[test]
    fn the_reserve_covers_its_instructions_and_fits_every_fresh_shard() {
        let exec = Executor::new(Program::new(vec![], 0, 0), default_area());
        let mut acct = exec.split_acct.clone();
        let local_memory = acct.cost(MipsAirId::MemoryLocal);
        let (mut most_area, mut most_rows) = (0, 0);
        for opcode in (0..Opcode::LENGTH).map(Opcode::from_usize) {
            for imm_c in [false, true] {
                acct.reset();
                let (area, counts) = (acct.trace_area(0), acct.event_counts(0));
                charge_instruction(&mut acct, &Instruction::new(opcode, 0, 0, 0, false, imm_c));
                let after = acct.event_counts(0);
                let rows = MipsAirId::LENGTH;
                let rows = (0..rows).map(MipsAirId::from_usize).map(|a| after[a] - counts[a]).max();
                most_area = most_area.max(acct.trace_area(0) - area + local_memory);
                most_rows = most_rows.max(rows.unwrap());
            }
        }
        let cycles = u64::from(COMMIT_RESERVE_CYCLES);
        assert!(most_area * cycles <= COMMIT_RESERVE_AREA, "{most_area} cells an instruction");
        assert!(most_rows * cycles <= COMMIT_RESERVE_ROWS, "{most_rows} rows an instruction");

        acct.reset();
        let first_ramp_shard = exec.ramp_area_threshold().unwrap();
        assert_eq!(first_ramp_shard, zkm_pcs::ELEMENT_THRESHOLD as u64 / 16);
        assert!(acct.has_room(0, first_ramp_shard, COMMIT_RESERVE_AREA, COMMIT_RESERVE_ROWS));
        assert!(5 * COMMIT_RESERVE_CYCLES + exec.max_syscall_cycles + 4 < CORE_SHARD_CLK_LIMIT);
    }

    /// The cut in front of a commit of word 0 is due exactly when the reserve reaches a limit:
    /// the clock limit, the cycle budget, the height of a chip, the area.
    #[test]
    fn the_cut_is_due_when_the_reserve_reaches_a_limit() {
        let due = |index, opts: ZKMCoreOpts, clk, edit: &dyn Fn(&mut Executor)| {
            let mut exec = executor(&program(0, 0, SyscallCode::HALT), opts, 0);
            for _ in 0..3 {
                exec.execute_cycle().unwrap();
            }
            exec.rw(Register::A0, index, 1, 1);
            exec.state.clk = clk;
            edit(&mut exec);
            exec.commit_cut_due()
        };
        let none = |_: &mut Executor| {};
        let default = ZKMCoreOpts { shard_size: 1 << 25, ..default_area() };
        let msc = Executor::new(Program::new(vec![], 0, 0), default).max_syscall_cycles;
        let reserve = 5 * COMMIT_RESERVE_CYCLES + msc;

        let clk = CORE_SHARD_CLK_LIMIT - reserve - crate::events::MemoryAccessPosition::HI as u32;
        assert!(due(0, default, clk, &none) && !due(0, default, clk - 1, &none));
        assert!(!due(1, default, clk, &none), "only word 0");
        let small = ZKMCoreOpts { shard_size: 1 << 20, ..default };
        let clk = (4 << 20) - reserve;
        assert!(due(0, small, clk, &none) && !due(0, small, clk - 1, &none));
        assert!(!due(0, ZKMCoreOpts { shard_size: 1 << 10, ..default }, 0, &none), "empty shard");

        let rows = CORE_SHARD_HEIGHT_THRESHOLD - COMMIT_RESERVE_ROWS;
        let lt = |rows| move |e: &mut Executor| e.split_acct.add_air(MipsAirId::LtImm, rows);
        assert!(due(0, default, 5, &lt(rows)) && !due(0, default, 5, &lt(rows - 1)));
        let area = |left: u64| {
            move |e: &mut Executor| {
                let used = e.split_acct.trace_area(0);
                let fill = e.split_acct.element_threshold() - COMMIT_RESERVE_AREA - left - used;
                let cells = e.split_acct.cost(MipsAirId::ShaCompress);
                e.split_acct.add_air(MipsAirId::ShaCompress, fill / cells + u64::from(left == 0));
            }
        };
        assert!(due(0, default, 5, &area(0)) && !due(0, default, 5, &area(1)));
    }

    /// The Rust guest library commits word 0 first and halts far inside the reserve.
    #[test]
    fn the_rust_guest_library_halts_inside_the_reserve() {
        for (name, program, input) in [
            ("hello-world", hello_world_program(), vec![]),
            ("fibonacci", fibonacci_program(), vec![10u32.to_le_bytes().to_vec()]),
        ] {
            let mut exec = Executor::new(program, ZKMCoreOpts::default());
            exec.write_vecs(&input);
            exec.run().unwrap();
            let record = exec.records.iter().find(|r| !r.cpu_events.is_empty()).unwrap();
            let rows = record.commit_chain_rows().unwrap().unwrap();
            let clk = |row: usize| record.syscall_events[row].clk;
            assert!(rows.windows(2).all(|w| w[0] < w[1]), "{name} commits in order");
            let cycles = (clk(record.syscall_events.len() - 1) - clk(rows[0])) / 5 + 1;
            tracing::info!("{name}: {cycles} instructions from the first commit to the halt");
            assert!(4 * cycles < COMMIT_RESERVE_CYCLES, "{name}: {cycles}");
        }
    }

    /// Guests of the Rust library cut so small that every limit falls into every part of the
    /// run still halt in a complete shard.
    #[test]
    fn a_guest_in_small_shards_halts_in_a_complete_one() {
        for log2 in [10, 11, 12] {
            let opts = ZKMCoreOpts { shard_size: 1 << log2, shard_batch_size: 2, ..opts() };
            let mut exec = Executor::new(sha3_chain_program(), opts);
            exec.write_stdin(&[1u8; 32]);
            exec.write_stdin(&1u32);
            exec.run().unwrap();
            let shards: Vec<_> = exec.records.iter().filter(|r| !r.cpu_events.is_empty()).collect();
            assert!(shards.len() > 1);
            assert!(shards.last().unwrap().commit_chain_rows().unwrap().is_some());
        }
    }
}
