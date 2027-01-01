//! The `CommitChain` bus of a shard that halts: rows that satisfy the chip and do not balance,
//! or that balance and do not satisfy the chip, whenever a digest word is not committed.

use std::{
    borrow::{Borrow, BorrowMut},
    collections::BTreeMap,
};

use p3_field::{extension::QuinticTrinomialExtensionField, PrimeCharacteristicRing, PrimeField32};
use p3_koala_bear::KoalaBear;
use p3_matrix::{dense::RowMajorMatrix, Matrix};
use zkm_core_executor::{
    commit_instructions, syscalls::SyscallCode, ExecutionRecord, Executor, Instruction, Opcode,
    Program, COMMIT_CHAIN_LEN,
};
use zkm_pcs::{
    air::MachineAir, constraints_hold_on_row, koala_bear_poseidon2::KoalaBearPoseidon2, Chip,
    CpuProver, LookupKind, LookupScope, MachineProver, MachineRecord, StarkMachine, ZKMCoreOpts,
};

use super::{columns::SyscallInstrColumns, SyscallInstrsChip};
use crate::{
    io::ZKMStdin,
    mips::MipsAir,
    utils::{prove_with_context, setup_logger, verify_core_proof, ZKMCoreProverError},
    CoreChipError,
};

type F = KoalaBear;
type EF = QuinticTrinomialExtensionField<F>;
type Row = Vec<F>;

fn call(code: SyscallCode, a0: u32, a1: u32) -> [Instruction; 4] {
    let set = |r, value| Instruction::new(Opcode::ADD, r, 0, value, false, true);
    [
        set(2, code as u32),
        set(4, a0),
        set(5, a1),
        Instruction::new(Opcode::SYSCALL, 2, 4, 5, false, false),
    ]
}

/// The commits of the sixteen words, word `i` being `i + 1`, one call per entry.
fn commits() -> Vec<Vec<Instruction>> {
    commit_instructions(std::array::from_fn(|i| i as u32 + 1))
        .chunks(4)
        .map(<[_]>::to_vec)
        .collect()
}

fn work(n: usize) -> Vec<Instruction> {
    vec![Instruction::new(Opcode::ADD, 9, 9, 1, false, true); n]
}

fn program(calls: &[Vec<Instruction>]) -> Program {
    Program::new(calls.concat(), 0x1000, 0x1000)
}

/// The record of the last execution shard of a run of `calls`.
fn halting_record(calls: &[Vec<Instruction>], opts: ZKMCoreOpts) -> ExecutionRecord {
    let mut runtime = Executor::new(program(calls), opts);
    runtime.run().unwrap();
    runtime.records.into_iter().rfind(|r| !r.cpu_events.is_empty()).unwrap()
}

fn rows_of(record: &ExecutionRecord) -> Result<Vec<Row>, CoreChipError> {
    let trace: RowMajorMatrix<F> =
        SyscallInstrsChip.generate_trace(record, &mut ExecutionRecord::default())?;
    Ok((0..trace.height()).map(|i| trace.row_slice(i).unwrap().to_vec()).collect())
}

/// The rows of a record the trace generation refuses, as a prover that ignores the error would
/// build them: of the same shard with its halt taken away, and the halting row of `complete`.
fn rows_without_the_check(mut record: ExecutionRecord, complete: &[Row]) -> Vec<Row> {
    assert!(matches!(rows_of(&record), Err(CoreChipError::IncompleteCommit(_))));
    let halt = record.syscall_events.len() - 1;
    record.syscall_events.truncate(halt);
    let mut rows = rows_of(&record).unwrap();
    rows.truncate(halt);
    rows.push(complete.iter().find(|row| cols(row).is_halt == F::ONE).unwrap().clone());
    rows
}

fn cols(row: &[F]) -> &SyscallInstrColumns<F> {
    row.borrow()
}

fn cols_mut(row: &mut [F]) -> &mut SyscallInstrColumns<F> {
    row.borrow_mut()
}

fn holds(row: &[F], record: &ExecutionRecord) -> bool {
    let pv = MachineRecord::public_values::<F>(record);
    constraints_hold_on_row::<F, EF, _>(&SyscallInstrsChip, row, row, &pv)
}

/// The net multiplicity of every `CommitChain` message the rows send and receive.
fn chain(rows: &[Row]) -> BTreeMap<u32, F> {
    let chip = Chip::<F, _>::new(SyscallInstrsChip);
    let mut net = BTreeMap::new();
    for row in rows {
        for (sign, lookups) in [(F::ONE, chip.sends()), (-F::ONE, chip.receives())] {
            for lookup in lookups.iter().filter(|l| l.kind == LookupKind::CommitChain) {
                assert_eq!(lookup.scope, LookupScope::Local);
                assert_eq!(lookup.values.len(), 1, "every message has one value");
                let value: F = lookup.values[0].apply(&[], row);
                let multiplicity: F = lookup.multiplicity.apply(&[], row);
                *net.entry(value.as_canonical_u32()).or_insert(F::ZERO) += sign * multiplicity;
            }
        }
    }
    net.retain(|_, m| *m != F::ZERO);
    net
}

fn counted(rows: &[Row]) -> usize {
    rows.iter().filter(|row| cols(row).counted == F::ONE).count()
}

/// The position of the row that commits word `i` of the sixteen.
fn row_of_word(rows: &[Row], word: usize) -> usize {
    let (deferred, index) = (word >= 8, word % 8);
    rows.iter()
        .position(|row| {
            let cols = cols(row);
            let decoded = if deferred { cols.is_commit_deferred_proofs } else { cols.is_commit };
            cols.is_real == F::ONE && decoded.result == F::ONE && cols.index_bitmap[index] == F::ONE
        })
        .unwrap()
}

/// The honest shard of a program that commits and ends with `code`, and its rows.
fn honest(code: SyscallCode) -> (ExecutionRecord, Vec<Row>) {
    let mut calls = commits();
    calls.push(call(code, 0, 0).to_vec());
    let record = halting_record(&calls, ZKMCoreOpts::default());
    let rows = rows_of(&record).unwrap();
    (record, rows)
}

/// No other chip of the machine uses the bus.
#[test]
fn only_the_syscall_chip_uses_the_commit_chain() {
    let machine: StarkMachine<KoalaBearPoseidon2, MipsAir<F>> =
        MipsAir::machine(KoalaBearPoseidon2::new());
    for chip in machine.chips() {
        let uses = chip
            .sends()
            .iter()
            .chain(chip.receives())
            .filter(|l| l.kind == LookupKind::CommitChain)
            .count();
        assert_eq!(uses, if chip.name() == "SyscallInstrs" { 2 } else { 0 }, "{}", chip.name());
    }
}

/// A complete shard satisfies the chip, balances, and counts one row per word, whether it ends
/// with `HALT` or `exit_group`; a shard that does not halt counts none.
#[test]
fn a_complete_shard_balances() {
    for code in [SyscallCode::HALT, SyscallCode::SYS_EXT_GROUP] {
        let (record, rows) = honest(code);
        assert!(rows.iter().all(|row| holds(row, &record)), "{code:?}");
        assert_eq!(chain(&rows), BTreeMap::new(), "{code:?}");
        assert_eq!(counted(&rows), COMMIT_CHAIN_LEN);
    }
    let record = halting_record(&commits(), ZKMCoreOpts::default());
    let rows = rows_of(&record).unwrap();
    assert!(rows.iter().all(|row| holds(row, &record)));
    assert_eq!((counted(&rows), chain(&rows)), (0, BTreeMap::new()));
}

/// Without a commit of one word, trace generation fails, and the rows leave the chain open: at
/// that word when the others are counted, and at the ends when none is.
#[test]
fn a_missing_word_does_not_balance() {
    for end in [SyscallCode::HALT, SyscallCode::SYS_EXT_GROUP] {
        let (_, complete) = honest(end);
        for word in 0..COMMIT_CHAIN_LEN {
            let mut calls = commits();
            calls.remove(word);
            calls.push(call(end, 0, 0).to_vec());
            let record = halting_record(&calls, ZKMCoreOpts::default());
            let mut rows = rows_without_the_check(record.clone(), &complete);
            assert_eq!(chain(&rows), BTreeMap::from([(0, F::ONE), (16, -F::ONE)]));
            for other in (0..COMMIT_CHAIN_LEN).filter(|&other| other != word) {
                let row = row_of_word(&rows, other);
                cols_mut(&mut rows[row]).counted = F::ONE;
            }
            assert!(rows[..COMMIT_CHAIN_LEN - 1].iter().all(|row| holds(row, &record)));
            let word = word as u32;
            assert_eq!(chain(&rows), BTreeMap::from([(word, F::ONE), (word + 1, -F::ONE)]));
        }
    }
}

/// A word committed twice balances when one of its rows is counted, and not when both are.
#[test]
fn a_word_counted_twice_does_not_balance() {
    for word in [0, 5, 8, 15] {
        let mut calls = commits();
        calls.push(calls[word].clone());
        calls.push(call(SyscallCode::HALT, 0, 0).to_vec());
        let record = halting_record(&calls, ZKMCoreOpts::default());
        let mut rows = rows_of(&record).unwrap();
        assert_eq!((counted(&rows), chain(&rows)), (COMMIT_CHAIN_LEN, BTreeMap::new()));
        assert_eq!(cols(&rows[COMMIT_CHAIN_LEN]).counted, F::ONE, "the last commit counts");
        cols_mut(&mut rows[word]).counted = F::ONE;
        assert!(holds(&rows[word], &record));
        let w = word as u32;
        assert_eq!(chain(&rows), BTreeMap::from([(w, -F::ONE), (w + 1, F::ONE)]));
    }
}

/// A padding row cannot be counted, not even with the decode and the bitmap of a commit, which
/// nothing constrains there, and no other value than 0 and 1 counts.
#[test]
fn a_counted_padding_row_is_rejected() {
    let (record, rows) = honest(SyscallCode::HALT);
    let padding = rows.last().unwrap();
    assert_eq!(cols(padding).is_real, F::ZERO);
    let forge = |counted: F| {
        let mut row = padding.clone();
        let cols = cols_mut(&mut row);
        cols.is_commit.result = F::ONE;
        cols.index_bitmap[3] = F::ONE;
        cols.counted = counted;
        row
    };
    assert!(holds(&forge(F::ZERO), &record), "padding leaves the decode and the bitmap free");
    assert_eq!(chain(&[forge(F::ONE)]), BTreeMap::from([(3, -F::ONE), (4, F::ONE)]));
    assert!(!holds(&forge(F::ONE), &record));

    let commit = &rows[row_of_word(&rows, 3)];
    for value in [F::TWO, -F::ONE] {
        let mut row = commit.clone();
        cols_mut(&mut row).counted = value;
        assert!(!holds(&row, &record), "counted = {value}");
    }
}

/// A real row that commits nothing cannot be counted, a commit row counts for its own word
/// alone, and a halting row sends 0 and receives 16 alone.
#[test]
fn a_row_counts_for_its_own_word() {
    let mut calls = commits();
    calls.insert(0, call(SyscallCode::SYSHINTLEN, 0, 0).to_vec());
    calls.push(call(SyscallCode::HALT, 0, 0).to_vec());
    let mut runtime = Executor::new(program(&calls), ZKMCoreOpts::default());
    runtime.write_vecs(&[vec![0; 4]]);
    runtime.run().unwrap();
    let record = runtime.records.into_iter().rfind(|r| !r.cpu_events.is_empty()).unwrap();
    let rows = rows_of(&record).unwrap();
    assert!(rows.iter().all(|row| holds(row, &record)));

    let halt = rows.iter().position(|row| cols(row).is_halt == F::ONE).unwrap();
    for i in [0, halt] {
        let mut row = rows[i].clone();
        cols_mut(&mut row).counted = F::ONE;
        assert!(!holds(&row, &record), "row {i} commits nothing");
        let mut row = rows[i].clone();
        cols_mut(&mut row).index_bitmap[1] = F::ONE;
        assert!(!holds(&row, &record), "row {i} has no word");
    }
    for word in 0..COMMIT_CHAIN_LEN {
        let row = &rows[row_of_word(&rows, word)];
        let w = word as u32;
        assert_eq!(
            chain(std::slice::from_ref(row)),
            BTreeMap::from([(w, -F::ONE), (w + 1, F::ONE)])
        );
        let mut other = row.clone();
        cols_mut(&mut other).index_bitmap.rotate_right(1);
        assert!(!holds(&other, &record), "word {word} claimed as another");
    }
}

/// A commit counts only in its own shard: a shard that halts after one with all the commits has
/// no row to count.
#[test]
fn commits_of_an_earlier_shard_do_not_count() {
    let opts = ZKMCoreOpts { shard_size: 1 << 10, ..ZKMCoreOpts::default() };
    let mut calls = commits();
    calls.push(work(2000));
    calls.push(call(SyscallCode::HALT, 0, 0).to_vec());
    let record = halting_record(&calls, opts);
    let (_, complete) = honest(SyscallCode::HALT);
    let rows = rows_without_the_check(record, &complete);
    assert_eq!(rows.len(), 1, "the halting shard has no other syscall");
    assert_eq!(chain(&rows), BTreeMap::from([(0, F::ONE), (16, -F::ONE)]));

    let prover = CpuProver::new(MipsAir::machine(KoalaBearPoseidon2::new()));
    let program = program(&calls);
    let (pk, _) = prover.setup(&program);
    let error = prove_with_context::<KoalaBearPoseidon2, _>(
        &prover,
        &pk,
        program,
        &ZKMStdin::new(),
        opts,
        Default::default(),
    )
    .expect_err("the shard that halts commits nothing");
    assert!(matches!(error, ZKMCoreProverError::IncompleteCommit(_)), "{error}");
    assert!(error.to_string().contains("a guest must COMMIT"), "{error}");
}

/// A program whose commits would straddle a shard boundary proves and verifies: the executor
/// moves them to the next shard.
#[test]
fn commits_at_a_shard_boundary_prove() {
    setup_logger();
    let opts = ZKMCoreOpts { shard_size: 1 << 10, shard_batch_size: 2, ..ZKMCoreOpts::default() };
    for code in [SyscallCode::HALT, SyscallCode::SYS_EXT_GROUP] {
        let mut calls = vec![work(1500)];
        calls.extend(commits());
        calls.push(call(code, 0, 0).to_vec());
        let program = program(&calls);
        let prover = CpuProver::new(MipsAir::machine(KoalaBearPoseidon2::new()));
        let (pk, _) = prover.setup(&program);
        let (proof, _, _) = prove_with_context::<KoalaBearPoseidon2, _>(
            &prover,
            &pk,
            program.clone(),
            &ZKMStdin::new(),
            opts,
            Default::default(),
        )
        .unwrap();
        assert!(proof.shard_proofs.len() >= 3, "{} shards", proof.shard_proofs.len());
        verify_core_proof(&program, &proof).unwrap();
    }
}
