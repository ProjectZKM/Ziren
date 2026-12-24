//! Only the first block of a call receives the syscall, so the other blocks learn the call's
//! shard from the chain buses. A block that claims another shard, which dates its memory accesses
//! there, satisfies every constraint of its row; it must leave the chain buses unbalanced.

use std::borrow::{Borrow, BorrowMut};
use std::collections::HashMap;

use p3_field::{extension::QuinticTrinomialExtensionField, PrimeCharacteristicRing, PrimeField32};
use p3_koala_bear::KoalaBear;
use p3_matrix::{dense::RowMajorMatrix, Matrix};
use test_artifacts::KECCAK_SPONGE_ELF;
use zkm_core_executor::{syscalls::SyscallCode, ExecutionRecord, Executor, Program};
use zkm_pcs::{
    air::{MachineAir, ZKM_PROOF_NUM_PV_ELTS},
    constraints_hold_on_row, Chip, LookupKind, ZKMCoreOpts,
};

use super::{columns::KeccakSpongeCols, KeccakSpongeChip, KeccakSpongeControlChip};
use super::{KeccakSpongeControlCols, KECCAK_GENERAL_OUTPUT_U32S, KECCAK_GENERAL_RATE_U32S};
use crate::memory::MemoryAccessCols;

type F = KoalaBear;
type EF = QuinticTrinomialExtensionField<F>;

/// The control and worker rows of the guest's keccak calls, all in one shard.
fn honest_rows() -> (Vec<Vec<F>>, Vec<Vec<F>>) {
    let mut runtime =
        Executor::new(Program::from(KECCAK_SPONGE_ELF).unwrap(), ZKMCoreOpts::default());
    runtime.run().unwrap();
    let record = runtime
        .records
        .iter()
        .find(|r| !r.get_precompile_events(SyscallCode::KECCAK_SPONGE).is_empty())
        .unwrap();
    let rows = |trace: RowMajorMatrix<F>| {
        (0..trace.height()).map(|i| trace.row_slice(i).unwrap().to_vec()).collect::<Vec<_>>()
    };
    let control = KeccakSpongeControlChip.generate_trace(record, &mut ExecutionRecord::default());
    let worker = KeccakSpongeChip.generate_trace(record, &mut ExecutionRecord::default());
    (rows(control.unwrap()), rows(worker.unwrap()))
}

fn control(row: &mut [F]) -> &mut KeccakSpongeControlCols<F> {
    row.borrow_mut()
}

fn worker(row: &mut [F]) -> &mut KeccakSpongeCols<F> {
    row.borrow_mut()
}

/// Dates an access in `shard`, later than the shard of its previous access.
fn redate(access: &mut MemoryAccessCols<F>, shard: F) {
    let gap = shard.as_canonical_u32() - access.prev_shard.as_canonical_u32() - 1;
    access.compare_clk = F::ZERO;
    access.diff_16bit_limb = F::from_u32(gap & 0xffff);
    access.diff_high_limb = F::from_u32(gap >> 16);
}

/// Dates every memory access of a control row in `shard`, as the row's `shard` column does.
fn move_row_to(row: &mut [F], shard: F) {
    let cols = control(row);
    cols.shard = shard;
    if cols.is_first_block == F::ONE {
        redate(&mut cols.input_length_mem.access, shard);
    }
    for w in 0..KECCAK_GENERAL_RATE_U32S {
        redate(&mut cols.block_mem[w].access, shard);
    }
    if cols.is_final_block == F::ONE {
        for j in 0..KECCAK_GENERAL_OUTPUT_U32S {
            redate(&mut cols.output_mem[j].access, shard);
        }
    }
}

fn rows_hold(control_rows: &[Vec<F>], worker_rows: &[Vec<F>]) -> bool {
    let pv = [F::ZERO; ZKM_PROOF_NUM_PV_ELTS];
    control_rows
        .iter()
        .all(|r| constraints_hold_on_row::<F, EF, _>(&KeccakSpongeControlChip, r, r, &pv))
        && worker_rows
            .iter()
            .all(|r| constraints_hold_on_row::<F, EF, _>(&KeccakSpongeChip, r, r, &pv))
}

fn add_chain_lookups<A>(sum: &mut HashMap<Vec<F>, F>, chip: &Chip<F, A>, rows: &[Vec<F>]) {
    let lookups = chip.sends().iter().map(|l| (l, F::ONE));
    let lookups = lookups.chain(chip.receives().iter().map(|l| (l, F::NEG_ONE)));
    for (lookup, sign) in lookups.filter(|(l, _)| l.kind == LookupKind::PrecompileChain) {
        for row in rows {
            let multiplicity = lookup.multiplicity.apply::<F, F>(&[], row);
            if multiplicity != F::ZERO {
                let tuple = lookup.values.iter().map(|v| v.apply::<F, F>(&[], row)).collect();
                *sum.entry(tuple).or_insert(F::ZERO) += sign * multiplicity;
            }
        }
    }
}

/// Whether every tuple the keccak chips put on the chain buses is taken off them.
fn chain_balances(control_rows: &[Vec<F>], worker_rows: &[Vec<F>]) -> bool {
    let mut sum = HashMap::new();
    add_chain_lookups(&mut sum, &Chip::new(KeccakSpongeControlChip), control_rows);
    add_chain_lookups(&mut sum, &Chip::new(KeccakSpongeChip), worker_rows);
    sum.values().all(|m| *m == F::ZERO)
}

#[test]
fn the_honest_rows_balance_the_chain_buses() {
    let (control_rows, worker_rows) = honest_rows();
    assert!(rows_hold(&control_rows, &worker_rows));
    assert!(chain_balances(&control_rows, &worker_rows));
}

/// The last block of a three-block call claims the next shard: its digest write is dated after
/// the guest's read of the output, which would then return the buffer from before the call.
#[test]
fn a_block_in_a_later_shard_than_its_call_is_rejected() {
    let (mut control_rows, worker_rows) = honest_rows();
    let last = control_rows
        .iter()
        .position(|r| {
            let cols: &KeccakSpongeControlCols<F> = r.as_slice().borrow();
            cols.is_final_block == F::ONE && cols.block == F::TWO
        })
        .unwrap();
    let shard = control(&mut control_rows[last]).shard + F::ONE;
    move_row_to(&mut control_rows[last], shard);

    assert!(rows_hold(&control_rows, &worker_rows));
    assert!(!chain_balances(&control_rows, &worker_rows));
}

/// Two one-block calls of different shards at the same clock swap their permuted states, so each
/// writes the other's digest.
#[test]
fn calls_of_different_shards_at_one_clock_cannot_swap_digests() {
    let (mut control_rows, mut worker_rows) = honest_rows();
    let single: Vec<usize> = (0..control_rows.len())
        .filter(|&i| {
            let cols = control(&mut control_rows[i]);
            cols.is_first_block == F::ONE && cols.is_final_block == F::ONE
        })
        .collect();
    let (a, b) = (single[0], single[1]);
    let (clk_a, clk_b) = (control(&mut control_rows[a]).clk, control(&mut control_rows[b]).clk);
    let shard = control(&mut control_rows[a]).shard + F::ONE;

    move_row_to(&mut control_rows[b], shard);
    control(&mut control_rows[b]).clk = clk_a;
    for row in worker_rows.iter_mut() {
        let cols = worker(row);
        if cols.flags.contains(&F::ONE) && cols.clk == clk_b {
            cols.shard = shard;
            cols.clk = clk_a;
        }
    }
    let (permuted_a, permuted_b) =
        (control(&mut control_rows[a]).recv_state, control(&mut control_rows[b]).recv_state);
    assert_ne!(permuted_a, permuted_b);
    for (i, permuted) in [(a, permuted_b), (b, permuted_a)] {
        let cols = control(&mut control_rows[i]);
        cols.recv_state = permuted;
        for j in 0..KECCAK_GENERAL_OUTPUT_U32S {
            cols.output_mem[j].access.value = permuted[j];
        }
    }

    assert!(rows_hold(&control_rows, &worker_rows));
    assert!(!chain_balances(&control_rows, &worker_rows));
}
