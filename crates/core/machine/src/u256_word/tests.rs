use core::borrow::Borrow;
use std::collections::HashMap;

use p3_field::{
    extension::QuinticTrinomialExtensionField, Field, PrimeCharacteristicRing, PrimeField32,
};
use p3_koala_bear::KoalaBear;
use p3_matrix::{dense::RowMajorMatrix, Matrix};
use zkm_core_executor::{
    events::{u256_word_result, U256WordOp},
    ByteOpcode, ExecutionRecord, Executor, Instruction, Opcode, Program,
};
use zkm_pcs::{
    air::{LookupScope, MachineAir, ZKM_PROOF_NUM_PV_ELTS},
    constraints_hold_on_row, Chip, CpuProver, LookupKind, ZKMCoreOpts,
};

use zkm_core_executor::{
    jit_runner::{first_unsupported_opcode, JIT_MIN_INSTR_COUNT},
    syscalls::{SyscallCode, U256_WORD_MAX_ADDR, U256_WORD_MIN_ADDR},
    Register,
};

use super::*;
use crate::{mips::MipsAir, utils::run_test};

type F = KoalaBear;
type EF = QuinticTrinomialExtensionField<F>;

const SLOTS: u32 = 0x0010_0000;

fn edges() -> Vec<[u32; 8]> {
    let mut min = [0u32; 8];
    min[7] = 1 << 31;
    let mut max_pos = [u32::MAX; 8];
    max_pos[7] = u32::MAX >> 1;
    let mut one = [0u32; 8];
    one[0] = 1;
    let mut low = [0u32; 8];
    low[0] = u32::MAX;
    vec![
        [0; 8],
        one,
        [u32::MAX; 8],
        min,
        max_pos,
        low,
        [0x89ab_cdef, 0x0123_4567, 0xdead_beef, 0, 0xffff_0000, 0x0000_ffff, 7, 0x8000_0001],
        [0x0123_4567, 0x89ab_cdef, 0, 0xdead_beef, 0x0000_ffff, 0xffff_0000, 0x7fff_ffff, 3],
    ]
}

/// A guest built from instructions: it stores slots with `sw`, calls the `U256_*` syscalls and
/// tracks the memory every call must leave.
struct Guest {
    instructions: Vec<Instruction>,
    memory: HashMap<u32, u32>,
}

impl Guest {
    fn new() -> Self {
        Self { instructions: Vec::new(), memory: HashMap::new() }
    }

    fn store(&mut self, addr: u32, w: &[u32; 8]) {
        for (i, v) in w.iter().enumerate() {
            self.instructions.push(Instruction::new(Opcode::ADD, 8, 0, *v, false, true));
            self.instructions.push(Instruction::new(
                Opcode::SW,
                8,
                0,
                addr + 4 * i as u32,
                false,
                true,
            ));
            self.memory.insert(addr + 4 * i as u32, *v);
        }
    }

    fn slot(&self, addr: u32) -> [u32; 8] {
        core::array::from_fn(|i| {
            self.memory.get(&addr.wrapping_add(4 * i as u32)).copied().unwrap_or(0)
        })
    }

    fn call(&mut self, op: U256WordOp, x: u32, arg2: u32) {
        let (xv, yv) = (self.slot(x), if op.reads_y() { self.slot(arg2) } else { [0; 8] });
        for (reg, v) in [(2, op.code() as u32), (4, x), (5, arg2)] {
            self.instructions.push(Instruction::new(Opcode::ADD, reg, 0, v, false, true));
        }
        self.instructions.push(Instruction::new(Opcode::SYSCALL, 2, 4, 5, false, false));
        let r = u256_word_result(op, &xv, &yv, arg2);
        if op == U256WordOp::Swap {
            for i in 0..8 {
                self.memory.insert(arg2.wrapping_add(4 * i as u32), xv[i]);
            }
        }
        for i in 0..8 {
            self.memory.insert(x.wrapping_add(4 * i as u32), r[i]);
        }
        self.instructions.push(Instruction::new(Opcode::LW, 9, 0, x, false, true));
    }

    fn program(&self) -> Program {
        Program::new(self.instructions.clone(), 0, 0)
    }

    /// The program padded to the length the executor runs on the JIT.
    fn jit_program(&self) -> Program {
        let mut instructions = self.instructions.clone();
        instructions
            .resize(JIT_MIN_INSTR_COUNT, Instruction::new(Opcode::ADD, 10, 10, 1, false, true));
        Program::new(instructions, 0, 0)
    }
}

/// The `x` slot of [`hinted_add_guest`], which no instruction touches before the call.
const HINTED: u32 = SLOTS + 0x1_0000;

/// The hint the guest reads into `x`: 5.
fn hint() -> Vec<u8> {
    let mut b = vec![0u8; 32];
    b[0] = 5;
    b
}

/// A guest that reads `x` from the hint stream, sets `y` to 1 and adds (`x := y + x`), then
/// loads the low word of `x` into register 9.
fn hinted_add_guest() -> Guest {
    let (x, y) = (HINTED, HINTED + 0x40);
    let mut g = Guest::new();
    for (reg, v) in [(2, SyscallCode::SYSHINTREAD as u32), (4, x), (5, 32)] {
        g.instructions.push(Instruction::new(Opcode::ADD, reg, 0, v, false, true));
    }
    g.instructions.push(Instruction::new(Opcode::SYSCALL, 2, 4, 5, false, false));
    g.call(U256WordOp::Set, y, 1);
    g.call(U256WordOp::Add, x, y);
    g
}

/// Every call on edge operands, then calls that chain on the same slots.
fn every_call_guest() -> Guest {
    let mut g = Guest::new();
    let values = edges();
    let mut slot = SLOTS;
    let mut next = || {
        slot += 0x80;
        slot
    };
    for op in U256WordOp::ALL {
        if op == U256WordOp::Set {
            for v in [0, 1, 0xFFFF, 0x7F00_0000, 0x1234_5678] {
                let x = next();
                g.store(x, &values[6]);
                g.call(op, x, v);
            }
            continue;
        }
        for (i, xv) in values.iter().enumerate() {
            for (j, yv) in values.iter().enumerate() {
                if !op.reads_y() && j > 0 {
                    continue;
                }
                if op.reads_y() && i > 5 && j > 5 && i != j {
                    continue;
                }
                let (x, y) = (next(), next());
                g.store(x, xv);
                if op.reads_y() {
                    g.store(y, yv);
                }
                g.call(op, x, y);
            }
        }
    }
    let (x, y) = (next(), next());
    g.store(x, &values[6]);
    g.store(y, &values[7]);
    for op in [
        U256WordOp::Copy,
        U256WordOp::Add,
        U256WordOp::Add,
        U256WordOp::Swap,
        U256WordOp::Sub,
        U256WordOp::RevCopy,
        U256WordOp::Xor,
        U256WordOp::Not,
        U256WordOp::Slt,
        U256WordOp::IsZero,
        U256WordOp::Eq,
    ] {
        g.call(op, x, y);
    }
    g.call(U256WordOp::Set, x, 5);
    g.call(U256WordOp::Gt, y, x);
    let mut amounts: Vec<[u32; 8]> =
        [0, 1, 7, 8, 9, 31, 32, 33, 63, 64, 100, 200, 248, 255, 256, 257]
            .into_iter()
            .map(|a| {
                let mut w = [0u32; 8];
                w[0] = a;
                w
            })
            .collect();
    for (i, v) in [(0, u32::MAX), (1, 1), (7, 1 << 31), (3, 0x100)] {
        let mut w = [0u32; 8];
        w[i] = v;
        amounts.push(w);
    }
    for op in [U256WordOp::Shl, U256WordOp::Shr, U256WordOp::Sar] {
        for xv in &values {
            for a in &amounts {
                let (x, y) = (next(), next());
                g.store(x, xv);
                g.store(y, a);
                g.call(op, x, y);
            }
        }
    }
    let (low, high) = (U256_WORD_MIN_ADDR, U256_WORD_MAX_ADDR);
    g.store(low, &values[7]);
    g.store(high, &values[6]);
    g.call(U256WordOp::Swap, low, high);
    g.call(U256WordOp::Sub, high, low);
    g.call(U256WordOp::Copy, low, high);
    g
}

fn execute(program: Program) -> Executor<'static> {
    let mut runtime = Executor::new(program, ZKMCoreOpts::default());
    runtime.run().unwrap();
    runtime
}

#[test]
fn executor_leaves_the_expected_slots() {
    let g = every_call_guest();
    let mut runtime = execute(g.program());
    for (addr, v) in &g.memory {
        assert_eq!(runtime.word(*addr), *v, "word at {addr:#x}");
    }
    let calls: usize = runtime.records.iter().map(|r| r.u256_word_events.len()).sum();
    assert!(calls > 400, "{calls} calls");
}

#[test]
fn executor_refuses_overlapping_misaligned_and_low_slots() {
    for (op, x, y) in [
        (U256WordOp::Copy, SLOTS, SLOTS),
        (U256WordOp::Add, SLOTS, SLOTS + 28),
        (U256WordOp::Swap, SLOTS + 28, SLOTS),
        (U256WordOp::Copy, SLOTS + 2, SLOTS + 0x40),
        (U256WordOp::Sub, SLOTS, SLOTS + 0x41),
        (U256WordOp::Not, 0x20, 0),
        (U256WordOp::Lt, SLOTS, 0xFC),
        (U256WordOp::Set, u32::MAX - 3, 0),
        (U256WordOp::Set, SLOTS, 0x7F00_0001),
        (U256WordOp::Not, SLOTS, u32::MAX),
        (U256WordOp::Copy, 0x7EFF_FFE4, SLOTS),
        (U256WordOp::Copy, 0xFFE0, SLOTS),
        (U256WordOp::Add, SLOTS, 0x100),
        (U256WordOp::Set, 0x1_0002, 0),
    ] {
        let mut g = Guest::new();
        g.call(op, x, y);
        let mut runtime = Executor::new(g.program(), ZKMCoreOpts::default());
        assert!(runtime.run().is_err(), "{op:?} x={x:#x} y={y:#x}");
    }
}

/// A call reads the hinted words of a slot no instruction has touched, on the interpreter and
/// on the JIT.
#[test]
fn hinted_operand_is_read_by_the_interpreter_and_the_jit() {
    let program = hinted_add_guest().jit_program();
    assert!(first_unsupported_opcode(&program).is_none());
    let mut interp = Executor::new(program.clone(), ZKMCoreOpts::default());
    interp.write_stdin_slice(&hint());
    interp.run().unwrap();
    assert_eq!(interp.register(Register::from(9)), 6);
    let mut jit = Executor::new(program, ZKMCoreOpts::default());
    jit.write_stdin_slice(&hint());
    jit.run_fast().unwrap();
    assert_eq!(jit.register(Register::from(9)), 6);
}

/// The guest of [`hinted_operand_is_read_by_the_interpreter_and_the_jit`] is proved and
/// verified on the core machine.
#[test]
fn hinted_operand_proves_and_verifies() {
    crate::utils::setup_logger();
    let mut stdin = crate::io::ZKMStdin::new();
    stdin.write_slice(&hint());
    crate::utils::run_test_with_stdin::<CpuProver<_, _>>(hinted_add_guest().program(), stdin)
        .unwrap();
}

/// The JIT returns the interpreter's error for a slot out of range, without touching memory.
#[test]
fn jit_returns_the_interpreter_error_for_a_bad_slot() {
    for (op, x, y) in [
        (U256WordOp::Set, 0x9000_0000, 1),
        (U256WordOp::Copy, SLOTS, 0xFFFF_FFE0),
        (U256WordOp::Add, u32::MAX - 3, SLOTS),
        (U256WordOp::Not, SLOTS, 0x8000_0000),
    ] {
        let mut g = Guest::new();
        g.call(op, x, y);
        let program = g.jit_program();
        assert!(first_unsupported_opcode(&program).is_none());
        let interp = Executor::new(program.clone(), ZKMCoreOpts::default()).run().unwrap_err();
        let jit = Executor::new(program, ZKMCoreOpts::default()).run_fast().unwrap_err();
        assert_eq!(format!("{jit:?}"), format!("{interp:?}"), "{op:?} x={x:#x} y={y:#x}");
    }
}

/// A guest using every call on edge values is proved and verified on the core machine.
#[test]
fn every_call_proves_and_verifies() {
    crate::utils::setup_logger();
    let proof = run_test::<CpuProver<_, _>>(every_call_guest().program()).unwrap();
    for name in [
        "U256Copy",
        "U256Swap",
        "U256RevCopy",
        "U256Set",
        "U256AddSub",
        "U256Bitwise",
        "U256Compare",
        "U256Shl",
        "U256Shr",
    ] {
        assert!(
            proof.shard_proofs.iter().any(|s| s.jagged_shard_proof.chip_heights.contains_key(name)),
            "{name} is not in the proof"
        );
    }
}

fn record() -> ExecutionRecord {
    let runtime = execute(every_call_guest().program());
    runtime.records.into_iter().find(|r| !r.u256_word_events.is_empty()).unwrap()
}

/// One lookup of a row: (send, kind, values, multiplicity).
type Tuple = (bool, LookupKind, Vec<F>, F);

fn tuples<A: MachineAir<F>>(chip: &Chip<F, A>, row: &[F]) -> Vec<Tuple> {
    let mut out = Vec::new();
    for (send, lookups) in [(true, chip.sends()), (false, chip.receives())] {
        for l in lookups {
            assert_eq!(l.scope, LookupScope::Local);
            let m = l.multiplicity.apply::<F, F>(&[], row);
            if m != F::ZERO {
                out.push((
                    send,
                    l.kind,
                    l.values.iter().map(|v| v.apply::<F, F>(&[], row)).collect(),
                    m,
                ));
            }
        }
    }
    out
}

/// Whether the byte or range table holds the lookup `[opcode, a1, a2, b, c]`.
fn in_byte_table(v: &[F]) -> bool {
    let u = |f: F| f.as_canonical_u32();
    let (op, a1, a2, b, c) = (u(v[0]), u(v[1]), u(v[2]), u(v[3]), u(v[4]));
    let bytes = b < 256 && c < 256;
    match op {
        o if o == ByteOpcode::AND as u32 => bytes && a2 == 0 && a1 == (b & c),
        o if o == ByteOpcode::OR as u32 => bytes && a2 == 0 && a1 == (b | c),
        o if o == ByteOpcode::XOR as u32 => bytes && a2 == 0 && a1 == (b ^ c),
        o if o == ByteOpcode::U8Range as u32 => bytes && a1 == 0 && a2 == 0,
        o if o == ByteOpcode::U16Range as u32 => a1 < 1 << 16 && a2 == 0 && b == 0 && c == 0,
        o if o == ByteOpcode::MSB as u32 => bytes && c == 0 && a2 == 0 && a1 == b >> 7,
        o if o == ByteOpcode::Range as u32 => b <= 16 && a1 < 1 << b && a2 == 0 && c == 0,
        _ => false,
    }
}

fn holds<A>(air: &A, row: &[F]) -> bool
where
    A: for<'a> p3_air::Air<zkm_pcs::DebugConstraintBuilder<'a, F, EF>>,
{
    constraints_hold_on_row::<F, EF, _>(air, row, row, &[F::ZERO; ZKM_PROOF_NUM_PV_ELTS])
}

/// The tuples a forger wants to change: the memory receives of the written `x` words, whose
/// values the rest of the machine then takes as the slot's contents.
fn is_output(t: &Tuple, x_ptr: u32) -> bool {
    let addr = t.2[2].as_canonical_u32();
    t.1 == LookupKind::Memory && !t.0 && (x_ptr..x_ptr + 32).contains(&addr)
}

/// Whether the machine accepts a forged row in place of the honest one: the row's constraints
/// hold, its byte lookups are in the tables, and every tuple other than the `x` outputs is
/// the honest row's (the CPU's syscall send, the `y` accesses and the previous `x` values are
/// fixed by the rest of the trace).
fn accepted<A>(chip: &Chip<F, A>, air: &A, honest: &[F], forged: &[F], x_ptr: u32) -> bool
where
    A: MachineAir<F> + for<'a> p3_air::Air<zkm_pcs::DebugConstraintBuilder<'a, F, EF>>,
{
    if !holds(air, forged) {
        return false;
    }
    let forged_tuples = tuples(chip, forged);
    if forged_tuples.iter().any(|t| t.1 == LookupKind::Byte && !in_byte_table(&t.2)) {
        return false;
    }
    let fixed = |ts: Vec<Tuple>| {
        let mut v: Vec<String> = ts
            .iter()
            .filter(|t| t.1 != LookupKind::Byte && !is_output(t, x_ptr))
            .map(|t| format!("{t:?}"))
            .collect();
        v.sort();
        v
    };
    fixed(forged_tuples) == fixed(tuples(chip, honest))
}

fn outputs<A: MachineAir<F>>(chip: &Chip<F, A>, row: &[F], x_ptr: u32) -> Vec<Vec<F>> {
    let mut v: Vec<Vec<F>> =
        tuples(chip, row).into_iter().filter(|t| is_output(t, x_ptr)).map(|t| t.2).collect();
    v.sort_by_key(|t| t[2].as_canonical_u32());
    v
}

/// The honest rows of `chip` and their `x` pointers.
fn honest_rows<A: MachineAir<F, Record = ExecutionRecord>>(
    air: &A,
    record: &ExecutionRecord,
) -> Vec<(Vec<F>, u32)> {
    let trace: RowMajorMatrix<F> =
        air.generate_trace(record, &mut ExecutionRecord::default()).unwrap();
    let call_ptr = |row: &[F]| {
        let call: &U256CallCols<F> = row[..core::mem::size_of::<U256CallCols<u8>>()].borrow();
        (call.x_ptr.word * F::from_u32(4)).as_canonical_u32()
            + (call.x_ptr.hi.as_canonical_u32() << 16)
    };
    (0..trace.height())
        .map(|i| trace.row_slice(i).unwrap().to_vec())
        .filter(|row| row.iter().any(|v| *v != F::ZERO))
        .map(|row| {
            let x = call_ptr(&row);
            (row, x)
        })
        .collect()
}

/// Every single-column change of an honest row (by 1, -1, 256 and 2^16) that changes the
/// written `x` words is rejected, on every row of the chip.
fn single_column_forgeries_are_rejected(make: fn() -> MipsAir<F>) {
    let record = record();
    let air = make();
    let chip = Chip::new(make());
    let rows = honest_rows(&air, &record);
    assert!(!rows.is_empty());
    let mut tried = 0;
    for (honest, x_ptr) in rows.iter().step_by(7) {
        assert!(accepted(&chip, &air, honest, honest, *x_ptr), "honest row of {}", chip.name());
        let honest_out = outputs(&chip, honest, *x_ptr);
        for c in 0..honest.len() {
            for delta in [F::ONE, -F::ONE, F::from_u32(256), F::from_u32(1 << 16)] {
                let mut forged = honest.clone();
                forged[c] += delta;
                if outputs(&chip, &forged, *x_ptr) == honest_out {
                    continue;
                }
                tried += 1;
                assert!(
                    !accepted(&chip, &air, honest, &forged, *x_ptr),
                    "{}: column {c} + {delta} forges x at {x_ptr:#x}",
                    chip.name()
                );
            }
        }
    }
    assert!(tried > 0);
}

#[test]
fn copy_forgeries_are_rejected() {
    single_column_forgeries_are_rejected(|| MipsAir::U256Copy(U256CopyChip));
}

#[test]
fn swap_forgeries_are_rejected() {
    single_column_forgeries_are_rejected(|| MipsAir::U256Swap(U256SwapChip));
}

#[test]
fn revcopy_forgeries_are_rejected() {
    single_column_forgeries_are_rejected(|| MipsAir::U256RevCopy(U256RevCopyChip));
}

#[test]
fn set_forgeries_are_rejected() {
    single_column_forgeries_are_rejected(|| MipsAir::U256Set(U256SetChip));
}

#[test]
fn add_sub_forgeries_are_rejected() {
    single_column_forgeries_are_rejected(|| MipsAir::U256AddSub(U256AddSubChip));
    let record = record();
    let air = MipsAir::<F>::U256AddSub(U256AddSubChip);
    let chip = Chip::new(MipsAir::<F>::U256AddSub(U256AddSubChip));
    for (honest, x_ptr) in honest_rows(&air, &record) {
        let cols: &U256AddSubCols<F> = honest.as_slice().borrow();
        let r0 = cols.result[0];
        if r0[1] == F::ZERO {
            continue;
        }
        let mut forged = honest.clone();
        let fc: &mut U256AddSubCols<F> = core::borrow::BorrowMut::borrow_mut(forged.as_mut_slice());
        fc.result[0][0] += F::from_u32(256);
        fc.result[0][1] -= F::ONE;
        assert!(holds(&air, &forged), "the limb equations hold for a non-byte result");
        assert_ne!(outputs(&chip, &forged, x_ptr), outputs(&chip, &honest, x_ptr));
        assert!(!accepted(&chip, &air, &honest, &forged, x_ptr));
        return;
    }
    panic!("no row with a nonzero result byte 1");
}

#[test]
fn bitwise_forgeries_are_rejected() {
    single_column_forgeries_are_rejected(|| MipsAir::U256Bitwise(U256BitwiseChip));
}

#[test]
fn compare_forgeries_are_rejected() {
    single_column_forgeries_are_rejected(|| MipsAir::U256Compare(U256CompareChip));
    let record = record();
    let air = MipsAir::<F>::U256Compare(U256CompareChip);
    let chip = Chip::new(MipsAir::<F>::U256Compare(U256CompareChip));
    let mut flipped = 0;
    for (honest, x_ptr) in honest_rows(&air, &record) {
        let mut forged = honest.clone();
        let fc: &mut U256CompareCols<F> =
            core::borrow::BorrowMut::borrow_mut(forged.as_mut_slice());
        if fc.is_eq + fc.is_iszero != F::ZERO {
            continue;
        }
        fc.flag = F::ONE - fc.flag;
        let b = fc.borrow[15];
        fc.borrow[15] = F::ONE - b;
        fc.diff[15] += (F::ONE - b - b) * F::from_u32(1 << 16);
        if fc.is_slt + fc.is_sgt != F::ZERO {
            fc.borrow[15] = b;
            fc.diff[15] -= (F::ONE - b - b) * F::from_u32(1 << 16);
            fc.msb_x = F::ONE - fc.msb_x;
            fc.sign_differs = F::ONE - fc.sign_differs;
        }
        assert!(holds(&air, &forged), "the local equations hold for the flipped flag");
        assert!(!accepted(&chip, &air, &honest, &forged, x_ptr));
        flipped += 1;
    }
    assert!(flipped > 50);
}

/// The pointer columns `[word, hi, carry]` a forger can write for `ptr`, for both carries.
fn ptr_columns(ptr: u32) -> [[F; 3]; 2] {
    let word = F::from_u32(ptr & 0xFFFF) * F::from_u32(4).inverse();
    let hi = F::from_u32(ptr >> 16);
    [[word, hi, F::ZERO], [word, hi, F::ONE]]
}

/// Whether a row passes its constraints and every byte lookup it sends is in the tables.
fn row_valid(chip: &Chip<F, MipsAir<F>>, air: &MipsAir<F>, row: &[F]) -> bool {
    holds(air, row)
        && tuples(chip, row).iter().all(|t| t.1 != LookupKind::Byte || in_byte_table(&t.2))
}

/// A slot pointer at the registers, below `0x10000`, misaligned or ending above `0x7F00_0000`
/// fails the pointer checks, on `x` in every chip and on `y` in the chips that read it; the
/// lowest and highest accepted pointers pass them.
#[test]
fn register_misaligned_and_high_pointers_are_rejected() {
    let record = record();
    let bad = [0, 0x8, 0x7C, 0xFC, 0x100, 0xFFE0, 0x1_0002, 0x1_0001, 0x7EFF_FFE4, 0x7F00_0000];
    let good = [U256_WORD_MIN_ADDR, 0x1_FFE4, U256_WORD_MAX_ADDR];
    let chips: [(fn() -> MipsAir<F>, bool); 9] = [
        (|| MipsAir::U256Copy(U256CopyChip), true),
        (|| MipsAir::U256Swap(U256SwapChip), true),
        (|| MipsAir::U256RevCopy(U256RevCopyChip), true),
        (|| MipsAir::U256Set(U256SetChip), false),
        (|| MipsAir::U256AddSub(U256AddSubChip), true),
        (|| MipsAir::U256Bitwise(U256BitwiseChip), true),
        (|| MipsAir::U256Compare(U256CompareChip), true),
        (|| MipsAir::U256Shl(U256ShlChip), true),
        (|| MipsAir::U256Shr(U256ShrChip), true),
    ];
    for (make, has_y) in chips {
        let air = make();
        let chip = Chip::new(make());
        let rows = honest_rows(&air, &record);
        let honest = &rows[0].0;
        let offsets: &[usize] = if has_y { &[2, 5] } else { &[2] };
        for &at in offsets {
            for ptr in good {
                let mut row = honest.clone();
                let carry = usize::from((ptr & 0xFFFF) + 28 >= 1 << 16);
                row[at..at + 3].copy_from_slice(&ptr_columns(ptr)[carry]);
                assert!(row_valid(&chip, &air, &row), "{}: {ptr:#x} at {at}", chip.name());
            }
            for ptr in bad {
                for cols in ptr_columns(ptr) {
                    let mut row = honest.clone();
                    row[at..at + 3].copy_from_slice(&cols);
                    assert!(!row_valid(&chip, &air, &row), "{}: {ptr:#x} at {at}", chip.name());
                }
            }
        }
    }
}

#[test]
fn shl_forgeries_are_rejected() {
    single_column_forgeries_are_rejected(|| MipsAir::U256Shl(U256ShlChip));
}

#[test]
fn shr_forgeries_are_rejected() {
    single_column_forgeries_are_rejected(|| MipsAir::U256Shr(U256ShrChip));
}

/// Beyond the single-column changes: an amount of 256 or more taken as a shift by 0 (in both
/// chips), and a negative `x` shifted by `SAR` with zero fill, are rejected.
#[test]
fn shift_amount_and_sign_forgeries_are_rejected() {
    let record = record();
    let chips: [(fn() -> MipsAir<F>, bool); 2] = [
        (|| MipsAir::<F>::U256Shl(U256ShlChip), false),
        (|| MipsAir::<F>::U256Shr(U256ShrChip), true),
    ];
    for (make, right) in chips {
        let air = make();
        let chip = Chip::new(make());
        let mut big = 0;
        let mut signed = 0;
        for (honest, x_ptr) in honest_rows(&air, &record) {
            let cols: &U256ShiftCols<F> = honest.as_slice().borrow();
            let x: [u32; 8] = core::array::from_fn(|i| {
                u32::from_le_bytes(cols.x[i].prev_value.0.map(|b| b.as_canonical_u32() as u8))
            });
            let y: [u32; 8] = core::array::from_fn(|i| {
                u32::from_le_bytes(cols.y[i].access.value.0.map(|b| b.as_canonical_u32() as u8))
            });
            let set_result = |fc: &mut U256ShiftCols<F>, r: [u32; 8]| {
                for (i, w) in r.iter().enumerate() {
                    fc.result[i] = w.to_le_bytes().map(F::from_u8);
                }
            };
            if cols.is_small == F::ZERO {
                let mut forged = honest.clone();
                let fc: &mut U256ShiftCols<F> =
                    core::borrow::BorrowMut::borrow_mut(forged.as_mut_slice());
                fc.is_small = F::ONE;
                fc.high_sum_inv = F::ZERO;
                fc.byte_shift[0] = F::ONE;
                set_result(fc, x);
                assert!(!holds(&air, &forged));
                assert!(!accepted(&chip, &air, &honest, &forged, x_ptr));
                big += 1;
            }
            if right && cols.is_sar == F::ONE && cols.msb == F::ONE {
                let mut forged = honest.clone();
                let fc: &mut U256ShiftCols<F> =
                    core::borrow::BorrowMut::borrow_mut(forged.as_mut_slice());
                fc.msb = F::ZERO;
                fc.fill = F::ZERO;
                fc.fill_lo = F::ZERO;
                set_result(fc, u256_word_result(U256WordOp::Shr, &x, &y, 0));
                if outputs(&chip, &forged, x_ptr) != outputs(&chip, &honest, x_ptr) {
                    assert!(holds(&air, &forged), "the local equations hold for zero fill");
                    assert!(!accepted(&chip, &air, &honest, &forged, x_ptr));
                    signed += 1;
                }
            }
        }
        assert!(big > 5, "{big} large amounts");
        assert!(!right || signed > 5, "{signed} negative SAR rows");
    }
}
