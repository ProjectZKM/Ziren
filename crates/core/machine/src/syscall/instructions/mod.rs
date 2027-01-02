use columns::NUM_SYSCALL_INSTR_COLS;
use p3_air::BaseAir;

pub mod air;
pub mod columns;
pub mod trace;

#[cfg(test)]
mod commit_chain_tests;

#[derive(Default)]
pub struct SyscallInstrsChip;

impl<F> BaseAir<F> for SyscallInstrsChip {
    fn width(&self) -> usize {
        NUM_SYSCALL_INSTR_COLS
    }
}

#[cfg(test)]
mod tests {
    use std::{
        borrow::{Borrow, BorrowMut},
        collections::BTreeSet,
        sync::Arc,
    };

    use p3_air::{BaseAir, PairCol};
    use p3_field::{
        extension::QuinticTrinomialExtensionField, PrimeCharacteristicRing, PrimeField32,
    };
    use p3_koala_bear::KoalaBear;
    use p3_matrix::{dense::RowMajorMatrix, Matrix};
    use strum::IntoEnumIterator;
    use zkm_core_executor::{
        events::{
            MemoryAccessPosition, MemoryReadRecord, MemoryRecordEnum, MemoryWriteRecord,
            SyscallEvent,
        },
        syscalls::{default_syscall_map, SyscallCode},
        ByteOpcode, ExecutionRecord, Executor, Instruction, Opcode, Program,
    };
    use zkm_pcs::{
        air::{LookupScope, MachineAir, ZKM_PROOF_NUM_PV_ELTS},
        constraints_hold_on_row, Chip, Lookup, LookupKind, ZKMCoreOpts,
    };

    use super::{columns::SyscallInstrColumns, SyscallInstrsChip};
    use crate::{mips::MipsAir, syscall::precompiles::sys_linux::NOP_SYSCALLS};

    type F = KoalaBear;
    type EF = QuinticTrinomialExtensionField<F>;

    /// The `SYSCALL` row of one call of `code` with arguments `a0`, `a1`.
    fn syscall_row(code: SyscallCode, a0: u32, a1: u32) -> Vec<F> {
        let program = Program::new(
            vec![
                Instruction::new(Opcode::ADD, 2, 0, code as u32, false, true),
                Instruction::new(Opcode::ADD, 4, 0, a0, false, true),
                Instruction::new(Opcode::ADD, 5, 0, a1, false, true),
                Instruction::new(Opcode::SYSCALL, 2, 4, 5, false, false),
            ],
            0,
            0,
        );
        let mut runtime = Executor::new(program, ZKMCoreOpts::default());
        runtime.run().unwrap();
        let record = runtime.records.iter().find(|r| !r.syscall_events.is_empty()).unwrap();
        let trace: RowMajorMatrix<F> =
            SyscallInstrsChip.generate_trace(record, &mut ExecutionRecord::default()).unwrap();
        (0..trace.height())
            .map(|i| trace.row_slice(i).unwrap().to_vec())
            .find(|row| {
                let cols: &SyscallInstrColumns<F> = row.as_slice().borrow();
                cols.is_real == F::ONE && cols.syscall_id == F::from_u32(code.lookup_id())
            })
            .unwrap()
    }

    fn holds(row: &[F]) -> bool {
        constraints_hold_on_row::<F, EF, _>(
            &SyscallInstrsChip,
            row,
            row,
            &[F::ZERO; ZKM_PROOF_NUM_PV_ELTS],
        )
    }

    /// The `(b, c)` operands of the U8Range lookups the row sends.
    fn u8_range_sends(row: &[F]) -> Vec<(F, F)> {
        let chip = Chip::<F, _>::new(SyscallInstrsChip);
        chip.sends()
            .iter()
            .filter(|lookup| {
                lookup.kind == LookupKind::Byte
                    && lookup.multiplicity.apply::<F, F>(&[], row) != F::ZERO
            })
            .map(|lookup| lookup.values.iter().map(|v| v.apply::<F, F>(&[], row)).collect())
            .filter(|values: &Vec<F>| values[0] == F::from_u8(ByteOpcode::U8Range as u8))
            .map(|values| (values[3], values[4]))
            .collect()
    }

    #[test]
    fn extra_cycles_are_byte_checked_on_an_honest_row() {
        let row = syscall_row(SyscallCode::SHA_EXTEND, 0x1_0000, 0);
        let cols: &SyscallInstrColumns<F> = row.as_slice().borrow();
        assert_eq!(cols.num_extra_cycles, F::from_u32(48));
        assert!(holds(&row));
        assert!(u8_range_sends(&row).contains(&(F::ONE, F::from_u32(48))));
    }

    /// The State step adds byte 3 of the incoming code to `clk`.  For a call with a table, a
    /// non-byte value there, including `p - 5`, which makes the State step `clk -> clk`,
    /// satisfies the row's local equations and is sent to the byte table, which cannot match
    /// it.  For a Linux call only zero satisfies the row.
    #[test]
    fn non_byte_extra_cycles_are_rejected() {
        for forged in [-F::from_u32(5), F::from_u32(256), F::from_u32(1 << 20)] {
            assert!(forged.as_canonical_u32() > 255);

            let mut row = syscall_row(SyscallCode::SHA_EXTEND, 0x1_0000, 0);
            let cols: &mut SyscallInstrColumns<F> = row.as_mut_slice().borrow_mut();
            cols.frame.op_a_access.prev_value[3] = forged;
            cols.frame.op_a_access.access.value[3] = forged;
            cols.op_a_value[3] = forged;
            cols.num_extra_cycles = forged;
            cols.syscall_id =
                F::from_u32(SyscallCode::SHA_EXTEND.syscall_id()) + forged * F::from_u32(1 << 16);
            assert!(holds(&row), "local equations, extra = {forged}");
            assert!(
                u8_range_sends(&row).contains(&(F::ONE, forged)),
                "extra = {forged} is not sent to the byte table"
            );

            let mut row = syscall_row(SyscallCode::SYS_FCNTL, 1, 1);
            let cols: &mut SyscallInstrColumns<F> = row.as_mut_slice().borrow_mut();
            assert_eq!(cols.is_sys_linux, F::ONE);
            cols.frame.op_a_access.prev_value[3] = forged;
            cols.num_extra_cycles = forged;
            cols.syscall_id =
                F::from_u32(SyscallCode::SYS_FCNTL.syscall_id()) + forged * F::from_u32(1 << 16);
            assert!(!holds(&row), "Linux call, extra = {forged}");
        }
    }

    /// The rows of `SYSCALL` instructions that read `codes` in `$v0`, with both arguments zero,
    /// as the trace generator fills them for a call the executor accepts.
    fn rows_of_codes(codes: &[u32]) -> Vec<Vec<F>> {
        let program = Arc::new(Program::new(
            vec![Instruction::new(Opcode::SYSCALL, 2, 4, 5, false, false)],
            0,
            0,
        ));
        let shard = 1;
        let read = |timestamp| {
            Some(MemoryRecordEnum::Read(MemoryReadRecord {
                shard,
                timestamp,
                prev_shard: shard,
                ..zero_read()
            }))
        };
        let mut record = ExecutionRecord::new(program);
        record.syscall_events = codes
            .iter()
            .map(|&code| {
                let [_, byte1, _, cycles] = code.to_le_bytes();
                let id = code & 0xffff;
                let is = |call: SyscallCode| id == call.syscall_id();
                // The row of an `ENTER_UNCONSTRAINED` is emitted when the block exits.
                let (value, lookup_id) = if is(SyscallCode::ENTER_UNCONSTRAINED) {
                    (0, SyscallCode::EXIT_UNCONSTRAINED.lookup_id())
                } else {
                    (if byte1 == 0 { code } else { 0 }, id | (cycles as u32) << 16)
                };
                let halts = is(SyscallCode::HALT) || is(SyscallCode::SYS_EXT_GROUP);
                SyscallEvent {
                    pc: 0,
                    next_pc: if halts { 0 } else { 4 },
                    recv_next_pc: 4,
                    shard,
                    clk: 100,
                    a_record: MemoryWriteRecord {
                        value,
                        shard,
                        timestamp: 100 + MemoryAccessPosition::A as u32,
                        prev_value: code,
                        prev_shard: shard,
                        prev_timestamp: 0,
                    },
                    a_record_is_real: true,
                    syscall_id: lookup_id,
                    arg1: 0,
                    arg2: 0,
                    is_instruction: 1,
                    b_record: read(100 + MemoryAccessPosition::B as u32).into(),
                    c_record: read(100 + MemoryAccessPosition::C as u32).into(),
                }
            })
            .collect();
        let trace: RowMajorMatrix<F> =
            SyscallInstrsChip.generate_trace(&record, &mut ExecutionRecord::default()).unwrap();
        (0..codes.len()).map(|i| trace.row_slice(i).unwrap().to_vec()).collect()
    }

    fn zero_read() -> MemoryReadRecord {
        MemoryReadRecord { value: 0, shard: 0, timestamp: 0, prev_shard: 0, prev_timestamp: 0 }
    }

    /// The lookup ids some chip receives, from the instruction or from `SyscallPrecompile`: the
    /// constants of the precompile and 256-bit word chips, one for each call a chip proves, and
    /// the Linux calls `SysLinux` decodes.
    fn received_lookup_ids() -> BTreeSet<u32> {
        let mut ids = BTreeSet::new();
        for chip in MipsAir::<F>::chips() {
            // `SyscallCore` passes the id on, and `SysLinux` decodes it from a column.
            if ["SyscallCore", "SysLinux"].contains(&chip.name().as_str()) {
                continue;
            }
            for lookup in chip.receives().iter().filter(|l| is_local_syscall(l)) {
                // A constant, or a linear form in the call selectors, of which at most one is
                // set: its values are those on the rows with one selector set, and its
                // constant term if that is a call's id.
                let id = &lookup.values[2];
                let constant = id.constant_term();
                if constant != F::ZERO || id.column_weights().is_empty() {
                    ids.insert(constant.as_canonical_u32());
                }
                for (column, _) in id.column_weights() {
                    let PairCol::Main(column) = *column else { panic!("a preprocessed id") };
                    let mut row = vec![F::ZERO; BaseAir::<F>::width(&chip.air)];
                    row[column] = F::ONE;
                    ids.insert(id.apply::<F, F>(&[], &row).as_canonical_u32());
                }
            }
        }
        let decoded = [
            SyscallCode::SYS_MMAP,
            SyscallCode::SYS_MMAP2,
            SyscallCode::SYS_CLONE,
            SyscallCode::SYS_EXT_GROUP,
            SyscallCode::SYS_BRK,
            SyscallCode::SYS_FCNTL,
            SyscallCode::SYS_READ,
            SyscallCode::SYS_WRITE,
        ];
        ids.extend(decoded.iter().chain(&NOP_SYSCALLS).map(|code| *code as u32));
        ids
    }

    fn is_local_syscall(lookup: &Lookup<F>) -> bool {
        matches!(lookup.kind, LookupKind::Syscall | LookupKind::SyscallHalves)
            && lookup.scope == LookupScope::Local
    }

    /// The code byte combinations whose row satisfies the chip and, if it sends the call to a
    /// table, is received by a chip that proves it.
    fn accepted(codes: &[u32]) -> BTreeSet<u32> {
        let received = received_lookup_ids();
        let chip = Chip::<F, _>::new(SyscallInstrsChip);
        let sends: Vec<_> = chip.sends().iter().filter(|l| is_local_syscall(l)).collect();
        assert_eq!(sends.len(), 1);
        let rows = rows_of_codes(codes);
        codes
            .iter()
            .zip(&rows)
            .filter(|(_, row)| {
                let sent = sends[0].multiplicity.apply::<F, F>(&[], row) != F::ZERO;
                let id = sends[0].values[2].apply::<F, F>(&[], row).as_canonical_u32();
                holds(row) && (!sent || received.contains(&id))
            })
            .map(|(code, _)| *code)
            .collect()
    }

    /// The codes the executor has a handler for.
    fn executor_codes() -> BTreeSet<u32> {
        default_syscall_map().keys().map(|code| *code as u32).collect()
    }

    #[test]
    fn every_code_of_the_executor_is_accepted() {
        let codes = executor_codes();
        for code in SyscallCode::iter() {
            let unhandled = [SyscallCode::SYS_LINUX, SyscallCode::UNIMPLEMENTED].contains(&code);
            assert_eq!(codes.contains(&(code as u32)), !unhandled, "{code}");
        }
        assert_eq!(accepted(&codes.iter().copied().collect::<Vec<_>>()), codes);
    }

    /// Of every code with an altered byte 3 or table byte, only those that are again a call of
    /// the executor are accepted.
    #[test]
    fn altered_cycle_and_table_bytes_are_refused() {
        let codes = executor_codes();
        let altered: Vec<u32> = codes
            .iter()
            .flat_map(|code| {
                let other_cycles =
                    (0..=255).map(move |byte| (code & 0x00ff_ffff) | (byte as u32) << 24);
                let other_table =
                    (0..=255).map(move |byte| (code & 0xff00_ffff) | (byte as u32) << 16);
                other_cycles.chain(other_table)
            })
            .filter(|code| !codes.contains(code))
            .collect();
        assert_eq!(accepted(&altered), BTreeSet::new());
    }

    /// The chip and the receiving chips accept a code exactly when the executor does, over the
    /// identifiers around both ranges in use.
    #[test]
    fn accepted_codes_are_those_of_the_executor() {
        let codes: Vec<u32> = (0..0x200)
            .chain(3900..4500)
            .flat_map(|id| {
                [0u32, 1, 2].into_iter().flat_map(move |table| {
                    [0u32, 1, 47, 48, 255]
                        .into_iter()
                        .map(move |cycles| id | table << 16 | cycles << 24)
                })
            })
            .collect();
        assert_eq!(accepted(&codes), executor_codes());
    }

    /// An identifier the chip handles itself is not also sent to a table, a halt included: the
    /// row is refused here, and no chip receives the identifier.
    #[test]
    fn local_identifiers_are_not_sent_to_a_table() {
        let received = received_lookup_ids();
        for code in [
            SyscallCode::HALT,
            SyscallCode::WRITE,
            SyscallCode::ENTER_UNCONSTRAINED,
            SyscallCode::EXIT_UNCONSTRAINED,
            SyscallCode::SYSHINTLEN,
            SyscallCode::SYSHINTREAD,
            SyscallCode::SYSVERIFY,
            SyscallCode::COMMIT,
            SyscallCode::COMMIT_DEFERRED_PROOFS,
            SyscallCode::VERIFY_ZKM_PROOF,
        ] {
            let rows = rows_of_codes(&[code as u32, code as u32 | 1 << 16]);
            assert!(holds(&rows[0]), "{code}");
            assert!(!holds(&rows[1]), "{code} with the table byte set");
            assert!(!received.contains(&code.lookup_id()), "{code}");
        }
        // `exit_group` is a Linux call: with the table byte set, it is two kinds of call.
        assert!(!holds(&rows_of_codes(&[SyscallCode::SYS_EXT_GROUP as u32 | 1 << 16])[0]));
    }
}
