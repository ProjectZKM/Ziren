mod air;
mod columns;
mod trace;

pub use columns::*;
use p3_air::BaseAir;

#[derive(Default)]
pub struct JumpChip;

impl<F> BaseAir<F> for JumpChip {
    fn width(&self) -> usize {
        NUM_JUMP_COLS
    }
}

#[cfg(test)]
mod tests {
    use std::borrow::{Borrow, BorrowMut};

    use p3_field::{extension::QuinticTrinomialExtensionField, PrimeCharacteristicRing};
    use p3_koala_bear::KoalaBear;
    use p3_matrix::{dense::RowMajorMatrix, Matrix};
    use zkm_core_executor::{ExecutionRecord, Executor, Instruction, Opcode, Program};
    use zkm_pcs::{
        air::{LookupScope, MachineAir, ZKM_PROOF_NUM_PV_ELTS},
        constraints_hold_on_row, debug_lookups_with_all_chips,
        koala_bear_poseidon2::KoalaBearPoseidon2,
        LookupKind, StarkMachine, Word, ZKMCoreOpts,
    };

    use super::{JumpChip, JumpColumns};
    use crate::{memory::RegisterCols, mips::MipsAir, utils::setup_logger};

    /// A `jr` with no link register writes nothing, so the link range check
    /// covers the zero the register holds, not the return pc.  With code at
    /// or above `2^24` the two have different top bytes.
    #[test]
    fn jump_without_link_balances_the_byte_bus_above_2_24() {
        setup_logger();
        let base = 0x0100_0000;
        let instructions = vec![
            Instruction::new(Opcode::ADD, 8, 0, base + 12, false, true),
            Instruction::new(Opcode::Jump, 0, 8, 0, false, true),
            Instruction::new(Opcode::ADD, 9, 0, 1, false, true),
            Instruction::new(Opcode::ADD, 10, 0, 2, false, true),
        ];
        let program = Program::new(instructions, base, base);
        let mut runtime = Executor::new(program.clone(), ZKMCoreOpts::default());
        runtime.run().unwrap();
        let machine: StarkMachine<KoalaBearPoseidon2, MipsAir<KoalaBear>> =
            MipsAir::machine(KoalaBearPoseidon2::new());
        let (pkey, _) = machine.setup(&program);
        machine.generate_dependencies(&mut runtime.records, &ZKMCoreOpts::default(), None).unwrap();
        assert!(!runtime.records[0].jump_events.is_empty());
        for shard in runtime.records {
            assert!(debug_lookups_with_all_chips::<KoalaBearPoseidon2, MipsAir<KoalaBear>>(
                &machine,
                &pkey,
                &[shard],
                vec![LookupKind::Byte],
                LookupScope::Local,
            ));
        }
    }

    /// A register jump to address 0 would end execution the way a halt does,
    /// so a jump row whose target is 0 must not satisfy the chip.
    #[test]
    fn jump_to_address_zero_is_rejected() {
        type F = KoalaBear;
        let base = 0x1000;
        let instructions = vec![
            Instruction::new(Opcode::ADD, 8, 0, base + 12, false, true),
            Instruction::new(Opcode::Jump, 0, 8, 0, false, true),
            Instruction::new(Opcode::ADD, 9, 0, 1, false, true),
            Instruction::new(Opcode::ADD, 10, 0, 2, false, true),
        ];
        let mut runtime =
            Executor::new(Program::new(instructions, base, base), ZKMCoreOpts::default());
        runtime.run().unwrap();
        let record = runtime.records.iter().find(|r| !r.jump_events.is_empty()).unwrap();
        let trace: RowMajorMatrix<F> =
            JumpChip.generate_trace(record, &mut ExecutionRecord::default()).unwrap();
        let mut row = (0..trace.height())
            .map(|i| trace.row_slice(i).unwrap().to_vec())
            .find(|row| {
                let cols: &JumpColumns<F> = row.as_slice().borrow();
                cols.is_jump == F::ONE
            })
            .unwrap();
        let holds = |row: &[F]| {
            constraints_hold_on_row::<F, QuinticTrinomialExtensionField<F>, _>(
                &JumpChip,
                row,
                row,
                &[F::ZERO; ZKM_PROOF_NUM_PV_ELTS],
            )
        };
        assert!(holds(&row));

        let cols: &mut JumpColumns<F> = row.as_mut_slice().borrow_mut();
        cols.next_next_pc = Word::from(0u32);
        *cols.frame.op_b_access.value_mut() = Word::from(0u32);
        assert!(!holds(&row));
    }
}
