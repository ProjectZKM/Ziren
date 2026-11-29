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
    use p3_koala_bear::KoalaBear;
    use zkm_core_executor::{Executor, Instruction, Opcode, Program};
    use zkm_pcs::{
        air::LookupScope, debug_lookups_with_all_chips, koala_bear_poseidon2::KoalaBearPoseidon2,
        LookupKind, StarkMachine, ZKMCoreOpts,
    };

    use crate::{mips::MipsAir, utils::setup_logger};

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
}
