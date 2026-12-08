//! The word-aligned loads: `LW` and `LL`.
//!
//! These are the most frequent memory opcodes and the cheapest: the offset must
//! be zero, so the chip witnesses none of the offset flags, and the loaded value
//! *is* `op_a`, so there is no separate `unsigned_mem_val` word either.

use std::{
    borrow::{Borrow, BorrowMut},
    mem::size_of,
};

use itertools::Itertools;
use p3_air::{Air, BaseAir, WindowAccess};
use p3_field::{PrimeCharacteristicRing, PrimeField32};
use p3_matrix::dense::RowMajorMatrix;
use zkm_core_executor::{
    events::{ByteRecord, MemInstrEvent},
    ExecutionRecord, Opcode, Program,
};
use zkm_derive::{AlignedBorrow, PicusAnnotations};
use zkm_pcs::{air::MachineAir, PicusInfo};

use crate::{
    air::{WordAirBuilder, ZKMCoreAirBuilder},
    memory::MemoryCols,
    utils::next_multiple_of_32,
    CoreChipError,
};

use super::common::{
    assert_word_aligned, eval_memory_common, generate_memory_trace, receive_memory_instruction,
    MemoryInstrCommonCols,
};

pub const NUM_LOAD_WORD_COLS: usize = size_of::<LoadWordColumns<u8>>();

/// A chip for the word-aligned load instructions.
#[derive(Default)]
pub struct LoadWordChip;

/// The column layout for `LW` and `LL`.
#[derive(AlignedBorrow, PicusAnnotations, Default, Debug, Clone, Copy)]
#[repr(C)]
pub struct LoadWordColumns<T> {
    /// The columns shared by all memory instructions.
    pub common: MemoryInstrCommonCols<T>,

    /// Memory consistency columns.  Loads are pure READS, so the read-only
    /// form is used: value and previous value are the SAME columns.
    pub memory_access: crate::memory::MemoryReadCols<T>,

    /// Whether this is a load word instruction.
    #[picus(selector)]
    pub is_lw: T,
    /// Whether this is a load linked instruction.
    #[picus(selector)]
    pub is_ll: T,
}

impl<F> BaseAir<F> for LoadWordChip {
    fn width(&self) -> usize {
        NUM_LOAD_WORD_COLS
    }
}

impl<AB> Air<AB> for LoadWordChip
where
    AB: ZKMCoreAirBuilder,
    AB::Var: Sized,
{
    /// Constrains one word-load row. Both selectors and their sum are boolean, so
    /// a real row has exactly one selector on; these opcodes write `op_a`, so
    /// `op_a_immutable = 0`.
    #[inline(never)]
    fn eval(&self, builder: &mut AB) {
        let main = builder.main();
        let local = main.current_slice();
        let local: &LoadWordColumns<AB::Var> = (*local).borrow();
        let common = &local.common;

        let is_real = local.is_lw + local.is_ll;
        builder.assert_bool(local.is_lw);
        builder.assert_bool(local.is_ll);
        builder.assert_bool(is_real.clone());

        eval_memory_common(builder, common, &local.memory_access, is_real.clone());
        assert_word_aligned(builder, common, is_real.clone());

        let not_a0 = AB::Expr::ONE - common.frame.op_a_0;
        builder.when(is_real.clone()).assert_word_eq(
            common.a_val().map(Into::into),
            local.memory_access.value().map(|x| x * not_a0.clone()),
        );

        let opcode = local.is_lw * Opcode::LW.as_field::<AB::F>()
            + local.is_ll * Opcode::LL.as_field::<AB::F>();

        receive_memory_instruction(builder, common, opcode, AB::Expr::ZERO, is_real);
    }
}

impl LoadWordChip {
    fn event_to_row<F: PrimeField32>(
        &self,
        event: &MemInstrEvent,
        cols: &mut LoadWordColumns<F>,
        blu: &mut impl ByteRecord,
        program: &zkm_core_executor::Program,
    ) {
        cols.common.populate(event, blu, program);
        let zkm_core_executor::events::MemoryRecordEnum::Read(read_record) = event.mem_access
        else {
            unreachable!("loads carry read records");
        };
        cols.memory_access.populate_trusted(read_record, blu);
        cols.is_lw = F::from_bool(matches!(event.opcode, Opcode::LW));
        cols.is_ll = F::from_bool(matches!(event.opcode, Opcode::LL));
        debug_assert!(matches!(event.opcode, Opcode::LW | Opcode::LL));
    }
}

impl<F: PrimeField32> MachineAir<F> for LoadWordChip {
    type Record = ExecutionRecord;
    type Program = Program;
    type Error = CoreChipError;

    fn name(&self) -> String {
        "LoadWord".to_string()
    }

    fn picus_info(&self) -> PicusInfo {
        LoadWordColumns::<u8>::picus_info()
    }

    fn num_rows(&self, input: &Self::Record) -> Option<usize> {
        Some(next_multiple_of_32(
            input.memory_load_word_events.len(),
            None,
            <Self as MachineAir<F>>::name(self).as_str(),
        ))
    }

    fn generate_trace(
        &self,
        input: &ExecutionRecord,
        output: &mut ExecutionRecord,
    ) -> Result<RowMajorMatrix<F>, Self::Error> {
        let padded_nb_rows = <Self as MachineAir<F>>::num_rows(self, input).unwrap();
        let (trace, blu_events) = generate_memory_trace(
            &input.memory_load_word_events,
            padded_nb_rows,
            NUM_LOAD_WORD_COLS,
            |event, row, blu: &mut zkm_core_executor::events::ByteLookupMap| {
                let cols: &mut LoadWordColumns<F> = row.borrow_mut();
                self.event_to_row(event, cols, blu, &input.program);
            },
            |_row| {},
        );
        output.add_byte_lookup_events_from_maps(blu_events.iter().collect_vec());
        Ok(trace)
    }

    fn included(&self, shard: &Self::Record) -> bool {
        !shard.memory_load_word_events.is_empty()
    }
}

#[cfg(test)]
mod tests {
    use std::borrow::BorrowMut;

    use p3_field::PrimeCharacteristicRing;
    use p3_koala_bear::KoalaBear;
    use zkm_core_executor::{
        events::ByteLookupMap, Executor, Instruction, Opcode, Program, Register, MAX_MEMORY,
    };
    use zkm_pcs::ZKMCoreOpts;

    use super::{LoadWordChip, LoadWordColumns, NUM_LOAD_WORD_COLS};

    type F = KoalaBear;
    type EF = p3_field::extension::QuinticTrinomialExtensionField<F>;

    /// The rows of `lw t1, 0(t0)` with `t0 = MAX_MEMORY - 4`, as the executor runs it, and
    /// with `t0` raised by 4 so that the address is `MAX_MEMORY`, the field's `p - 1`.
    fn rows() -> (Vec<F>, Vec<F>) {
        let program = Program::new(
            vec![
                Instruction::new(
                    Opcode::ADD,
                    Register::T0 as u8,
                    0,
                    MAX_MEMORY as u32 - 4,
                    false,
                    true,
                ),
                Instruction::new(
                    Opcode::LW,
                    Register::T1 as u8,
                    Register::T0 as u32,
                    0,
                    false,
                    true,
                ),
            ],
            0,
            0,
        );
        let mut runtime = Executor::new(program, ZKMCoreOpts::default());
        runtime.run().unwrap();
        let record = &runtime.records[0];
        let honest = record.memory_load_word_events[0];
        let mut top = honest;
        top.b += 4;
        top.b_record.value += 4;
        let row = |event| {
            let mut row = vec![F::ZERO; NUM_LOAD_WORD_COLS];
            let cols: &mut LoadWordColumns<F> = row.as_mut_slice().borrow_mut();
            LoadWordChip.event_to_row(&event, cols, &mut ByteLookupMap::default(), &record.program);
            row
        };
        (row(honest), row(top))
    }

    /// A load at `MAX_MEMORY - 4` satisfies the constraints; the same row at `MAX_MEMORY`
    /// does not, although the address is a canonical field element.
    #[test]
    fn a_load_at_max_memory_breaks_the_constraints() {
        let (below, top) = rows();
        let holds =
            |row: &[F]| zkm_pcs::constraints_hold_on_row::<F, EF, _>(&LoadWordChip, row, row, &[]);
        assert!(holds(&below));
        assert!(!holds(&top));
    }
}
