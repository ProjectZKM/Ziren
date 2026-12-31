use core::borrow::Borrow;
#[cfg(target_os = "zkvm")]
use itertools::Itertools;
use p3_air::{Air, BaseAir, WindowAccess};
use p3_field::{Field, PrimeCharacteristicRing, PrimeField32};
#[cfg(feature = "sys")]
use p3_koala_bear::KoalaBear;
use p3_matrix::dense::RowMajorMatrix;
use p3_maybe_rayon::prelude::*;
use std::borrow::BorrowMut;
use zkm_core_machine::utils::next_multiple_of_32_rows;
use zkm_derive::AlignedBorrow;
use zkm_pcs::air::MachineAir;

use crate::{builder::ZKMRecursionAirBuilder, *};

#[derive(Default)]
pub struct SelectChip;

pub const SELECT_COLS: usize = core::mem::size_of::<SelectCols<u8>>();

#[derive(AlignedBorrow, Debug, Clone, Copy)]
#[repr(C)]
pub struct SelectCols<F: Copy> {
    pub vals: SelectIo<F>,
}

pub const SELECT_PREPROCESSED_COLS: usize = core::mem::size_of::<SelectPreprocessedCols<u8>>();

#[derive(AlignedBorrow, Debug, Clone, Copy)]
#[repr(C)]
pub struct SelectPreprocessedCols<F: Copy> {
    pub is_real: F,
    pub addrs: SelectIo<Address<F>>,
    pub mult1: F,
    pub mult2: F,
}

impl<F: Field> BaseAir<F> for SelectChip {
    fn width(&self) -> usize {
        SELECT_COLS
    }

    fn preprocessed_width(&self) -> usize {
        SELECT_PREPROCESSED_COLS
    }
}

impl<F: PrimeField32> MachineAir<F> for SelectChip {
    type Record = ExecutionRecord<F>;

    type Program = crate::RecursionProgram<F>;

    type Error = crate::RecursionChipError;

    fn name(&self) -> String {
        "Select".to_string()
    }

    fn preprocessed_num_rows(&self, program: &Self::Program, instrs_len: usize) -> Option<usize> {
        Some(next_multiple_of_32_rows(
            instrs_len,
            program.fixed_rows(self),
            <SelectChip as MachineAir<F>>::name(self).as_str(),
        ))
    }

    #[cfg(not(feature = "sys"))]
    fn generate_preprocessed_trace(&self, program: &Self::Program) -> Option<RowMajorMatrix<F>> {
        let instrs = program
            .iter_instructions()
            .filter_map(|instruction| match instruction {
                Instruction::Select(x) => Some(x),
                _ => None,
            })
            .collect::<Vec<_>>();

        let padded_nb_rows = self.preprocessed_num_rows(program, instrs.len()).unwrap();
        let mut values = vec![F::ZERO; padded_nb_rows * SELECT_PREPROCESSED_COLS];

        let populate_len = instrs.len() * SELECT_PREPROCESSED_COLS;
        values[..populate_len].par_chunks_mut(SELECT_PREPROCESSED_COLS).zip_eq(instrs).for_each(
            |(row, instr)| {
                let SelectInstr { addrs, mult1, mult2 } = instr;
                let access: &mut SelectPreprocessedCols<_> = row.borrow_mut();
                *access = SelectPreprocessedCols {
                    is_real: F::ONE,
                    addrs: addrs.to_owned(),
                    mult1: mult1.to_owned(),
                    mult2: mult2.to_owned(),
                };
            },
        );

        Some(RowMajorMatrix::new(values, SELECT_PREPROCESSED_COLS))
    }

    #[cfg(feature = "sys")]
    fn generate_preprocessed_trace(&self, program: &Self::Program) -> Option<RowMajorMatrix<F>> {
        assert_eq!(
            std::any::TypeId::of::<F>(),
            std::any::TypeId::of::<KoalaBear>(),
            "generate_trace only supports KoalaBear field"
        );

        let instrs = unsafe {
            std::mem::transmute::<Vec<&SelectInstr<F>>, Vec<&SelectInstr<KoalaBear>>>(
                program
                    .iter_instructions()
                    .filter_map(|instruction| match instruction {
                        Instruction::Select(x) => Some(x),
                        _ => None,
                    })
                    .collect::<Vec<_>>(),
            )
        };

        let padded_nb_rows = self.preprocessed_num_rows(program, instrs.len()).unwrap();
        let mut values = vec![KoalaBear::ZERO; padded_nb_rows * SELECT_PREPROCESSED_COLS];

        let populate_len = instrs.len() * SELECT_PREPROCESSED_COLS;
        values[..populate_len].par_chunks_mut(SELECT_PREPROCESSED_COLS).zip_eq(instrs).for_each(
            |(row, instr)| {
                let cols: &mut SelectPreprocessedCols<_> = row.borrow_mut();
                unsafe {
                    crate::sys::select_instr_to_row_koalabear(instr, cols);
                }
            },
        );

        Some(RowMajorMatrix::new(
            unsafe { std::mem::transmute::<Vec<KoalaBear>, Vec<F>>(values) },
            SELECT_PREPROCESSED_COLS,
        ))
    }

    fn generate_dependencies(
        &self,
        _: &Self::Record,
        _: &mut Self::Record,
    ) -> Result<(), Self::Error> {
        Ok(())
    }

    fn num_rows(&self, input: &Self::Record) -> Option<usize> {
        let events = &input.select_events;
        Some(next_multiple_of_32_rows(
            events.len(),
            input.fixed_rows(self),
            <SelectChip as MachineAir<F>>::name(self).as_str(),
        ))
    }

    #[cfg(not(feature = "sys"))]
    fn generate_trace(
        &self,
        input: &Self::Record,
        _: &mut Self::Record,
    ) -> Result<RowMajorMatrix<F>, Self::Error> {
        let events = &input.select_events;
        let padded_nb_rows = self.num_rows(input).unwrap();

        let mut values = vec![F::ZERO; padded_nb_rows * SELECT_COLS];

        let populate_len = events.len() * SELECT_COLS;
        values[..populate_len].par_chunks_mut(SELECT_COLS).zip_eq(events).for_each(
            |(row, &vals)| {
                let cols: &mut SelectCols<_> = row.borrow_mut();
                *cols = SelectCols { vals };
            },
        );

        Ok(RowMajorMatrix::new(values, SELECT_COLS))
    }

    #[cfg(feature = "sys")]
    fn generate_trace(
        &self,
        input: &Self::Record,
        _: &mut Self::Record,
    ) -> Result<RowMajorMatrix<F>, Self::Error> {
        assert_eq!(
            std::any::TypeId::of::<F>(),
            std::any::TypeId::of::<KoalaBear>(),
            "generate_trace only supports KoalaBear field"
        );

        let padded_nb_rows = self.num_rows(input).unwrap();

        let events = unsafe {
            std::mem::transmute::<&Vec<SelectIo<F>>, &Vec<SelectIo<KoalaBear>>>(
                &input.select_events,
            )
        };
        let mut values = vec![KoalaBear::ZERO; padded_nb_rows * SELECT_COLS];

        let populate_len = events.len() * SELECT_COLS;
        values[..populate_len].par_chunks_mut(SELECT_COLS).zip_eq(events).for_each(
            |(row, &vals)| {
                let cols: &mut SelectCols<_> = row.borrow_mut();
                unsafe {
                    crate::sys::select_event_to_row_koalabear(&vals, cols);
                }
            },
        );

        Ok(RowMajorMatrix::new(
            unsafe { std::mem::transmute::<Vec<KoalaBear>, Vec<_>>(values) },
            SELECT_COLS,
        ))
    }

    fn included(&self, _record: &Self::Record) -> bool {
        true
    }
}

impl<AB> Air<AB> for SelectChip
where
    AB: ZKMRecursionAirBuilder,
{
    fn eval(&self, builder: &mut AB) {
        let main = builder.main();
        let local = main.current_slice();
        let local: &SelectCols<AB::Var> = (*local).borrow();
        let prep = builder.preprocessed().clone();
        let prep_local = prep.current_slice();
        let prep_local: &SelectPreprocessedCols<AB::Var> = (*prep_local).borrow();

        builder.assert_bool(local.vals.bit);
        builder.receive_single(prep_local.addrs.bit, local.vals.bit, prep_local.is_real);
        builder.receive_single(prep_local.addrs.in1, local.vals.in1, prep_local.is_real);
        builder.receive_single(prep_local.addrs.in2, local.vals.in2, prep_local.is_real);
        builder.send_single(prep_local.addrs.out1, local.vals.out1, prep_local.mult1);
        builder.send_single(prep_local.addrs.out2, local.vals.out2, prep_local.mult2);
        builder.assert_eq(
            local.vals.out1,
            local.vals.bit * local.vals.in2 + (AB::Expr::ONE - local.vals.bit) * local.vals.in1,
        );
        builder.assert_eq(
            local.vals.out2,
            local.vals.bit * local.vals.in1 + (AB::Expr::ONE - local.vals.bit) * local.vals.in2,
        );
    }
}

#[cfg(test)]
mod tests {
    use machine::tests::run_recursion_test_machines;
    use p3_field::PrimeCharacteristicRing;
    use p3_koala_bear::KoalaBear;
    use p3_matrix::dense::RowMajorMatrix;

    use rand::{rngs::StdRng, Rng, SeedableRng};
    use zkm_pcs::{koala_bear_poseidon2::KoalaBearPoseidon2, StarkGenericConfig};

    use super::*;

    use crate::runtime::instruction as instr;

    #[test]
    fn generate_trace() {
        type F = KoalaBear;

        let shard = ExecutionRecord {
            select_events: vec![
                SelectIo {
                    bit: F::ONE,
                    out1: F::from_u32(5),
                    out2: F::from_u32(3),
                    in1: F::from_u32(3),
                    in2: F::from_u32(5),
                },
                SelectIo {
                    bit: F::ZERO,
                    out1: F::from_u32(5),
                    out2: F::from_u32(3),
                    in1: F::from_u32(5),
                    in2: F::from_u32(3),
                },
            ],
            ..Default::default()
        };
        let chip = SelectChip;
        let trace: RowMajorMatrix<F> =
            chip.generate_trace(&shard, &mut ExecutionRecord::default()).unwrap();
        println!("{:?}", trace.values)
    }

    /// A bit of one half makes both outputs the mean of the inputs, whichever
    /// way they are ordered. The chip rejects it.
    #[test]
    fn a_select_bit_that_is_not_boolean_is_rejected() {
        use p3_field::Field;
        type F = KoalaBear;

        let half = F::TWO.inverse();
        let (in1, in2) = (F::from_u32(3), F::from_u32(5));
        let mean = half * (in1 + in2);
        let program = |bit: F, out1: F, out2: F| {
            RecursionProgram::new(
                crate::RawProgram::from_linear(vec![
                    instr::mem_single(MemAccessKind::Write, 1, 0, bit),
                    instr::mem_single(MemAccessKind::Write, 1, 3, in1),
                    instr::mem_single(MemAccessKind::Write, 1, 4, in2),
                    instr::select(1, 1, 0, 1, 2, 3, 4),
                    instr::mem_single(MemAccessKind::Read, 1, 1, out1),
                    instr::mem_single(MemAccessKind::Read, 1, 2, out2),
                ]),
                0,
                Vec::new(),
                None,
            )
        };
        machine::tests::try_recursion_test_machines(program(F::ONE, in2, in1)).unwrap();

        let forged = program(half, mean, mean);
        let result = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            machine::tests::try_recursion_test_machines(forged)
        }));
        assert!(!matches!(result, Ok(Ok(()))), "a select bit of one half was accepted");
    }

    #[test]
    pub fn prove_select() {
        type SC = KoalaBearPoseidon2;
        type F = <SC as StarkGenericConfig>::Val;

        let mut rng = StdRng::seed_from_u64(0xDEADBEEF);
        let mut addr = 0;

        let instructions = (0..1000)
            .flat_map(|_| {
                let in1: F = F::from_u64(rng.gen::<u64>());
                let in2: F = F::from_u64(rng.gen::<u64>());
                let bit = F::from_bool(rng.gen_bool(0.5));
                assert_eq!(bit * (bit - F::ONE), F::ZERO);

                let (out1, out2) = if bit == F::ONE { (in2, in1) } else { (in1, in2) };
                let alloc_size = 5;
                let a = (0..alloc_size).map(|x| x + addr).collect::<Vec<_>>();
                addr += alloc_size;
                [
                    instr::mem_single(MemAccessKind::Write, 1, a[0], bit),
                    instr::mem_single(MemAccessKind::Write, 1, a[3], in1),
                    instr::mem_single(MemAccessKind::Write, 1, a[4], in2),
                    instr::select(1, 1, a[0], a[1], a[2], a[3], a[4]),
                    instr::mem_single(MemAccessKind::Read, 1, a[1], out1),
                    instr::mem_single(MemAccessKind::Read, 1, a[2], out2),
                ]
            })
            .collect::<Vec<Instruction<F>>>();

        let program = RecursionProgram::new(
            crate::RawProgram::from_linear(instructions),
            0,
            Vec::new(),
            None,
        );

        run_recursion_test_machines(program);
    }
}
