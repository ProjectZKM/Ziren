use crate::{
    air::MemoryAirBuilder,
    memory::{value_as_limbs, MemoryCols, MemoryReadCols, MemoryWriteCols},
    operations::{field::field_op::FieldOpCols, KoalaBearWordRangeChecker, PtrRangeOperation},
    utils::{limbs_from_access, next_multiple_of_32, pad_rows, words_to_bytes_le},
    CoreChipError,
};
use zkm_derive::PicusAnnotations;
use zkm_pcs::PicusInfo;

use num::{BigUint, One};
use p3_air::{Air, AirBuilder, BaseAir, WindowAccess};
use p3_field::PrimeCharacteristicRing;
use p3_field::PrimeField32;
use p3_matrix::dense::RowMajorMatrix;
use std::{
    borrow::{Borrow, BorrowMut},
    mem::size_of,
};
use typenum::Unsigned;
use zkm_core_executor::{
    events::{ByteRecord, FieldOperation, PrecompileEvent},
    syscalls::SyscallCode,
    ExecutionRecord, Program, Register,
};
use zkm_curves::{
    params::{NumLimbs, NumWords},
    uint256::U256Field,
};
use zkm_derive::AlignedBorrow;
use zkm_pcs::{
    air::{BaseAirBuilder, LookupScope, MachineAir, Polynomial, ZKMAirBuilder},
    MachineRecord,
};

/// The number of columns in the U256x2048MulCols.
const NUM_COLS: usize = size_of::<U256x2048MulCols<u8>>();

#[derive(Default)]
pub struct U256x2048MulChip;

impl U256x2048MulChip {
    pub const fn new() -> Self {
        Self
    }
}
type WordsFieldElement = <U256Field as NumWords>::WordsFieldElement;
const WORDS_FIELD_ELEMENT: usize = WordsFieldElement::USIZE;
const LO_REGISTER: u32 = Register::A2 as u32;
const HI_REGISTER: u32 = Register::A3 as u32;

/// A set of columns for the U256x2048Mul operation.
#[derive(PicusAnnotations, Debug, Clone, AlignedBorrow)]
#[repr(C)]
pub struct U256x2048MulCols<T> {
    /// The shard number of the syscall.
    pub shard: T,

    /// The clock cycle of the syscall.
    pub clk: T,

    /// The pointer to the first input.
    pub a_ptr: T,

    /// The pointer to the second input.
    pub b_ptr: T,

    pub lo_ptr: T,
    pub hi_ptr: T,

    pub lo_ptr_memory: MemoryReadCols<T>,
    pub hi_ptr_memory: MemoryReadCols<T>,

    pub lo_ptr_range_checker: KoalaBearWordRangeChecker<T>,
    pub hi_ptr_range_checker: KoalaBearWordRangeChecker<T>,

    /// The range checks of the four pointers, each to the bytes of its memory columns.
    pub a_ptr_range: PtrRangeOperation<T>,
    pub b_ptr_range: PtrRangeOperation<T>,
    pub lo_ptr_range: PtrRangeOperation<T>,
    pub hi_ptr_range: PtrRangeOperation<T>,

    // Memory columns.
    pub a_memory: [MemoryReadCols<T>; WORDS_FIELD_ELEMENT],
    pub b_memory: [MemoryReadCols<T>; WORDS_FIELD_ELEMENT * 8],
    pub lo_memory: [MemoryWriteCols<T>; WORDS_FIELD_ELEMENT * 8],
    pub hi_memory: [MemoryWriteCols<T>; WORDS_FIELD_ELEMENT],

    // Output values. We compute (x * y) % 2^2048 and (x * y) / 2^2048.
    pub a_mul_b1: FieldOpCols<T, U256Field>,
    pub ab2_plus_carry: FieldOpCols<T, U256Field>,
    pub ab3_plus_carry: FieldOpCols<T, U256Field>,
    pub ab4_plus_carry: FieldOpCols<T, U256Field>,
    pub ab5_plus_carry: FieldOpCols<T, U256Field>,
    pub ab6_plus_carry: FieldOpCols<T, U256Field>,
    pub ab7_plus_carry: FieldOpCols<T, U256Field>,
    pub ab8_plus_carry: FieldOpCols<T, U256Field>,
    pub is_real: T,
}

impl<F: PrimeField32> MachineAir<F> for U256x2048MulChip {
    type Record = ExecutionRecord;
    type Program = Program;
    type Error = CoreChipError;

    fn name(&self) -> String {
        "U256XU2048Mul".to_string()
    }

    fn picus_info(&self) -> PicusInfo {
        U256x2048MulCols::<u8>::picus_info()
    }

    fn num_rows(&self, input: &Self::Record) -> Option<usize> {
        let nb_rows = next_multiple_of_32(
            input.get_precompile_events(SyscallCode::U256XU2048_MUL).len(),
            None,
            <Self as MachineAir<F>>::name(self).as_str(),
        );
        Some(nb_rows)
    }

    fn generate_trace(
        &self,
        input: &ExecutionRecord,
        output: &mut ExecutionRecord,
    ) -> Result<RowMajorMatrix<F>, Self::Error> {
        let rows_and_records = input
            .get_precompile_events(SyscallCode::U256XU2048_MUL)
            .chunks(1)
            .map(|events| {
                let mut records = ExecutionRecord::default();
                let mut new_byte_lookup_events = Vec::new();

                let rows = events
                    .iter()
                    .map(|(_, event)| {
                        let event = if let PrecompileEvent::U256xU2048Mul(event) = event {
                            event
                        } else {
                            unreachable!()
                        };
                        let mut row: [F; NUM_COLS] = [F::ZERO; NUM_COLS];
                        let cols: &mut U256x2048MulCols<F> = row.as_mut_slice().borrow_mut();

                        cols.is_real = F::ONE;
                        cols.shard = F::from_u32(event.shard);
                        cols.clk = F::from_u32(event.clk);
                        cols.a_ptr = F::from_u32(event.a_ptr);
                        cols.b_ptr = F::from_u32(event.b_ptr);
                        cols.lo_ptr = F::from_u32(event.lo_ptr);
                        cols.hi_ptr = F::from_u32(event.hi_ptr);
                        for (range, ptr, words) in [
                            (&mut cols.a_ptr_range, event.a_ptr, cols.a_memory.len()),
                            (&mut cols.b_ptr_range, event.b_ptr, cols.b_memory.len()),
                            (&mut cols.lo_ptr_range, event.lo_ptr, cols.lo_memory.len()),
                            (&mut cols.hi_ptr_range, event.hi_ptr, cols.hi_memory.len()),
                        ] {
                            range.populate(
                                ptr,
                                words as u32 * 4,
                                true,
                                &mut new_byte_lookup_events,
                            );
                        }

                        cols.lo_ptr_memory
                            .populate(event.lo_ptr_memory, &mut new_byte_lookup_events);
                        cols.hi_ptr_memory
                            .populate(event.hi_ptr_memory, &mut new_byte_lookup_events);
                        cols.lo_ptr_range_checker
                            .populate(&mut new_byte_lookup_events, event.lo_ptr_memory.value);
                        cols.hi_ptr_range_checker
                            .populate(&mut new_byte_lookup_events, event.hi_ptr_memory.value);

                        for i in 0..WORDS_FIELD_ELEMENT {
                            cols.a_memory[i]
                                .populate(event.a_memory_records[i], &mut new_byte_lookup_events);
                        }

                        for i in 0..WORDS_FIELD_ELEMENT * 8 {
                            cols.b_memory[i]
                                .populate(event.b_memory_records[i], &mut new_byte_lookup_events);
                        }

                        for i in 0..WORDS_FIELD_ELEMENT * 8 {
                            cols.lo_memory[i]
                                .populate(event.lo_memory_records[i], &mut new_byte_lookup_events);
                        }

                        for i in 0..WORDS_FIELD_ELEMENT {
                            cols.hi_memory[i]
                                .populate(event.hi_memory_records[i], &mut new_byte_lookup_events);
                        }

                        let a = BigUint::from_bytes_le(&words_to_bytes_le::<32>(&event.a));
                        let b_array: [BigUint; 8] = event
                            .b
                            .chunks(8)
                            .map(|chunk| BigUint::from_bytes_le(&words_to_bytes_le::<32>(chunk)))
                            .collect::<Vec<_>>()
                            .try_into()
                            .unwrap();

                        let effective_modulus = BigUint::one() << 256;

                        let mut carries = vec![BigUint::ZERO; 9];
                        let mut ab_plus_carry_cols = [
                            &mut cols.a_mul_b1,
                            &mut cols.ab2_plus_carry,
                            &mut cols.ab3_plus_carry,
                            &mut cols.ab4_plus_carry,
                            &mut cols.ab5_plus_carry,
                            &mut cols.ab6_plus_carry,
                            &mut cols.ab7_plus_carry,
                            &mut cols.ab8_plus_carry,
                        ];

                        for (i, col) in ab_plus_carry_cols.iter_mut().enumerate() {
                            let (_, carry) = col.populate_mul_and_carry(
                                &mut new_byte_lookup_events,
                                &a,
                                &b_array[i],
                                &carries[i],
                                &effective_modulus,
                            );
                            carries[i + 1] = carry;
                        }
                        row
                    })
                    .collect::<Vec<_>>();
                records.add_byte_lookup_events(new_byte_lookup_events);
                (rows, records)
            })
            .collect::<Vec<_>>();

        let mut rows = Vec::new();
        for (row, mut record) in rows_and_records {
            rows.extend(row);
            output.append(&mut record);
        }

        pad_rows(
            &mut rows,
            || {
                let mut row: [F; NUM_COLS] = [F::ZERO; NUM_COLS];
                let cols: &mut U256x2048MulCols<F> = row.as_mut_slice().borrow_mut();

                let x = BigUint::ZERO;
                let y = BigUint::ZERO;
                let z = BigUint::ZERO;
                let modulus = BigUint::one() << 256;

                cols.a_mul_b1.populate(&mut vec![], &x, &y, FieldOperation::Mul);
                cols.ab2_plus_carry.populate_mul_and_carry(&mut vec![], &x, &y, &z, &modulus);
                cols.ab3_plus_carry.populate_mul_and_carry(&mut vec![], &x, &y, &z, &modulus);
                cols.ab4_plus_carry.populate_mul_and_carry(&mut vec![], &x, &y, &z, &modulus);
                cols.ab5_plus_carry.populate_mul_and_carry(&mut vec![], &x, &y, &z, &modulus);
                cols.ab6_plus_carry.populate_mul_and_carry(&mut vec![], &x, &y, &z, &modulus);
                cols.ab7_plus_carry.populate_mul_and_carry(&mut vec![], &x, &y, &z, &modulus);
                cols.ab8_plus_carry.populate_mul_and_carry(&mut vec![], &x, &y, &z, &modulus);

                row
            },
            <Self as MachineAir<F>>::num_rows(self, input).unwrap(),
        );

        Ok(RowMajorMatrix::new(rows.into_iter().flatten().collect::<Vec<_>>(), NUM_COLS))
    }

    fn included(&self, shard: &Self::Record) -> bool {
        !shard.get_precompile_events(SyscallCode::U256XU2048_MUL).is_empty()
    }
}

impl<F> BaseAir<F> for U256x2048MulChip {
    fn width(&self) -> usize {
        NUM_COLS
    }
}

impl<AB> Air<AB> for U256x2048MulChip
where
    AB: ZKMAirBuilder,
{
    fn eval(&self, builder: &mut AB) {
        let main = builder.main();
        let local = main.current_slice();
        let local: &U256x2048MulCols<AB::Var> = (*local).borrow();

        builder.assert_bool(local.is_real);

        builder.receive_syscall(
            local.shard,
            local.clk,
            AB::F::from_u32(SyscallCode::U256XU2048_MUL.syscall_id()),
            local.a_ptr,
            local.b_ptr,
            local.is_real,
            LookupScope::Local,
        );

        builder.eval_memory_access(
            local.shard,
            local.clk.into(),
            AB::Expr::from_u32(LO_REGISTER),
            &local.lo_ptr_memory,
            local.is_real,
        );

        builder.eval_memory_access(
            local.shard,
            local.clk.into(),
            AB::Expr::from_u32(HI_REGISTER),
            &local.hi_ptr_memory,
            local.is_real,
        );

        builder.eval_memory_access_slice(
            local.shard,
            local.clk.into(),
            local.a_ptr,
            &local.a_memory,
            local.is_real,
        );

        builder.eval_memory_access_slice(
            local.shard,
            local.clk.into(),
            local.b_ptr,
            &local.b_memory,
            local.is_real,
        );

        builder.eval_memory_access_slice(
            local.shard,
            local.clk.into() + AB::Expr::ONE,
            local.lo_ptr,
            &local.lo_memory,
            local.is_real,
        );

        builder.eval_memory_access_slice(
            local.shard,
            local.clk.into() + AB::Expr::ONE,
            local.hi_ptr,
            &local.hi_memory,
            local.is_real,
        );

        let a_limbs =
            limbs_from_access::<AB::Var, <U256Field as NumLimbs>::Limbs, _>(&local.a_memory);

        let b_limb_array = local
            .b_memory
            .chunks(8)
            .map(limbs_from_access::<AB::Var, <U256Field as NumLimbs>::Limbs, _>)
            .collect::<Vec<_>>();

        let mut coeff_2_256 = Vec::new();
        coeff_2_256.resize(32, AB::Expr::ZERO);
        coeff_2_256.push(AB::Expr::ONE);
        let modulus_polynomial: Polynomial<AB::Expr> = Polynomial::from_coefficients(&coeff_2_256);

        let outputs = [
            &local.a_mul_b1,
            &local.ab2_plus_carry,
            &local.ab3_plus_carry,
            &local.ab4_plus_carry,
            &local.ab5_plus_carry,
            &local.ab6_plus_carry,
            &local.ab7_plus_carry,
            &local.ab8_plus_carry,
        ];

        outputs[0].eval_mul_and_carry(
            builder,
            &a_limbs,
            &b_limb_array[0],
            &Polynomial::from_coefficients(&[AB::Expr::ZERO]),
            &modulus_polynomial,
            local.is_real,
        );

        for i in 1..outputs.len() {
            outputs[i].eval_mul_and_carry(
                builder,
                &a_limbs,
                &b_limb_array[i],
                &outputs[i - 1].carry,
                &modulus_polynomial,
                local.is_real,
            );
        }

        builder
            .when(local.is_real)
            .assert_all_eq(outputs[outputs.len() - 1].carry, value_as_limbs(&local.hi_memory));

        for i in 0..8 {
            builder.when(local.is_real).assert_all_eq(
                outputs[i].result,
                value_as_limbs(
                    &local.lo_memory[i * WORDS_FIELD_ELEMENT..(i + 1) * WORDS_FIELD_ELEMENT],
                ),
            );
        }

        KoalaBearWordRangeChecker::<AB::F>::range_check(
            builder,
            *local.lo_ptr_memory.value(),
            local.lo_ptr_range_checker,
            local.is_real.into(),
        );
        KoalaBearWordRangeChecker::<AB::F>::range_check(
            builder,
            *local.hi_ptr_memory.value(),
            local.hi_ptr_range_checker,
            local.is_real.into(),
        );

        builder
            .when(local.is_real)
            .assert_eq(local.lo_ptr, local.lo_ptr_memory.value().reduce::<AB>());

        builder
            .when(local.is_real)
            .assert_eq(local.hi_ptr, local.hi_ptr_memory.value().reduce::<AB>());

        for (ptr, range, words) in [
            (local.a_ptr, &local.a_ptr_range, local.a_memory.len()),
            (local.b_ptr, &local.b_ptr_range, local.b_memory.len()),
            (local.lo_ptr, &local.lo_ptr_range, local.lo_memory.len()),
            (local.hi_ptr, &local.hi_ptr_range, local.hi_memory.len()),
        ] {
            PtrRangeOperation::<AB::Var>::eval_ptr(
                builder,
                ptr,
                range,
                words as u32 * 4,
                local.is_real.into(),
            );
        }
    }
}
