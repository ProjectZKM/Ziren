use crate::{
    memory::{value_as_limbs, MemoryReadCols, MemoryWriteCols},
    operations::field::field_op::FieldOpCols,
    CoreChipError,
};
use zkm_derive::PicusAnnotations;
use zkm_pcs::PicusInfo;

use crate::{
    air::MemoryAirBuilder,
    operations::{field::range::FieldLtCols, IsZeroOperation, PtrRangeOperation},
    utils::{
        limbs_from_access, limbs_from_prev_access, next_multiple_of_32, pad_rows,
        words_to_bytes_le, words_to_bytes_le_vec,
    },
};

use generic_array::GenericArray;
use num::{BigUint, One, Zero};
use p3_air::{Air, BaseAir, WindowAccess};
use p3_field::{PrimeCharacteristicRing, PrimeField32};
use p3_matrix::dense::RowMajorMatrix;
use std::{
    borrow::{Borrow, BorrowMut},
    mem::size_of,
};
use typenum::Unsigned;
use zkm_core_executor::{
    events::{ByteRecord, FieldOperation, PrecompileEvent},
    syscalls::SyscallCode,
    ExecutionRecord, Program,
};
use zkm_curves::{
    params::{Limbs, NumLimbs, NumWords},
    uint256::U256Field,
};
use zkm_derive::AlignedBorrow;
use zkm_pcs::{
    air::{BaseAirBuilder, LookupScope, MachineAir, Polynomial, ZKMAirBuilder},
    MachineRecord,
};

/// The number of columns in the Uint256MulCols.
const NUM_COLS: usize = size_of::<Uint256MulCols<u8>>();

#[derive(Default)]
pub struct Uint256MulChip;

impl Uint256MulChip {
    pub const fn new() -> Self {
        Self
    }
}

type WordsFieldElement = <U256Field as NumWords>::WordsFieldElement;
const WORDS_FIELD_ELEMENT: usize = WordsFieldElement::USIZE;

/// A set of columns for the Uint256Mul operation.
/// The bytes at `x_ptr`: x.
const X_BYTES: u32 = WORDS_FIELD_ELEMENT as u32 * 4;

/// The bytes at `y_ptr`: y and the modulus after it.
const Y_BYTES: u32 = 2 * X_BYTES;

#[derive(PicusAnnotations, Debug, Clone, AlignedBorrow)]
#[repr(C)]
pub struct Uint256MulCols<T> {
    /// The shard number of the syscall.
    pub shard: T,

    /// The clock cycle of the syscall.
    pub clk: T,

    /// The pointer to the first input.
    pub x_ptr: T,

    /// The pointer to the second input, which contains the y value and the modulus.
    pub y_ptr: T,

    /// The range checks of `x_ptr`, to [`X_BYTES`].
    pub x_ptr_range: PtrRangeOperation<T>,

    /// The range checks of `y_ptr`, to [`Y_BYTES`]: y and the modulus after it.
    pub y_ptr_range: PtrRangeOperation<T>,

    // Memory columns.
    // x_memory is written to with the result, which is why it is of type MemoryWriteCols.
    pub x_memory: GenericArray<MemoryWriteCols<T>, WordsFieldElement>,
    pub y_memory: GenericArray<MemoryReadCols<T>, WordsFieldElement>,
    pub modulus_memory: GenericArray<MemoryReadCols<T>, WordsFieldElement>,

    /// Columns for checking if modulus is zero. If it's zero, then use 2^256 as the effective
    /// modulus.
    pub modulus_is_zero: IsZeroOperation<T>,

    /// Column that is equal to is_real * (1 - modulus_is_zero.result).
    pub modulus_is_not_zero: T,

    // Output values. We compute (x * y) % modulus.
    pub output: FieldOpCols<T, U256Field>,

    pub output_range_check: FieldLtCols<T, U256Field>,

    pub is_real: T,
}

impl<F: PrimeField32> MachineAir<F> for Uint256MulChip {
    type Record = ExecutionRecord;
    type Program = Program;
    type Error = CoreChipError;

    fn name(&self) -> String {
        "Uint256MulMod".to_string()
    }

    fn picus_info(&self) -> PicusInfo {
        Uint256MulCols::<u8>::picus_info()
    }

    fn num_rows(&self, input: &Self::Record) -> Option<usize> {
        let nb_rows = next_multiple_of_32(
            input.get_precompile_events(SyscallCode::UINT256_MUL).len(),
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
            .get_precompile_events(SyscallCode::UINT256_MUL)
            .chunks(1)
            .map(|events| {
                let mut records = ExecutionRecord::default();
                let mut new_byte_lookup_events = Vec::new();

                let rows = events
                    .iter()
                    .map(|(_, event)| {
                        let event = if let PrecompileEvent::Uint256Mul(event) = event {
                            event
                        } else {
                            unreachable!()
                        };
                        let mut row: [F; NUM_COLS] = [F::ZERO; NUM_COLS];
                        let cols: &mut Uint256MulCols<F> = row.as_mut_slice().borrow_mut();

                        let x = BigUint::from_bytes_le(&words_to_bytes_le::<32>(&event.x));
                        let y = BigUint::from_bytes_le(&words_to_bytes_le::<32>(&event.y));
                        let modulus =
                            BigUint::from_bytes_le(&words_to_bytes_le::<32>(&event.modulus));

                        cols.is_real = F::ONE;
                        cols.shard = F::from_u32(event.shard);
                        cols.clk = F::from_u32(event.clk);
                        cols.x_ptr = F::from_u32(event.x_ptr);
                        cols.y_ptr = F::from_u32(event.y_ptr);
                        cols.x_ptr_range.populate(
                            event.x_ptr,
                            X_BYTES,
                            true,
                            &mut new_byte_lookup_events,
                        );
                        cols.y_ptr_range.populate(
                            event.y_ptr,
                            Y_BYTES,
                            true,
                            &mut new_byte_lookup_events,
                        );

                        for i in 0..WORDS_FIELD_ELEMENT {
                            cols.x_memory[i]
                                .populate(event.x_memory_records[i], &mut new_byte_lookup_events);
                            cols.y_memory[i]
                                .populate(event.y_memory_records[i], &mut new_byte_lookup_events);
                            cols.modulus_memory[i].populate(
                                event.modulus_memory_records[i],
                                &mut new_byte_lookup_events,
                            );
                        }

                        let modulus_bytes = words_to_bytes_le_vec(&event.modulus);
                        let modulus_byte_sum = modulus_bytes.iter().map(|b| *b as u32).sum::<u32>();
                        IsZeroOperation::populate(&mut cols.modulus_is_zero, modulus_byte_sum);

                        let effective_modulus =
                            if modulus.is_zero() { BigUint::one() << 256 } else { modulus.clone() };
                        let result = cols.output.populate_with_modulus(
                            &mut new_byte_lookup_events,
                            &x,
                            &y,
                            &effective_modulus,
                            FieldOperation::Mul,
                        );

                        cols.modulus_is_not_zero = F::ONE - cols.modulus_is_zero.result;
                        if cols.modulus_is_not_zero == F::ONE {
                            cols.output_range_check.populate(
                                &mut new_byte_lookup_events,
                                &result,
                                &effective_modulus,
                            );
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
                let cols: &mut Uint256MulCols<F> = row.as_mut_slice().borrow_mut();

                let x = BigUint::ZERO;
                let y = BigUint::ZERO;
                cols.output.populate(&mut vec![], &x, &y, FieldOperation::Mul);

                row
            },
            <Self as MachineAir<F>>::num_rows(self, input).unwrap(),
        );

        Ok(RowMajorMatrix::new(rows.into_iter().flatten().collect::<Vec<_>>(), NUM_COLS))
    }

    fn included(&self, shard: &Self::Record) -> bool {
        !shard.get_precompile_events(SyscallCode::UINT256_MUL).is_empty()
    }
}

impl<F> BaseAir<F> for Uint256MulChip {
    fn width(&self) -> usize {
        NUM_COLS
    }
}

impl<AB> Air<AB> for Uint256MulChip
where
    AB: ZKMAirBuilder,
    Limbs<AB::Var, <U256Field as NumLimbs>::Limbs>: Copy,
{
    fn eval(&self, builder: &mut AB) {
        let main = builder.main();
        let local = main.current_slice();
        let local: &Uint256MulCols<AB::Var> = (*local).borrow();

        let x_limbs = limbs_from_prev_access(&local.x_memory);
        let y_limbs = limbs_from_access(&local.y_memory);
        let modulus_limbs = limbs_from_access(&local.modulus_memory);

        let modulus_byte_sum = modulus_limbs.0.iter().fold(AB::Expr::ZERO, |acc, &limb| acc + limb);
        IsZeroOperation::<AB::F>::eval(
            builder,
            modulus_byte_sum,
            local.modulus_is_zero,
            local.is_real.into(),
        );

        let modulus_is_zero = local.modulus_is_zero.result;
        let mut coeff_2_256 = Vec::new();
        coeff_2_256.resize(32, AB::Expr::ZERO);
        coeff_2_256.push(AB::Expr::ONE);
        let modulus_polynomial: Polynomial<AB::Expr> = modulus_limbs.into();
        let p_modulus: Polynomial<AB::Expr> = modulus_polynomial
            * (AB::Expr::ONE - modulus_is_zero.into())
            + Polynomial::from_coefficients(&coeff_2_256) * modulus_is_zero.into();

        local.output.eval_with_modulus(
            builder,
            &x_limbs,
            &y_limbs,
            &p_modulus,
            FieldOperation::Mul,
            local.is_real,
        );

        local.output_range_check.eval(
            builder,
            &local.output.result,
            &modulus_limbs,
            local.modulus_is_not_zero,
        );
        builder.assert_eq(
            local.modulus_is_not_zero,
            local.is_real * (AB::Expr::ONE - modulus_is_zero.into()),
        );

        builder
            .when(local.is_real)
            .assert_all_eq(local.output.result, value_as_limbs(&local.x_memory));

        builder.eval_memory_access_slice(
            local.shard,
            local.clk.into() + AB::Expr::ONE,
            local.x_ptr,
            &local.x_memory,
            local.is_real,
        );

        builder.eval_memory_access_slice(
            local.shard,
            local.clk.into(),
            local.y_ptr,
            &[local.y_memory, local.modulus_memory].concat(),
            local.is_real,
        );

        builder.receive_syscall(
            local.shard,
            local.clk,
            AB::F::from_u32(SyscallCode::UINT256_MUL.syscall_id()),
            local.x_ptr,
            local.y_ptr,
            local.is_real,
            LookupScope::Local,
        );
        PtrRangeOperation::<AB::Var>::eval_ptr(
            builder,
            local.x_ptr,
            &local.x_ptr_range,
            X_BYTES,
            local.is_real.into(),
        );
        PtrRangeOperation::<AB::Var>::eval_ptr(
            builder,
            local.y_ptr,
            &local.y_ptr_range,
            Y_BYTES,
            local.is_real.into(),
        );

        builder.assert_bool(local.is_real);
    }
}
