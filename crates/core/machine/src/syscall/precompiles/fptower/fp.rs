use std::{
    borrow::{Borrow, BorrowMut},
    marker::PhantomData,
    mem::size_of,
};
use zkm_derive::PicusAnnotations;
use zkm_pcs::PicusInfo;

use crate::{air::MemoryAirBuilder, utils::zeroed_f_vec, CoreChipError};
use generic_array::GenericArray;
use itertools::Itertools;
use num::BigUint;
use p3_air::{Air, BaseAir, WindowAccess};
use p3_field::{PrimeCharacteristicRing, PrimeField32};
use p3_matrix::dense::RowMajorMatrix;
use zkm_core_executor::{
    events::{ByteLookupEvent, ByteRecord, FieldOperation, PrecompileEvent},
    syscalls::SyscallCode,
    ExecutionRecord, Program,
};
use zkm_curves::{
    params::{Limbs, NumLimbs},
    weierstrass::{FieldType, FpOpField},
};
use zkm_derive::AlignedBorrow;
use zkm_pcs::air::{BaseAirBuilder, LookupScope, MachineAir, Polynomial, ZKMAirBuilder};

use crate::{
    memory::{value_as_limbs, MemoryReadCols, MemoryWriteCols},
    operations::{
        field::{field_op::FieldOpCols, range::FieldLtCols},
        PtrRangeOperation,
    },
    utils::{limbs_from_prev_access, next_multiple_of_32, pad_rows, words_to_bytes_le_vec},
};

pub const fn num_fp_cols<P: FpOpField>() -> usize {
    size_of::<FpOpCols<u8, P>>()
}

pub struct FpOpChip<P> {
    _marker: PhantomData<P>,
}

/// A set of columns for the FpAdd operation.
#[derive(PicusAnnotations, Debug, Clone, AlignedBorrow)]
#[repr(C)]
pub struct FpOpCols<T, P: FpOpField> {
    pub is_real: T,
    pub shard: T,
    pub clk: T,
    #[picus(selector)]
    pub is_add: T,
    pub is_sub: T,
    #[picus(selector)]
    pub is_mul: T,
    pub x_ptr: T,
    pub y_ptr: T,
    pub x_ptr_range: PtrRangeOperation<T>,
    pub y_ptr_range: PtrRangeOperation<T>,
    pub x_access: GenericArray<MemoryWriteCols<T>, P::WordsFieldElement>,
    pub y_access: GenericArray<MemoryReadCols<T>, P::WordsFieldElement>,
    pub(crate) output: FieldOpCols<T, P>,
    pub(crate) output_range: FieldLtCols<T, P>,
}

impl<P: FpOpField> FpOpChip<P> {
    pub const fn new() -> Self {
        Self { _marker: PhantomData }
    }

    #[allow(clippy::too_many_arguments)]
    fn populate_field_ops<F: PrimeField32>(
        blu_events: &mut Vec<ByteLookupEvent>,
        cols: &mut FpOpCols<F, P>,
        p: BigUint,
        q: BigUint,
        op: FieldOperation,
    ) {
        let modulus_bytes = P::MODULUS;
        let modulus = BigUint::from_bytes_le(modulus_bytes);
        let output = cols.output.populate_with_modulus(blu_events, &p, &q, &modulus, op);
        cols.output_range.populate(blu_events, &output, &modulus);
    }
}

impl<F: PrimeField32, P: FpOpField> MachineAir<F> for FpOpChip<P> {
    type Record = ExecutionRecord;

    type Program = Program;

    type Error = CoreChipError;

    fn name(&self) -> String {
        match P::FIELD_TYPE {
            FieldType::Bn254 => "Bn254FpOpAssign".to_string(),
            FieldType::Bls12381 => "Bls12381FpOpAssign".to_string(),
        }
    }

    fn picus_info(&self) -> PicusInfo {
        FpOpCols::<u8, P>::picus_info()
    }

    fn num_rows(&self, input: &Self::Record) -> Option<usize> {
        let events_len = match P::FIELD_TYPE {
            FieldType::Bn254 => input.get_precompile_events(SyscallCode::BN254_FP_ADD).len(),
            FieldType::Bls12381 => input.get_precompile_events(SyscallCode::BLS12381_FP_ADD).len(),
        };
        let nb_rows =
            next_multiple_of_32(events_len, None, <Self as MachineAir<F>>::name(self).as_str());
        Some(nb_rows)
    }

    fn generate_trace(
        &self,
        input: &Self::Record,
        output: &mut Self::Record,
    ) -> Result<RowMajorMatrix<F>, Self::Error> {
        let events = match P::FIELD_TYPE {
            FieldType::Bn254 => input.get_precompile_events(SyscallCode::BN254_FP_ADD).iter(),
            FieldType::Bls12381 => input.get_precompile_events(SyscallCode::BLS12381_FP_ADD).iter(),
        };

        let mut rows = Vec::new();
        let mut new_byte_lookup_events = Vec::new();

        for (_, event) in events {
            let event = match (P::FIELD_TYPE, event) {
                (FieldType::Bn254, PrecompileEvent::Bn254Fp(event)) => event,
                (FieldType::Bls12381, PrecompileEvent::Bls12381Fp(event)) => event,
                _ => unreachable!(),
            };

            let mut row = zeroed_f_vec(num_fp_cols::<P>());
            let cols: &mut FpOpCols<F, P> = row.as_mut_slice().borrow_mut();

            let modulus = &BigUint::from_bytes_le(P::MODULUS);
            let p = BigUint::from_bytes_le(&words_to_bytes_le_vec(&event.x)) % modulus;
            let q = BigUint::from_bytes_le(&words_to_bytes_le_vec(&event.y)) % modulus;

            cols.is_add = F::from_u8((event.op == FieldOperation::Add) as u8);
            cols.is_sub = F::from_u8((event.op == FieldOperation::Sub) as u8);
            cols.is_mul = F::from_u8((event.op == FieldOperation::Mul) as u8);
            cols.is_real = F::ONE;
            cols.shard = F::from_u32(event.shard);
            cols.clk = F::from_u32(event.clk);
            cols.x_ptr = F::from_u32(event.x_ptr);
            cols.y_ptr = F::from_u32(event.y_ptr);
            let span = (cols.x_access.len() * 4) as u32;
            cols.x_ptr_range.populate(event.x_ptr, span, true, &mut new_byte_lookup_events);
            cols.y_ptr_range.populate(event.y_ptr, span, true, &mut new_byte_lookup_events);

            Self::populate_field_ops(&mut new_byte_lookup_events, cols, p, q, event.op);

            for i in 0..cols.y_access.len() {
                cols.y_access[i].populate(event.y_memory_records[i], &mut new_byte_lookup_events);
            }
            for i in 0..cols.x_access.len() {
                cols.x_access[i].populate(event.x_memory_records[i], &mut new_byte_lookup_events);
            }
            rows.push(row);
        }

        output.add_byte_lookup_events(new_byte_lookup_events);

        pad_rows(
            &mut rows,
            || {
                let mut row = zeroed_f_vec(num_fp_cols::<P>());
                let cols: &mut FpOpCols<F, P> = row.as_mut_slice().borrow_mut();
                let zero = BigUint::ZERO;
                cols.is_add = F::from_u8(1);
                Self::populate_field_ops(
                    &mut vec![],
                    cols,
                    zero.clone(),
                    zero,
                    FieldOperation::Add,
                );
                row
            },
            <Self as MachineAir<F>>::num_rows(self, input).unwrap(),
        );

        Ok(RowMajorMatrix::new(rows.into_iter().flatten().collect::<Vec<_>>(), num_fp_cols::<P>()))
    }

    fn included(&self, shard: &Self::Record) -> bool {
        assert!(
            shard.get_precompile_events(SyscallCode::BN254_FP_SUB).is_empty()
                && shard.get_precompile_events(SyscallCode::BN254_FP_MUL).is_empty()
                && shard.get_precompile_events(SyscallCode::BLS12381_FP_SUB).is_empty()
                && shard.get_precompile_events(SyscallCode::BLS12381_FP_MUL).is_empty()
        );

        match P::FIELD_TYPE {
            FieldType::Bn254 => !shard.get_precompile_events(SyscallCode::BN254_FP_ADD).is_empty(),
            FieldType::Bls12381 => {
                !shard.get_precompile_events(SyscallCode::BLS12381_FP_ADD).is_empty()
            }
        }
    }
}

impl<F, P: FpOpField> BaseAir<F> for FpOpChip<P> {
    fn width(&self) -> usize {
        num_fp_cols::<P>()
    }
}

impl<AB, P: FpOpField> Air<AB> for FpOpChip<P>
where
    AB: ZKMAirBuilder,
    Limbs<AB::Var, <P as NumLimbs>::Limbs>: Copy,
{
    fn eval(&self, builder: &mut AB) {
        let main = builder.main();
        let local = main.current_slice();
        let local: &FpOpCols<AB::Var, P> = (*local).borrow();

        builder.assert_bool(local.is_add);
        builder.assert_bool(local.is_sub);
        builder.assert_bool(local.is_mul);

        builder.assert_eq(local.is_add + local.is_sub + local.is_mul, AB::Expr::ONE);

        let p = limbs_from_prev_access(&local.x_access);
        let q = limbs_from_prev_access(&local.y_access);

        let modulus_coeffs = P::MODULUS.iter().map(|&limbs| AB::Expr::from_u8(limbs)).collect_vec();
        let p_modulus = Polynomial::from_coefficients(&modulus_coeffs);

        local.output.eval_addsubmul(
            builder,
            &p,
            &q,
            &p_modulus,
            local.is_add,
            local.is_sub,
            local.is_mul,
            local.is_real,
        );

        local.output_range.eval(builder, &local.output.result, &p_modulus, local.is_real);
        builder
            .when(local.is_real)
            .assert_all_eq(local.output.result, value_as_limbs(&local.x_access));

        builder.eval_memory_access_slice(
            local.shard,
            local.clk.into(),
            local.y_ptr,
            &local.y_access,
            local.is_real,
        );
        builder.eval_memory_access_slice(
            local.shard,
            local.clk + AB::F::from_u32(1),
            local.x_ptr,
            &local.x_access,
            local.is_real,
        );

        let (add_syscall_id, sub_syscall_id, mul_syscall_id) = match P::FIELD_TYPE {
            FieldType::Bn254 => (
                AB::F::from_u32(SyscallCode::BN254_FP_ADD.syscall_id()),
                AB::F::from_u32(SyscallCode::BN254_FP_SUB.syscall_id()),
                AB::F::from_u32(SyscallCode::BN254_FP_MUL.syscall_id()),
            ),
            FieldType::Bls12381 => (
                AB::F::from_u32(SyscallCode::BLS12381_FP_ADD.syscall_id()),
                AB::F::from_u32(SyscallCode::BLS12381_FP_SUB.syscall_id()),
                AB::F::from_u32(SyscallCode::BLS12381_FP_MUL.syscall_id()),
            ),
        };
        let syscall_id_felt = local.is_add * add_syscall_id
            + local.is_sub * sub_syscall_id
            + local.is_mul * mul_syscall_id;

        builder.receive_syscall(
            local.shard,
            local.clk,
            syscall_id_felt,
            local.x_ptr,
            local.y_ptr,
            local.is_real,
            LookupScope::Local,
        );

        let span = (local.x_access.len() * 4) as u32;
        PtrRangeOperation::<AB::Var>::eval_ptr(
            builder,
            local.x_ptr,
            &local.x_ptr_range,
            span,
            local.is_real.into(),
        );
        PtrRangeOperation::<AB::Var>::eval_ptr(
            builder,
            local.y_ptr,
            &local.y_ptr_range,
            span,
            local.is_real.into(),
        );
    }
}
