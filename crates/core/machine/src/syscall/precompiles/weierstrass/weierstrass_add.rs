use core::{
    borrow::{Borrow, BorrowMut},
    mem::size_of,
};
use std::{fmt::Debug, marker::PhantomData};
use zkm_derive::PicusAnnotations;
use zkm_pcs::PicusInfo;

use crate::{
    air::MemoryAirBuilder,
    utils::{next_multiple_of_32, zeroed_f_vec},
    CoreChipError,
};
use generic_array::GenericArray;
use num::{BigUint, One};
use p3_air::{Air, AirBuilder, BaseAir, WindowAccess};
use p3_field::{PrimeCharacteristicRing, PrimeField32};
use p3_matrix::dense::RowMajorMatrix;
use p3_maybe_rayon::prelude::*;
use typenum::Unsigned;
use zkm_core_executor::{
    events::{
        ByteLookupEvent, ByteRecord, EllipticCurveAddEvent, FieldOperation, PrecompileEvent,
        SyscallEvent,
    },
    syscalls::SyscallCode,
    ExecutionRecord, Program,
};
use zkm_curves::{
    params::{limbs_from_vec, FieldParameters, Limbs, NumLimbs, NumWords},
    weierstrass::WeierstrassParameters,
    AffinePoint, CurveError, CurveType, EllipticCurve,
};
use zkm_derive::AlignedBorrow;
use zkm_pcs::air::{LookupScope, MachineAir, Polynomial, ZKMAirBuilder};

use crate::{
    memory::{MemoryCols, MemoryReadCols, MemoryWriteCols},
    operations::{
        field::{field_op::FieldOpCols, range::FieldLtCols},
        PtrRangeOperation,
    },
    utils::limbs_from_prev_access,
};

pub const fn num_weierstrass_add_cols<P: FieldParameters + NumWords>() -> usize {
    size_of::<WeierstrassAddAssignCols<u8, P>>()
}

/// The bytes of a curve point, the memory each of `p_ptr` and `q_ptr` points to.
fn point_bytes<P: NumWords>() -> u32 {
    P::WordsCurvePoint::U32 * 4
}

/// A set of columns to compute `WeierstrassAdd` that add two points on a Weierstrass curve.
///
/// Right now the number of limbs is assumed to be a constant, although this could be macro-ed or
/// made generic in the future.
#[derive(PicusAnnotations, Debug, Clone, AlignedBorrow)]
#[repr(C)]
pub struct WeierstrassAddAssignCols<T, P: FieldParameters + NumWords> {
    pub is_real: T,
    pub shard: T,
    pub clk: T,
    pub p_ptr: T,
    pub q_ptr: T,
    pub p_ptr_range: PtrRangeOperation<T>,
    pub q_ptr_range: PtrRangeOperation<T>,
    pub p_access: GenericArray<MemoryWriteCols<T>, P::WordsCurvePoint>,
    pub q_access: GenericArray<MemoryReadCols<T>, P::WordsCurvePoint>,
    pub(crate) slope_denominator: FieldOpCols<T, P>,
    pub(crate) slope_numerator: FieldOpCols<T, P>,
    pub(crate) slope: FieldOpCols<T, P>,
    pub(crate) slope_squared: FieldOpCols<T, P>,
    pub(crate) p_x_plus_q_x: FieldOpCols<T, P>,
    pub(crate) x3_ins: FieldOpCols<T, P>,
    pub(crate) p_x_minus_x: FieldOpCols<T, P>,
    pub(crate) y3_ins: FieldOpCols<T, P>,
    pub(crate) slope_times_p_x_minus_x: FieldOpCols<T, P>,
    pub(crate) x3_range: FieldLtCols<T, P>,
    pub(crate) y3_range: FieldLtCols<T, P>,
    pub(crate) inverse_check: FieldOpCols<T, P>,
}

#[derive(Default)]
pub struct WeierstrassAddAssignChip<E> {
    _marker: PhantomData<E>,
}

impl<E: EllipticCurve> WeierstrassAddAssignChip<E> {
    pub const fn new() -> Self {
        Self { _marker: PhantomData }
    }

    #[allow(clippy::too_many_arguments)]
    fn populate_field_ops<F: PrimeField32>(
        blu_events: &mut Vec<ByteLookupEvent>,
        cols: &mut WeierstrassAddAssignCols<F, E::BaseField>,
        p_x: BigUint,
        p_y: BigUint,
        q_x: BigUint,
        q_y: BigUint,
    ) {
        let slope = {
            let slope_numerator =
                cols.slope_numerator.populate(blu_events, &q_y, &p_y, FieldOperation::Sub);

            let slope_denominator =
                cols.slope_denominator.populate(blu_events, &q_x, &p_x, FieldOperation::Sub);
            let numerator =
                if slope_denominator == BigUint::ZERO { BigUint::ZERO } else { BigUint::one() };
            cols.inverse_check.populate(
                blu_events,
                &numerator,
                &slope_denominator,
                FieldOperation::Div,
            );

            cols.slope.populate(
                blu_events,
                &slope_numerator,
                &slope_denominator,
                FieldOperation::Div,
            )
        };

        let x = {
            let slope_squared =
                cols.slope_squared.populate(blu_events, &slope, &slope, FieldOperation::Mul);
            let p_x_plus_q_x =
                cols.p_x_plus_q_x.populate(blu_events, &p_x, &q_x, FieldOperation::Add);
            cols.x3_ins.populate(blu_events, &slope_squared, &p_x_plus_q_x, FieldOperation::Sub)
        };

        let y = {
            let p_x_minus_x = cols.p_x_minus_x.populate(blu_events, &p_x, &x, FieldOperation::Sub);
            let slope_times_p_x_minus_x = cols.slope_times_p_x_minus_x.populate(
                blu_events,
                &slope,
                &p_x_minus_x,
                FieldOperation::Mul,
            );
            cols.y3_ins.populate(blu_events, &slope_times_p_x_minus_x, &p_y, FieldOperation::Sub)
        };

        let modulus = E::BaseField::modulus();
        cols.x3_range.populate(blu_events, &x, &modulus);
        cols.y3_range.populate(blu_events, &y, &modulus);
    }
}

impl<F: PrimeField32, E: EllipticCurve + WeierstrassParameters> MachineAir<F>
    for WeierstrassAddAssignChip<E>
{
    type Record = ExecutionRecord;
    type Program = Program;
    type Error = CoreChipError;

    fn name(&self) -> String {
        match E::CURVE_TYPE {
            CurveType::Secp256k1 => "Secp256k1AddAssign".to_string(),
            CurveType::Secp256r1 => "Secp256r1AddAssign".to_string(),
            CurveType::Bn254 => "Bn254AddAssign".to_string(),
            CurveType::Bls12381 => "Bls12381AddAssign".to_string(),
            _ => panic!("Unsupported curve"),
        }
    }

    fn picus_info(&self) -> PicusInfo {
        WeierstrassAddAssignCols::<u8, E::BaseField>::picus_info()
    }

    fn generate_dependencies(
        &self,
        input: &Self::Record,
        output: &mut Self::Record,
    ) -> Result<(), Self::Error> {
        let events = match E::CURVE_TYPE {
            CurveType::Secp256k1 => &input.get_precompile_events(SyscallCode::SECP256K1_ADD),
            CurveType::Secp256r1 => &input.get_precompile_events(SyscallCode::SECP256R1_ADD),
            CurveType::Bn254 => &input.get_precompile_events(SyscallCode::BN254_ADD),
            CurveType::Bls12381 => &input.get_precompile_events(SyscallCode::BLS12381_ADD),
            _ => panic!("Unsupported curve"),
        };

        let num_cols = num_weierstrass_add_cols::<E::BaseField>();
        let chunk_size = std::cmp::max(events.len() / num_cpus::get(), 1);

        let blu_events: Vec<Vec<ByteLookupEvent>> = events
            .par_chunks(chunk_size)
            .map(|ops: &[(SyscallEvent, PrecompileEvent)]| {
                let mut blu = Vec::new();
                ops.iter().for_each(|(_, op)| match op {
                    PrecompileEvent::Secp256k1Add(event)
                    | PrecompileEvent::Secp256r1Add(event)
                    | PrecompileEvent::Bn254Add(event)
                    | PrecompileEvent::Bls12381Add(event) => {
                        let mut row = zeroed_f_vec(num_cols);
                        let cols: &mut WeierstrassAddAssignCols<F, E::BaseField> =
                            row.as_mut_slice().borrow_mut();
                        Self::populate_row(event, cols, &mut blu);
                    }
                    _ => unreachable!(),
                });
                blu
            })
            .collect();

        for blu in blu_events {
            output.add_byte_lookup_events(blu);
        }
        Ok(())
    }

    fn num_rows(&self, input: &Self::Record) -> Option<usize> {
        let events_len = match E::CURVE_TYPE {
            CurveType::Secp256k1 => input.get_precompile_events(SyscallCode::SECP256K1_ADD).len(),
            CurveType::Secp256r1 => input.get_precompile_events(SyscallCode::SECP256R1_ADD).len(),
            CurveType::Bn254 => input.get_precompile_events(SyscallCode::BN254_ADD).len(),
            CurveType::Bls12381 => input.get_precompile_events(SyscallCode::BLS12381_ADD).len(),
            _ => panic!("Unsupported curve"),
        };
        let nb_rows =
            next_multiple_of_32(events_len, None, <Self as MachineAir<F>>::name(self).as_str());
        Some(nb_rows)
    }

    fn generate_trace(
        &self,
        input: &ExecutionRecord,
        _: &mut ExecutionRecord,
    ) -> Result<RowMajorMatrix<F>, Self::Error> {
        let events = match E::CURVE_TYPE {
            CurveType::Secp256k1 => input.get_precompile_events(SyscallCode::SECP256K1_ADD),
            CurveType::Secp256r1 => input.get_precompile_events(SyscallCode::SECP256R1_ADD),
            CurveType::Bn254 => input.get_precompile_events(SyscallCode::BN254_ADD),
            CurveType::Bls12381 => input.get_precompile_events(SyscallCode::BLS12381_ADD),
            _ => {
                return Err(CoreChipError::CurveError(CurveError::UnsupportedCurve(
                    E::CURVE_TYPE.to_string(),
                )))
            }
        };

        let num_cols = num_weierstrass_add_cols::<E::BaseField>();
        let mut values =
            zeroed_f_vec(<Self as MachineAir<F>>::num_rows(self, input).unwrap() * num_cols);
        let chunk_size = 64;

        let mut dummy_row = zeroed_f_vec(num_weierstrass_add_cols::<E::BaseField>());
        let cols: &mut WeierstrassAddAssignCols<F, E::BaseField> =
            dummy_row.as_mut_slice().borrow_mut();
        let zero = BigUint::ZERO;
        Self::populate_field_ops(&mut vec![], cols, zero.clone(), zero.clone(), zero.clone(), zero);

        values.par_chunks_mut(chunk_size * num_cols).enumerate().for_each(|(i, rows)| {
            rows.chunks_mut(num_cols).enumerate().for_each(|(j, row)| {
                let idx = i * chunk_size + j;
                if idx < events.len() {
                    let mut new_byte_lookup_events = Vec::new();
                    let cols: &mut WeierstrassAddAssignCols<F, E::BaseField> = row.borrow_mut();
                    match &events[idx].1 {
                        PrecompileEvent::Secp256k1Add(event)
                        | PrecompileEvent::Secp256r1Add(event)
                        | PrecompileEvent::Bn254Add(event)
                        | PrecompileEvent::Bls12381Add(event) => {
                            Self::populate_row(event, cols, &mut new_byte_lookup_events);
                        }
                        _ => unreachable!(),
                    }
                } else {
                    row.copy_from_slice(&dummy_row);
                }
            });
        });

        Ok(RowMajorMatrix::new(values, num_weierstrass_add_cols::<E::BaseField>()))
    }

    fn included(&self, shard: &Self::Record) -> bool {
        match E::CURVE_TYPE {
            CurveType::Secp256k1 => {
                !shard.get_precompile_events(SyscallCode::SECP256K1_ADD).is_empty()
            }
            CurveType::Secp256r1 => {
                !shard.get_precompile_events(SyscallCode::SECP256R1_ADD).is_empty()
            }
            CurveType::Bn254 => !shard.get_precompile_events(SyscallCode::BN254_ADD).is_empty(),
            CurveType::Bls12381 => {
                !shard.get_precompile_events(SyscallCode::BLS12381_ADD).is_empty()
            }
            _ => panic!("Unsupported curve"),
        }
    }
}

impl<F, E: EllipticCurve> BaseAir<F> for WeierstrassAddAssignChip<E> {
    fn width(&self) -> usize {
        num_weierstrass_add_cols::<E::BaseField>()
    }
}

impl<AB, E: EllipticCurve> Air<AB> for WeierstrassAddAssignChip<E>
where
    AB: ZKMAirBuilder,
    Limbs<AB::Var, <E::BaseField as NumLimbs>::Limbs>: Copy,
{
    fn eval(&self, builder: &mut AB) {
        let main = builder.main();
        let local = main.current_slice();
        let local: &WeierstrassAddAssignCols<AB::Var, E::BaseField> = (*local).borrow();

        let num_words_field_element = <E::BaseField as NumLimbs>::Limbs::USIZE / 4;

        let p_x = limbs_from_prev_access(&local.p_access[0..num_words_field_element]);
        let p_y = limbs_from_prev_access(&local.p_access[num_words_field_element..]);

        let q_x = limbs_from_prev_access(&local.q_access[0..num_words_field_element]);
        let q_y = limbs_from_prev_access(&local.q_access[num_words_field_element..]);

        let slope = {
            local.slope_numerator.eval(builder, &q_y, &p_y, FieldOperation::Sub, local.is_real);

            local.slope_denominator.eval(builder, &q_x, &p_x, FieldOperation::Sub, local.is_real);
            let mut one = vec![AB::Expr::ZERO; <E::BaseField as NumLimbs>::Limbs::USIZE];
            one[0] = local.is_real.into();
            local.inverse_check.eval(
                builder,
                &Polynomial::from_coefficients(&one),
                &local.slope_denominator.result,
                FieldOperation::Div,
                local.is_real,
            );

            local.slope.eval(
                builder,
                &local.slope_numerator.result,
                &local.slope_denominator.result,
                FieldOperation::Div,
                local.is_real,
            );

            &local.slope.result
        };

        let x = {
            local.slope_squared.eval(builder, slope, slope, FieldOperation::Mul, local.is_real);

            local.p_x_plus_q_x.eval(builder, &p_x, &q_x, FieldOperation::Add, local.is_real);

            local.x3_ins.eval(
                builder,
                &local.slope_squared.result,
                &local.p_x_plus_q_x.result,
                FieldOperation::Sub,
                local.is_real,
            );

            &local.x3_ins.result
        };

        {
            local.p_x_minus_x.eval(builder, &p_x, x, FieldOperation::Sub, local.is_real);

            local.slope_times_p_x_minus_x.eval(
                builder,
                slope,
                &local.p_x_minus_x.result,
                FieldOperation::Mul,
                local.is_real,
            );

            local.y3_ins.eval(
                builder,
                &local.slope_times_p_x_minus_x.result,
                &p_y,
                FieldOperation::Sub,
                local.is_real,
            );
        }

        let modulus = limbs_from_vec::<AB::Expr, <E::BaseField as NumLimbs>::Limbs, AB::F>(
            E::BaseField::to_limbs_field_vec(&E::BaseField::modulus()),
        );
        local.x3_range.eval(builder, &local.x3_ins.result, &modulus, local.is_real);
        local.y3_range.eval(builder, &local.y3_ins.result, &modulus, local.is_real);

        for i in 0..E::BaseField::NB_LIMBS {
            builder
                .when(local.is_real)
                .assert_eq(local.x3_ins.result[i], local.p_access[i / 4].value()[i % 4]);
            builder.when(local.is_real).assert_eq(
                local.y3_ins.result[i],
                local.p_access[num_words_field_element + i / 4].value()[i % 4],
            );
        }

        builder.eval_memory_access_slice(
            local.shard,
            local.clk.into(),
            local.q_ptr,
            &local.q_access,
            local.is_real,
        );
        builder.eval_memory_access_slice(
            local.shard,
            local.clk + AB::F::from_u32(1),
            local.p_ptr,
            &local.p_access,
            local.is_real,
        );

        let syscall_id_felt = match E::CURVE_TYPE {
            CurveType::Secp256k1 => AB::F::from_u32(SyscallCode::SECP256K1_ADD.syscall_id()),
            CurveType::Secp256r1 => AB::F::from_u32(SyscallCode::SECP256R1_ADD.syscall_id()),
            CurveType::Bn254 => AB::F::from_u32(SyscallCode::BN254_ADD.syscall_id()),
            CurveType::Bls12381 => AB::F::from_u32(SyscallCode::BLS12381_ADD.syscall_id()),
            _ => panic!("Unsupported curve"),
        };

        builder.receive_syscall(
            local.shard,
            local.clk,
            syscall_id_felt,
            local.p_ptr,
            local.q_ptr,
            local.is_real,
            LookupScope::Local,
        );
        let ptrs = [(local.p_ptr, &local.p_ptr_range), (local.q_ptr, &local.q_ptr_range)];
        for (ptr, range) in ptrs {
            PtrRangeOperation::<AB::Var>::eval_ptr(
                builder,
                ptr,
                range,
                point_bytes::<E::BaseField>(),
                local.is_real.into(),
            );
        }
    }
}

impl<E: EllipticCurve> WeierstrassAddAssignChip<E> {
    pub fn populate_row<F: PrimeField32>(
        event: &EllipticCurveAddEvent,
        cols: &mut WeierstrassAddAssignCols<F, E::BaseField>,
        new_byte_lookup_events: &mut Vec<ByteLookupEvent>,
    ) {
        let p = &event.p;
        let q = &event.q;
        let p = AffinePoint::<E>::from_words_le(p);
        let (p_x, p_y) = (p.x, p.y);
        let q = AffinePoint::<E>::from_words_le(q);
        let (q_x, q_y) = (q.x, q.y);

        cols.is_real = F::ONE;
        cols.shard = F::from_u32(event.shard);
        cols.clk = F::from_u32(event.clk);
        cols.p_ptr = F::from_u32(event.p_ptr);
        cols.q_ptr = F::from_u32(event.q_ptr);
        let span = point_bytes::<E::BaseField>();
        cols.p_ptr_range.populate(event.p_ptr, span, true, new_byte_lookup_events);
        cols.q_ptr_range.populate(event.q_ptr, span, true, new_byte_lookup_events);

        Self::populate_field_ops(new_byte_lookup_events, cols, p_x, p_y, q_x, q_y);

        for i in 0..cols.q_access.len() {
            cols.q_access[i].populate(event.q_memory_records[i], new_byte_lookup_events);
        }
        for i in 0..cols.p_access.len() {
            cols.p_access[i].populate(event.p_memory_records[i], new_byte_lookup_events);
        }
    }
}

#[cfg(test)]
mod tests {

    use test_artifacts::{
        BLS12381_ADD_ELF, BLS12381_DOUBLE_ELF, BLS12381_MUL_ELF, BN254_ADD_ELF, BN254_MUL_ELF,
        SECP256K1_ADD_ELF, SECP256K1_MUL_ELF, SECP256R1_ADD_ELF,
    };
    use zkm_core_executor::Program;
    use zkm_pcs::CpuProver;

    use super::*;
    use crate::utils::{run_test, setup_logger};
    use p3_field::extension::QuinticTrinomialExtensionField;
    use p3_koala_bear::KoalaBear;
    use zkm_curves::weierstrass::secp256k1::{Secp256k1, Secp256k1BaseField, Secp256k1Parameters};
    use zkm_curves::weierstrass::WeierstrassParameters;
    use zkm_pcs::constraints_hold_on_row;

    type Cols<F> = WeierstrassAddAssignCols<F, Secp256k1BaseField>;

    /// The slope division alone, which accepts any slope when P = Q.
    struct DivisionOnly;

    impl<F> BaseAir<F> for DivisionOnly {
        fn width(&self) -> usize {
            num_weierstrass_add_cols::<Secp256k1BaseField>()
        }
    }

    impl<AB: ZKMAirBuilder> Air<AB> for DivisionOnly {
        fn eval(&self, builder: &mut AB) {
            let main = builder.main();
            let local = main.current_slice();
            let local: &Cols<AB::Var> = (*local).borrow();
            let p_x: Limbs<AB::Var, <Secp256k1BaseField as NumLimbs>::Limbs> =
                limbs_from_prev_access(&local.p_access[0..8]);
            let p_y: Limbs<AB::Var, <Secp256k1BaseField as NumLimbs>::Limbs> =
                limbs_from_prev_access(&local.p_access[8..16]);
            let q_x: Limbs<AB::Var, <Secp256k1BaseField as NumLimbs>::Limbs> =
                limbs_from_prev_access(&local.q_access[0..8]);
            let q_y: Limbs<AB::Var, <Secp256k1BaseField as NumLimbs>::Limbs> =
                limbs_from_prev_access(&local.q_access[8..16]);
            local.slope_numerator.eval(builder, &q_y, &p_y, FieldOperation::Sub, local.is_real);
            local.slope_denominator.eval(builder, &q_x, &p_x, FieldOperation::Sub, local.is_real);
            local.slope.eval(
                builder,
                &local.slope_numerator.result,
                &local.slope_denominator.result,
                FieldOperation::Div,
                local.is_real,
            );
        }
    }

    #[test]
    fn adding_a_point_to_itself_is_rejected() {
        type F = KoalaBear;
        type EF = QuinticTrinomialExtensionField<KoalaBear>;
        let width = num_weierstrass_add_cols::<Secp256k1BaseField>();
        let mut row = vec![F::ZERO; width];
        let cols: &mut Cols<F> = row.as_mut_slice().borrow_mut();
        let (g_x, g_y) = Secp256k1Parameters::generator();
        let p = Secp256k1BaseField::modulus();
        let mut blu = Vec::new();
        cols.is_real = F::ONE;
        for (i, limb) in Secp256k1BaseField::to_limbs_field::<F, _>(&g_x).0.iter().enumerate() {
            cols.p_access[i / 4].prev_value.0[i % 4] = *limb;
            cols.q_access[i / 4].access.value.0[i % 4] = *limb;
        }
        for (i, limb) in Secp256k1BaseField::to_limbs_field::<F, _>(&g_y).0.iter().enumerate() {
            cols.p_access[8 + i / 4].prev_value.0[i % 4] = *limb;
            cols.q_access[8 + i / 4].access.value.0[i % 4] = *limb;
        }
        WeierstrassAddAssignChip::<Secp256k1>::populate_field_ops(
            &mut blu,
            cols,
            g_x.clone(),
            g_y.clone(),
            g_x.clone(),
            g_y.clone(),
        );
        let slope = BigUint::from(7u32);
        cols.slope.populate_carry_and_witness(&slope, &BigUint::ZERO, FieldOperation::Mul, &p);
        cols.slope.result = Secp256k1BaseField::to_limbs_field::<F, _>(&slope);
        let ssq = cols.slope_squared.populate(&mut blu, &slope, &slope, FieldOperation::Mul);
        let pxpqx = cols.p_x_plus_q_x.populate(&mut blu, &g_x, &g_x, FieldOperation::Add);
        let x3 = cols.x3_ins.populate(&mut blu, &ssq, &pxpqx, FieldOperation::Sub);
        let pxmx = cols.p_x_minus_x.populate(&mut blu, &g_x, &x3, FieldOperation::Sub);
        let st =
            cols.slope_times_p_x_minus_x.populate(&mut blu, &slope, &pxmx, FieldOperation::Mul);
        let y3 = cols.y3_ins.populate(&mut blu, &st, &g_y, FieldOperation::Sub);
        cols.x3_range.populate(&mut blu, &x3, &p);
        cols.y3_range.populate(&mut blu, &y3, &p);
        for (i, limb) in Secp256k1BaseField::to_limbs_field::<F, _>(&x3).0.iter().enumerate() {
            cols.p_access[i / 4].access.value.0[i % 4] = *limb;
        }
        for (i, limb) in Secp256k1BaseField::to_limbs_field::<F, _>(&y3).0.iter().enumerate() {
            cols.p_access[8 + i / 4].access.value.0[i % 4] = *limb;
        }
        assert!(
            constraints_hold_on_row::<F, EF, _>(&DivisionOnly, &row, &row, &[]),
            "the division alone must accept an arbitrary slope when P = Q"
        );
        let chip = WeierstrassAddAssignChip::<Secp256k1>::new();
        assert!(
            !constraints_hold_on_row::<F, EF, _>(&chip, &row, &row, &[]),
            "the chip must reject P = Q"
        );
    }

    #[test]
    fn test_secp256k1_add_simple() {
        setup_logger();
        let program = Program::from(SECP256K1_ADD_ELF).unwrap();
        run_test::<CpuProver<_, _>>(program).unwrap();
    }

    #[test]
    fn test_secp256r1_add_simple() {
        setup_logger();
        let program = Program::from(SECP256R1_ADD_ELF).unwrap();
        run_test::<CpuProver<_, _>>(program).unwrap();
    }

    #[test]
    fn test_bn254_add_simple() {
        setup_logger();
        let program = Program::from(BN254_ADD_ELF).unwrap();
        run_test::<CpuProver<_, _>>(program).unwrap();
    }

    #[test]
    fn test_bn254_mul_simple() {
        setup_logger();
        let program = Program::from(BN254_MUL_ELF).unwrap();
        run_test::<CpuProver<_, _>>(program).unwrap();
    }

    #[test]
    fn test_secp256k1_mul_simple() {
        setup_logger();
        let program = Program::from(SECP256K1_MUL_ELF).unwrap();
        run_test::<CpuProver<_, _>>(program).unwrap();
    }

    #[test]
    fn test_bls12381_add_simple() {
        setup_logger();
        let program = Program::from(BLS12381_ADD_ELF).unwrap();
        run_test::<CpuProver<_, _>>(program).unwrap();
    }

    #[test]
    fn test_bls12381_double_simple() {
        setup_logger();
        let program = Program::from(BLS12381_DOUBLE_ELF).unwrap();
        run_test::<CpuProver<_, _>>(program).unwrap();
    }

    #[test]
    fn test_bls12381_mul_simple() {
        setup_logger();
        let program = Program::from(BLS12381_MUL_ELF).unwrap();
        run_test::<CpuProver<_, _>>(program).unwrap();
    }
}
