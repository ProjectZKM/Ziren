use core::{
    borrow::{Borrow, BorrowMut},
    mem::size_of,
};
use std::marker::PhantomData;
use zkm_derive::PicusAnnotations;
use zkm_pcs::PicusInfo;

use crate::{air::MemoryAirBuilder, utils::pad_rows_with_err, CoreChipError};
use generic_array::GenericArray;
use num::{BigUint, One};
use p3_air::{Air, AirBuilder, BaseAir, WindowAccess};
use p3_field::{PrimeCharacteristicRing, PrimeField32};
use p3_matrix::dense::RowMajorMatrix;
use typenum::U32;
use zkm_core_executor::{
    events::{ByteLookupEvent, ByteRecord, EdDecompressEvent, FieldOperation, PrecompileEvent},
    syscalls::SyscallCode,
    ExecutionRecord, Program,
};
use zkm_curves::{
    edwards::{
        ed25519::{ed25519_sqrt, Ed25519BaseField},
        EdwardsParameters, WordsFieldElement, WORDS_FIELD_ELEMENT,
    },
    params::{limbs_from_vec, FieldParameters, Limbs},
    CurveError, COMPRESSED_POINT_BYTES,
};
use zkm_derive::AlignedBorrow;
use zkm_pcs::air::{BaseAirBuilder, LookupScope, MachineAir, ZKMAirBuilder};

use crate::{
    memory::{MemoryReadCols, MemoryWriteCols},
    operations::{
        field::{field_op::FieldOpCols, field_sqrt::FieldSqrtCols, range::FieldLtCols},
        PtrRangeOperation,
    },
    utils::{limbs_from_access, limbs_from_prev_access, next_multiple_of_32},
};

pub const NUM_ED_DECOMPRESS_COLS: usize = size_of::<EdDecompressCols<u8>>();

/// The bytes `ptr` points to: the `x` the call writes, then the compressed `y` it reads.
const SLICE_BYTES: u32 = (4 * WORDS_FIELD_ELEMENT + COMPRESSED_POINT_BYTES) as u32;

/// A set of columns to compute `EdDecompress` given a pointer to a 16 word slice formatted as such:
/// The 31st byte of the slice is the sign bit. The second half of the slice is the 255-bit
/// compressed Y (without sign bit).
///
/// After `EdDecompress`, the first 32 bytes of the slice are overwritten with the decompressed X.
#[derive(PicusAnnotations, Debug, Clone, AlignedBorrow)]
#[repr(C)]
pub struct EdDecompressCols<T> {
    pub is_real: T,
    pub shard: T,
    pub clk: T,
    pub ptr: T,
    pub ptr_range: PtrRangeOperation<T>,
    pub sign: T,
    pub x_access: GenericArray<MemoryWriteCols<T>, WordsFieldElement>,
    pub y_access: GenericArray<MemoryReadCols<T>, WordsFieldElement>,
    pub(crate) neg_x_range: FieldLtCols<T, Ed25519BaseField>,
    pub(crate) y_range: FieldLtCols<T, Ed25519BaseField>,
    pub(crate) yy: FieldOpCols<T, Ed25519BaseField>,
    pub(crate) u: FieldOpCols<T, Ed25519BaseField>,
    pub(crate) dyy: FieldOpCols<T, Ed25519BaseField>,
    pub(crate) v: FieldOpCols<T, Ed25519BaseField>,
    pub(crate) u_div_v: FieldOpCols<T, Ed25519BaseField>,
    pub(crate) x: FieldSqrtCols<T, Ed25519BaseField>,
    pub(crate) neg_x: FieldOpCols<T, Ed25519BaseField>,
}

impl<F: PrimeField32> EdDecompressCols<F> {
    pub fn populate<P: FieldParameters, E: EdwardsParameters>(
        &mut self,
        event: EdDecompressEvent,
        record: &mut ExecutionRecord,
    ) -> Result<(), CurveError> {
        let mut new_byte_lookup_events = Vec::new();
        self.is_real = F::from_bool(true);
        self.shard = F::from_u32(event.shard);
        self.clk = F::from_u32(event.clk);
        self.ptr = F::from_u32(event.ptr);
        self.ptr_range.populate(event.ptr, SLICE_BYTES, true, &mut new_byte_lookup_events);
        self.sign = F::from_bool(event.sign);
        for i in 0..8 {
            self.x_access[i].populate(event.x_memory_records[i], &mut new_byte_lookup_events);
            self.y_access[i].populate(event.y_memory_records[i], &mut new_byte_lookup_events);
        }

        let y = &BigUint::from_bytes_le(&event.y_bytes);
        self.populate_field_ops::<E>(&mut new_byte_lookup_events, y)?;

        record.add_byte_lookup_events(new_byte_lookup_events);
        Ok(())
    }

    fn populate_field_ops<E: EdwardsParameters>(
        &mut self,
        blu_events: &mut Vec<ByteLookupEvent>,
        y: &BigUint,
    ) -> Result<(), CurveError> {
        let one = BigUint::one();
        self.y_range.populate(blu_events, y, &Ed25519BaseField::modulus());
        let yy = self.yy.populate(blu_events, y, y, FieldOperation::Mul);
        let u = self.u.populate(blu_events, &yy, &one, FieldOperation::Sub);
        let dyy = self.dyy.populate(blu_events, &E::d_biguint(), &yy, FieldOperation::Mul);
        let v = self.v.populate(blu_events, &one, &dyy, FieldOperation::Add);
        let u_div_v = self.u_div_v.populate(blu_events, &u, &v, FieldOperation::Div);
        let x = self.x.populate(blu_events, &u_div_v, ed25519_sqrt)?;
        let neg_x = self.neg_x.populate(blu_events, &BigUint::ZERO, &x, FieldOperation::Sub);
        self.neg_x_range.populate(blu_events, &neg_x, &Ed25519BaseField::modulus());
        Ok(())
    }
}

impl<V: Copy> EdDecompressCols<V> {
    pub fn eval<AB: ZKMAirBuilder<Var = V>, P: FieldParameters, E: EdwardsParameters>(
        &self,
        builder: &mut AB,
    ) where
        V: Into<AB::Expr>,
    {
        builder.assert_bool(self.sign);

        let y: Limbs<V, U32> = limbs_from_prev_access(&self.y_access);
        let modulus = limbs_from_vec::<AB::Expr, P::Limbs, AB::F>(P::to_limbs_field_vec(
            &Ed25519BaseField::modulus(),
        ));
        self.y_range.eval(builder, &y, &modulus, self.is_real);
        self.yy.eval(builder, &y, &y, FieldOperation::Mul, self.is_real);
        self.u.eval(
            builder,
            &self.yy.result,
            &[AB::Expr::ONE].iter(),
            FieldOperation::Sub,
            self.is_real,
        );
        let d_biguint = E::d_biguint();
        let d_const = E::BaseField::to_limbs_field::<AB::F, _>(&d_biguint);
        self.dyy.eval(builder, &d_const, &self.yy.result, FieldOperation::Mul, self.is_real);
        self.v.eval(
            builder,
            &[AB::Expr::ONE].iter(),
            &self.dyy.result,
            FieldOperation::Add,
            self.is_real,
        );
        self.u_div_v.eval(
            builder,
            &self.u.result,
            &self.v.result,
            FieldOperation::Div,
            self.is_real,
        );
        self.x.eval(builder, &self.u_div_v.result, AB::F::ZERO, self.is_real);
        self.neg_x.eval(
            builder,
            &[AB::Expr::ZERO].iter(),
            &self.x.multiplication.result,
            FieldOperation::Sub,
            self.is_real,
        );
        self.neg_x_range.eval(builder, &self.neg_x.result, &modulus, self.is_real);

        builder.eval_memory_access_slice(
            self.shard,
            self.clk,
            self.ptr,
            &self.x_access,
            self.is_real,
        );
        builder.eval_memory_access_slice(
            self.shard,
            self.clk,
            self.ptr.into() + AB::F::from_u32(32),
            &self.y_access,
            self.is_real,
        );

        let x_limbs: Limbs<V, U32> = limbs_from_access(&self.x_access);
        builder.when(self.is_real).when(self.sign).assert_all_eq(self.neg_x.result, x_limbs);
        builder
            .when(self.is_real)
            .when_not(self.sign)
            .assert_all_eq(self.x.multiplication.result, x_limbs);

        builder.receive_syscall(
            self.shard,
            self.clk,
            AB::F::from_u32(SyscallCode::ED_DECOMPRESS.syscall_id()),
            self.ptr,
            self.sign,
            self.is_real,
            LookupScope::Local,
        );
        PtrRangeOperation::<V>::eval_ptr(
            builder,
            self.ptr,
            &self.ptr_range,
            SLICE_BYTES,
            self.is_real.into(),
        );
    }
}

#[derive(Default)]
pub struct EdDecompressChip<E> {
    _phantom: PhantomData<E>,
}

impl<E: EdwardsParameters> EdDecompressChip<E> {
    pub const fn new() -> Self {
        Self { _phantom: PhantomData }
    }
}

impl<F: PrimeField32, E: EdwardsParameters> MachineAir<F> for EdDecompressChip<E> {
    type Record = ExecutionRecord;

    type Program = Program;

    type Error = CoreChipError;

    fn name(&self) -> String {
        "EdDecompress".to_string()
    }

    fn picus_info(&self) -> PicusInfo {
        EdDecompressCols::<u8>::picus_info()
    }

    fn num_rows(&self, input: &Self::Record) -> Option<usize> {
        let nb_rows = next_multiple_of_32(
            input.get_precompile_events(SyscallCode::ED_DECOMPRESS).len(),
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
        let mut rows = Vec::new();
        let events = input.get_precompile_events(SyscallCode::ED_DECOMPRESS);

        for (_, event) in events {
            let event = if let PrecompileEvent::EdDecompress(event) = event {
                event
            } else {
                unreachable!();
            };
            let mut row = [F::ZERO; NUM_ED_DECOMPRESS_COLS];
            let cols: &mut EdDecompressCols<F> = row.as_mut_slice().borrow_mut();
            cols.populate::<E::BaseField, E>(event.clone(), output)
                .map_err(CoreChipError::CurveError)?;

            rows.push(row);
        }

        pad_rows_with_err(
            &mut rows,
            || {
                let mut row = [F::ZERO; NUM_ED_DECOMPRESS_COLS];
                let cols: &mut EdDecompressCols<F> = row.as_mut_slice().borrow_mut();
                let zero = BigUint::ZERO;
                cols.populate_field_ops::<E>(&mut vec![], &zero)
                    .map_err(CoreChipError::CurveError)?;
                Ok(row)
            },
            <Self as MachineAir<F>>::num_rows(self, input).unwrap(),
        )?;

        Ok(RowMajorMatrix::new(
            rows.into_iter().flatten().collect::<Vec<_>>(),
            NUM_ED_DECOMPRESS_COLS,
        ))
    }

    fn included(&self, shard: &Self::Record) -> bool {
        !shard.get_precompile_events(SyscallCode::ED_DECOMPRESS).is_empty()
    }
}

impl<F, E: EdwardsParameters> BaseAir<F> for EdDecompressChip<E> {
    fn width(&self) -> usize {
        NUM_ED_DECOMPRESS_COLS
    }
}

impl<AB, E: EdwardsParameters> Air<AB> for EdDecompressChip<E>
where
    AB: ZKMAirBuilder,
{
    fn eval(&self, builder: &mut AB) {
        let main = builder.main();
        let local = main.current_slice();
        let local: &EdDecompressCols<AB::Var> = (*local).borrow();

        local.eval::<AB, E::BaseField, E>(builder);
    }
}

#[cfg(test)]
pub mod tests {
    use super::*;
    use itertools::Itertools;
    use p3_field::extension::QuinticTrinomialExtensionField;
    use p3_koala_bear::KoalaBear;
    use p3_matrix::Matrix;
    use test_artifacts::ED_DECOMPRESS_ELF;
    use zkm_core_executor::{ExecutionRecord, Executor, Program};
    use zkm_curves::edwards::ed25519::Ed25519Parameters;
    use zkm_pcs::{constraints_hold_on_row, CpuProver, ZKMCoreOpts};

    use crate::{programs::tests::pointer_call_program, utils};

    fn limbs_to_biguint<F: PrimeField32>(limbs: &[F]) -> BigUint {
        BigUint::from_bytes_le(&limbs.iter().map(|x| x.as_canonical_u32() as u8).collect_vec())
    }

    /// The negation and its binding to memory alone accept `-x + p`.
    struct NegationAndBindingOnly;

    impl<F> BaseAir<F> for NegationAndBindingOnly {
        fn width(&self) -> usize {
            NUM_ED_DECOMPRESS_COLS
        }
    }

    impl<AB: ZKMAirBuilder> Air<AB> for NegationAndBindingOnly {
        fn eval(&self, builder: &mut AB) {
            let main = builder.main();
            let local = main.current_slice();
            let local: &EdDecompressCols<AB::Var> = (*local).borrow();
            local.neg_x.eval(
                builder,
                &[AB::Expr::ZERO].iter(),
                &local.x.multiplication.result,
                FieldOperation::Sub,
                local.is_real,
            );
            let x_limbs: Limbs<AB::Var, U32> = limbs_from_access(&local.x_access);
            builder.when(local.is_real).when(local.sign).assert_all_eq(local.neg_x.result, x_limbs);
        }
    }

    #[test]
    fn non_canonical_negated_x_is_rejected() {
        type F = KoalaBear;
        type EF = QuinticTrinomialExtensionField<KoalaBear>;
        utils::setup_logger();
        let program = Program::from(ED_DECOMPRESS_ELF).unwrap();
        let mut runtime = Executor::new(program, ZKMCoreOpts::default());
        runtime.run().unwrap();
        let record = runtime
            .records
            .iter()
            .find(|r| !r.get_precompile_events(SyscallCode::ED_DECOMPRESS).is_empty())
            .expect("an ED_DECOMPRESS event");
        let chip = EdDecompressChip::<Ed25519Parameters>::new();
        let trace: RowMajorMatrix<F> =
            chip.generate_trace(record, &mut ExecutionRecord::default()).unwrap();
        let honest: Vec<F> = (0..trace.height())
            .map(|i| trace.row_slice(i).unwrap().to_vec())
            .find(|r| {
                let cols: &EdDecompressCols<F> = r.as_slice().borrow();
                cols.is_real == F::ONE && cols.sign == F::ONE
            })
            .expect("an event taking the negated root");
        assert!(constraints_hold_on_row::<F, EF, _>(&chip, &honest, &honest, &[]));

        let p = Ed25519BaseField::modulus();
        let mut row = honest.clone();
        let cols: &mut EdDecompressCols<F> = row.as_mut_slice().borrow_mut();
        let x = limbs_to_biguint(&cols.x.multiplication.result.0);
        let forged = limbs_to_biguint(&cols.neg_x.result.0) + &p;
        assert!(forged.bits() <= 256);
        cols.neg_x.populate_carry_and_witness(&forged, &x, FieldOperation::Add, &p);
        let limbs = Ed25519BaseField::to_limbs_field::<F, _>(&forged);
        for (i, limb) in limbs.0.iter().enumerate() {
            cols.x_access[i / 4].access.value.0[i % 4] = *limb;
        }
        cols.neg_x.result = limbs;
        assert!(
            constraints_hold_on_row::<F, EF, _>(&NegationAndBindingOnly, &row, &row, &[]),
            "the forged row must pass the negation and binding"
        );
        assert!(
            !constraints_hold_on_row::<F, EF, _>(&chip, &row, &row, &[]),
            "the chip must reject a coordinate of p or more"
        );
    }

    #[test]
    fn test_ed_decompress() {
        utils::setup_logger();
        let program = Program::from(ED_DECOMPRESS_ELF).unwrap();
        utils::run_test::<CpuProver<_, _>>(program).unwrap();
    }

    /// The rows of the points with x = 0 and with y = 0, for both signs, as the executor gives
    /// them.
    #[test]
    fn points_of_small_order_satisfy_the_chip() {
        type F = KoalaBear;
        type EF = QuinticTrinomialExtensionField<KoalaBear>;
        let chip = EdDecompressChip::<Ed25519Parameters>::new();
        let p = Ed25519BaseField::modulus();
        for y in [BigUint::ZERO, BigUint::one(), &p - BigUint::one()] {
            for sign in [0, 1] {
                let mut point = vec![0; 8];
                point.extend(y.to_u32_digits());
                point.resize(16, 0);
                let program = pointer_call_program(SyscallCode::ED_DECOMPRESS as u32, &point, sign);
                let mut runtime = Executor::new(program, ZKMCoreOpts::default());
                runtime.run().unwrap();
                let record = runtime
                    .records
                    .iter()
                    .find(|r| !r.get_precompile_events(SyscallCode::ED_DECOMPRESS).is_empty())
                    .unwrap();
                let trace: RowMajorMatrix<F> =
                    chip.generate_trace(record, &mut ExecutionRecord::default()).unwrap();
                let row = trace.row_slice(0).unwrap().to_vec();
                assert!(constraints_hold_on_row::<F, EF, _>(&chip, &row, &row, &[]), "{y} {sign}");
            }
        }
    }
}
