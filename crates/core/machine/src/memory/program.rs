use core::{
    borrow::{Borrow, BorrowMut},
    mem::size_of,
};

use p3_air::{Air, AirBuilder, BaseAir, WindowAccess};
use p3_field::{PrimeCharacteristicRing, PrimeField32};
use p3_matrix::dense::RowMajorMatrix;
use p3_maybe_rayon::prelude::*;
use zkm_core_executor::{ExecutionRecord, Program};
use zkm_derive::AlignedBorrow;
use zkm_pcs::{
    air::{AirLookup, LookupScope, MachineAir, PublicValues, ZKMAirBuilder, ZKM_PROOF_NUM_PV_ELTS},
    LookupKind, Word,
};

use crate::{
    operations::IsZeroOperation,
    utils::{next_power_of_two, pad_rows_fixed, zeroed_f_vec},
    CoreChipError,
};

/// The number of preprocessed program memory columns.
pub const NUM_MEMORY_PROGRAM_PREPROCESSED_COLS: usize =
    size_of::<MemoryProgramPreprocessedCols<u8>>();

/// The number of main program memory columns.
pub const NUM_MEMORY_PROGRAM_MULT_COLS: usize = size_of::<MemoryProgramMultCols<u8>>();

/// One word of the program's memory image.
#[derive(AlignedBorrow, Clone, Copy, Default)]
#[repr(C)]
pub struct MemoryProgramPreprocessedCols<T> {
    pub addr: T,
    pub value: Word<T>,
    pub is_real: T,
}

/// Whether the shard sends the image.
#[derive(AlignedBorrow, Clone, Copy, Default)]
#[repr(C)]
pub struct MemoryProgramMultCols<T> {
    /// `is_real` in the first shard, zero in every other.
    pub multiplicity: T,

    /// Whether the shard is the first shard.
    pub is_first_shard: IsZeroOperation<T>,
}

/// The program's memory image as a preprocessed table, so the image is bound
/// by the verifying key. Every shard carries it, and the first shard sends
/// each word `(addr, value)` to [`super::MemoryImageChip`], which puts it on
/// the cross-shard memory bus as the initial value of its address.
#[derive(Default)]
pub struct MemoryProgramChip;

impl MemoryProgramChip {
    pub const fn new() -> Self {
        Self {}
    }
}

impl<F: PrimeField32> MachineAir<F> for MemoryProgramChip {
    type Record = ExecutionRecord;

    type Program = Program;

    type Error = CoreChipError;

    fn name(&self) -> String {
        "MemoryProgram".to_string()
    }

    fn generate_preprocessed_trace(&self, program: &Self::Program) -> Option<RowMajorMatrix<F>> {
        let nb_rows = program.image.len();
        let size_log2 = None;
        let padded_nb_rows = next_power_of_two(
            nb_rows,
            size_log2,
            <MemoryProgramChip as MachineAir<F>>::name(self).as_str(),
        );
        let mut values = zeroed_f_vec(padded_nb_rows * NUM_MEMORY_PROGRAM_PREPROCESSED_COLS);
        let chunk_size = std::cmp::max((nb_rows + 1) / num_cpus::get(), 1);

        let image = program.image.iter().collect::<Vec<_>>();
        values
            .par_chunks_mut(chunk_size * NUM_MEMORY_PROGRAM_PREPROCESSED_COLS)
            .enumerate()
            .for_each(|(i, rows)| {
                rows.chunks_mut(NUM_MEMORY_PROGRAM_PREPROCESSED_COLS).enumerate().for_each(
                    |(j, row)| {
                        let idx = i * chunk_size + j;
                        if idx < nb_rows {
                            let (&addr, &word) = image[idx];
                            let cols: &mut MemoryProgramPreprocessedCols<F> = row.borrow_mut();
                            cols.addr = F::from_u32(addr);
                            cols.value = Word::from(word);
                            cols.is_real = F::ONE;
                        }
                    },
                );
            });

        Some(RowMajorMatrix::new(values, NUM_MEMORY_PROGRAM_PREPROCESSED_COLS))
    }

    fn generate_dependencies(
        &self,
        _input: &ExecutionRecord,
        _output: &mut ExecutionRecord,
    ) -> Result<(), Self::Error> {
        Ok(())
    }

    fn generate_trace(
        &self,
        input: &ExecutionRecord,
        _output: &mut ExecutionRecord,
    ) -> Result<RowMajorMatrix<F>, Self::Error> {
        let shard = input.public_values.shard;
        let mut row = [F::ZERO; NUM_MEMORY_PROGRAM_MULT_COLS];
        let cols: &mut MemoryProgramMultCols<F> = row.as_mut_slice().borrow_mut();
        cols.multiplicity = F::from_bool(shard == 1);
        cols.is_first_shard.populate_from_field_element(F::from_u32(shard) - F::ONE);

        let mut rows = vec![row; input.program.image.len()];
        pad_rows_fixed(
            &mut rows,
            || [F::ZERO; NUM_MEMORY_PROGRAM_MULT_COLS],
            None,
            <MemoryProgramChip as MachineAir<F>>::name(self).as_str(),
        );

        Ok(RowMajorMatrix::new(rows.into_iter().flatten().collect(), NUM_MEMORY_PROGRAM_MULT_COLS))
    }

    fn num_rows(&self, input: &Self::Record) -> Option<usize> {
        Some(next_power_of_two(
            input.program.image.len(),
            None,
            <MemoryProgramChip as MachineAir<F>>::name(self).as_str(),
        ))
    }

    fn included(&self, _: &Self::Record) -> bool {
        true
    }
}

impl<F> BaseAir<F> for MemoryProgramChip {
    fn width(&self) -> usize {
        NUM_MEMORY_PROGRAM_MULT_COLS
    }

    fn preprocessed_width(&self) -> usize {
        NUM_MEMORY_PROGRAM_PREPROCESSED_COLS
    }
}

// The deferred-shard area cut charges every shard this table's main columns.
const _: () = assert!(
    NUM_MEMORY_PROGRAM_MULT_COLS == zkm_core_executor::deferred_plan::MEMORY_PROGRAM_MAIN_COLS
);

impl<AB> Air<AB> for MemoryProgramChip
where
    AB: ZKMAirBuilder,
{
    fn eval(&self, builder: &mut AB) {
        let main = builder.main();
        let preprocessed = builder.preprocessed();

        let prep_local = preprocessed.current_slice();
        let prep_local: MemoryProgramPreprocessedCols<AB::Var> = *(*prep_local).borrow();
        let mult_local = main.current_slice();
        let mult_local: MemoryProgramMultCols<AB::Var> = *(*mult_local).borrow();

        let public_values_slice: [AB::PublicVar; ZKM_PROOF_NUM_PV_ELTS] =
            core::array::from_fn(|i| builder.public_values()[i]);
        let public_values: &PublicValues<Word<AB::PublicVar>, AB::PublicVar> =
            public_values_slice.as_slice().borrow();

        IsZeroOperation::<AB::F>::eval(
            builder,
            public_values.shard.into() - AB::Expr::ONE,
            mult_local.is_first_shard,
            prep_local.is_real.into(),
        );

        builder.assert_bool(mult_local.multiplicity);
        builder
            .when(mult_local.is_first_shard.result)
            .assert_eq(mult_local.multiplicity, prep_local.is_real);
        builder.when_not(mult_local.is_first_shard.result).assert_zero(mult_local.multiplicity);

        let mut values = vec![prep_local.addr.into()];
        values.extend(prep_local.value.map(Into::into));
        builder.send(
            AirLookup::new(values, mult_local.multiplicity.into(), LookupKind::MemoryImage),
            LookupScope::Local,
        );
    }
}

#[cfg(test)]
mod tests {
    use core::borrow::BorrowMut;

    use p3_field::PrimeCharacteristicRing;
    use p3_koala_bear::KoalaBear;
    use zkm_core_executor::ZKMContext;
    use zkm_pcs::{
        koala_bear_poseidon2::KoalaBearPoseidon2, CpuProver, MachineProver, ZKMCoreOpts,
    };

    use super::MemoryProgramMultCols;
    use crate::{
        mips::MipsAir,
        programs::tests::fibonacci_program,
        utils::{
            fibonacci_stdin, multi_shard_opts, prove_edited, prove_with_context, verify_core_proof,
            RawTraces,
        },
    };

    fn prover() -> CpuProver<KoalaBearPoseidon2, MipsAir<KoalaBear>> {
        CpuProver::new(MipsAir::machine(KoalaBearPoseidon2::new()))
    }

    /// Whether the honest verifier accepts fibonacci proven under `opts`, in
    /// at least `shards` shards, with its MemoryProgram multiplicities set by
    /// `edit`.
    fn verifies_with_image_sent(
        opts: ZKMCoreOpts,
        shards: usize,
        edit: impl FnOnce(&mut [RawTraces]),
    ) -> bool {
        let program = fibonacci_program();
        let proof = prove_edited(
            &prover(),
            &program,
            &fibonacci_stdin(),
            opts,
            |shards, _| edit(shards),
            |_, global| global.clone(),
            1,
        );
        assert!(proof.shard_proofs.len() >= shards, "{} shards", proof.shard_proofs.len());
        verify_core_proof(&program, &proof).is_ok()
    }

    fn set_multiplicities(trace: &mut RawTraces, rows: usize, multiplicity: KoalaBear) {
        let trace = trace.get_mut("MemoryProgram").unwrap();
        let width = trace.width;
        for row in trace.values.chunks_mut(width).take(rows) {
            let cols: &mut MemoryProgramMultCols<KoalaBear> = row.borrow_mut();
            cols.multiplicity = multiplicity;
        }
    }

    /// The first shard sends the program image to the memory bus once; a first
    /// shard that withholds it is rejected.
    #[test]
    fn the_first_shard_must_send_the_image() {
        let rows = fibonacci_program().image.len();
        assert!(!verifies_with_image_sent(ZKMCoreOpts::default(), 1, |shards| {
            set_multiplicities(&mut shards[0], rows, KoalaBear::ZERO)
        }));
    }

    /// A later shard that sends the image a second time is rejected.
    #[test]
    fn a_later_shard_must_not_send_the_image() {
        let rows = fibonacci_program().image.len();
        assert!(!verifies_with_image_sent(multi_shard_opts(), 2, |shards| {
            set_multiplicities(&mut shards[1], rows, KoalaBear::ONE)
        }));
    }

    /// A proof made over an altered image is rejected by the honest key, even
    /// with the honest preprocessed commitment put in the proving key so the
    /// transcripts agree.
    #[test]
    fn a_proof_over_an_altered_image_is_rejected() {
        let program = fibonacci_program();
        let mut altered = program.clone();
        let (&addr, &word) = altered.image.iter().next_back().unwrap();
        altered.image.insert(addr, word ^ 1);

        let machine = MipsAir::machine(KoalaBearPoseidon2::new());
        let (_, vk) = machine.setup(&program);
        let prover = prover();
        let (mut pk, _) = prover.setup(&altered);
        pk.commit = vk.commit.clone();
        let (proof, _, _) = prove_with_context::<KoalaBearPoseidon2, _>(
            &prover,
            &pk,
            altered,
            &fibonacci_stdin(),
            ZKMCoreOpts::default(),
            ZKMContext::default(),
        )
        .unwrap();
        assert!(verify_core_proof(&program, &proof).is_err());
    }
}
