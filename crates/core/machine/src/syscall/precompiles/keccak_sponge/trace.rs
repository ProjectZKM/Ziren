use core::borrow::BorrowMut;

use p3_field::PrimeField32;
use p3_matrix::dense::RowMajorMatrix;
use zkm_core_executor::events::{KeccakSpongeEvent, PrecompileEvent};
use zkm_core_executor::syscalls::SyscallCode;
use zkm_core_executor::{ExecutionRecord, Program};
use zkm_pcs::keccak_layers::{
    keccak_rounds, CHIP_NAME, MAX_PERMS_PER_SHARD, NUM_VARS, ROUNDS_PER_ROW, ROWS_PER_PERM,
};
use zkm_pcs::{MachineAir, PicusInfo};

use super::columns::{KeccakSpongeCols, NUM_KECCAK_SPONGE_COLS};
use super::{KeccakSpongeChip, BITS_PER_LIMB};
use crate::{utils::next_multiple_of_32, CoreChipError};

fn sponge_events(record: &ExecutionRecord) -> impl Iterator<Item = &KeccakSpongeEvent> {
    record.get_precompile_events(SyscallCode::KECCAK_SPONGE).iter().map(|(_, event)| match event {
        PrecompileEvent::KeccakSponge(event) => event,
        _ => unreachable!(),
    })
}

impl<F: PrimeField32> MachineAir<F> for KeccakSpongeChip {
    type Record = ExecutionRecord;
    type Program = Program;
    type Error = CoreChipError;

    fn name(&self) -> String {
        CHIP_NAME.to_string()
    }

    fn picus_info(&self) -> PicusInfo {
        KeccakSpongeCols::<u8>::picus_info()
    }

    /// Nothing to add: the AIR looks up no bytes.  The default would build the whole
    /// trace and drop it.
    fn generate_dependencies(
        &self,
        _input: &Self::Record,
        _output: &mut Self::Record,
    ) -> Result<(), Self::Error> {
        Ok(())
    }

    fn num_rows(&self, input: &Self::Record) -> Option<usize> {
        let blocks: usize = sponge_events(input).map(KeccakSpongeEvent::num_blocks).sum();
        Some(next_multiple_of_32(ROWS_PER_PERM * blocks, None, CHIP_NAME))
    }

    fn generate_trace(
        &self,
        input: &Self::Record,
        _: &mut Self::Record,
    ) -> Result<RowMajorMatrix<F>, Self::Error> {
        let height = <Self as MachineAir<F>>::num_rows(self, input).unwrap();
        assert!(
            height < 1 << NUM_VARS,
            "a Keccak shard holds at most {MAX_PERMS_PER_SHARD} permutations, this one has \
             {height} rows"
        );
        let mut values = F::zero_vec(height * NUM_KECCAK_SPONGE_COLS);
        let mut rows = values.chunks_mut(NUM_KECCAK_SPONGE_COLS);
        for event in sponge_events(input) {
            for (block, state) in event.xored_state_list.iter().enumerate() {
                let mut state = *state;
                for (i, row) in rows.by_ref().take(ROWS_PER_PERM).enumerate() {
                    let cols: &mut KeccakSpongeCols<F> = row.borrow_mut();
                    for (bits, lane) in cols.state.as_chunks_mut::<64>().0.iter_mut().zip(state) {
                        *bits = core::array::from_fn(|z| F::from_bool((lane >> z) & 1 == 1));
                    }
                    cols.flags[i] = F::ONE;
                    keccak_rounds(&mut state, ROUNDS_PER_ROW * i, ROUNDS_PER_ROW);
                    for (limbs, lane) in cols.out.as_chunks_mut::<4>().0.iter_mut().zip(state) {
                        *limbs = core::array::from_fn(|l| {
                            F::from_u16((lane >> (l * BITS_PER_LIMB)) as u16)
                        });
                    }
                    cols.shard = F::from_u32(event.shard);
                    cols.clk = F::from_u32(event.clk);
                    cols.block = F::from_u32(block as u32);
                }
            }
        }
        Ok(RowMajorMatrix::new(values, NUM_KECCAK_SPONGE_COLS))
    }

    fn included(&self, shard: &Self::Record) -> bool {
        !shard.get_precompile_events(SyscallCode::KECCAK_SPONGE).is_empty()
    }
}
