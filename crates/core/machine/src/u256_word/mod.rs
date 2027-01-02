//! The core-shard chips of the `U256_*` syscalls (256-bit word operations).
//!
//! Each chip takes the `syscall` instruction's local syscall lookup itself (the core
//! `SyscallChip` emits no row for these calls), and accesses the 16 words of the two slots
//! through the core shard's local memory argument, all at `clk + 1`.  Two accesses of one word
//! at one timestamp cannot both be proved, so overlapping slots are unprovable; the executor
//! refuses them.
//!
//! The written words are linear in the columns (lookup values must be), so every chip proves
//! one fixed mapping from read words to written words:
//!
//! | chip | calls |
//! |---|---|
//! | `U256Copy` | `COPY` |
//! | `U256Swap` | `SWAP` |
//! | `U256RevCopy` | `REVCOPY` |
//! | `U256Set` | `SET` |
//! | `U256AddSub` | `ADD`, `SUB` |
//! | `U256Bitwise` | `AND`, `OR`, `XOR`, `NOT` |
//! | `U256Compare` | `LT`, `GT`, `SLT`, `SGT`, `EQ`, `ISZERO` |
//! | `U256Shl` | `SHL` |
//! | `U256Shr` | `SHR`, `SAR` |
//!
//! Memory words are bytes by the memory argument's invariant, so the accesses are evaluated
//! without byte checks; each chip checks the bytes it writes when they are not read bytes.

mod alu;
mod compare;
mod moves;
mod shift;
#[cfg(test)]
mod tests;

pub use alu::*;
pub use compare::*;
pub use moves::*;
pub use shift::*;

use p3_field::{PrimeCharacteristicRing, PrimeField32};
use zkm_core_executor::{
    events::{
        ByteRecord, MemoryReadRecord, MemoryRecordEnum, MemoryWriteRecord, U256WordChipKind,
        U256WordEvent,
    },
    syscalls::U256_WORD_OPERAND_BYTES,
    ExecutionRecord,
};
use zkm_derive::AlignedBorrow;
use zkm_pcs::air::{LookupScope, ZKMAirBuilder};

use crate::{
    memory::{MemoryReadCols, MemoryStoreCols},
    operations::PtrRangeOperation,
};

/// The columns of a slot pointer: a [`PtrRangeOperation`] to the 32 bytes of the slot.
///
/// `4 word` and `hi` are the halves the `syscall` instruction sends, and the instruction has
/// range-checked `ptr < p`.
pub type U256PtrCols<T> = PtrRangeOperation<T>;

/// The columns of the syscall a row proves.
#[derive(AlignedBorrow, Default, Debug, Clone, Copy)]
#[repr(C)]
pub struct U256CallCols<T> {
    pub shard: T,
    /// The clock cycle of the `syscall` instruction; the accesses are at `clk + 1`.
    pub clk: T,
    /// `a0`, the address of `x`.
    pub x_ptr: U256PtrCols<T>,
    /// `a1`, the address of `y` (not a pointer for `NOT` and `ISZERO`).
    pub y_ptr: U256PtrCols<T>,
}

impl<F: PrimeField32> U256CallCols<F> {
    pub fn populate(&mut self, event: &U256WordEvent, blu: &mut impl ByteRecord) {
        self.shard = F::from_u32(event.shard);
        self.clk = F::from_u32(event.clk);
        self.x_ptr.populate(event.x_ptr, U256_WORD_OPERAND_BYTES, true, blu);
        self.y_ptr.populate(event.arg2, U256_WORD_OPERAND_BYTES, event.op.reads_y(), blu);
    }
}

/// The two 16-bit halves of a pointer, as the `syscall` instruction sends them.
pub(crate) fn ptr_halves<AB: ZKMAirBuilder>(ptr: &U256PtrCols<AB::Var>) -> [AB::Expr; 2] {
    [ptr.lo::<AB>(), ptr.hi.into()]
}

/// The range checks of a slot pointer (see [`PtrRangeOperation`]).
pub(crate) fn eval_ptr<AB: ZKMAirBuilder>(
    builder: &mut AB,
    ptr: &U256PtrCols<AB::Var>,
    mult: AB::Expr,
) {
    PtrRangeOperation::<AB::Var>::eval(builder, ptr, U256_WORD_OPERAND_BYTES, mult);
}

/// The events of the chip `kind`.
pub fn u256_events(
    input: &ExecutionRecord,
    kind: U256WordChipKind,
) -> impl Iterator<Item = &U256WordEvent> {
    input.u256_word_events.iter().filter(move |e| e.op.chip() == kind)
}

/// Populate the columns of a written word.
pub fn populate_store<F: PrimeField32>(
    cols: &mut MemoryStoreCols<F>,
    record: MemoryWriteRecord,
    blu: &mut impl ByteRecord,
) {
    cols.populate_trusted(MemoryRecordEnum::Write(record), blu);
}

/// Populate the columns of a read word (`record` is a write of the word's own value).
pub fn populate_read<F: PrimeField32>(
    cols: &mut MemoryReadCols<F>,
    record: MemoryWriteRecord,
    blu: &mut impl ByteRecord,
) {
    debug_assert_eq!(record.value, record.prev_value);
    cols.populate_trusted(
        MemoryReadRecord {
            value: record.value,
            shard: record.shard,
            timestamp: record.timestamp,
            prev_shard: record.prev_shard,
            prev_timestamp: record.prev_timestamp,
        },
        blu,
    );
}

/// The address of word `i` of the slot at `ptr`.
pub(crate) fn word_addr<AB: ZKMAirBuilder>(ptr: &U256PtrCols<AB::Var>, i: usize) -> AB::Expr {
    ptr.ptr::<AB>() + AB::Expr::from_usize(4 * i)
}

/// Receive the `syscall` instruction's lookup: `[shard, clk, id, a0 halves, a1 halves, 0]`,
/// with `id` the `SyscallCode::lookup_id` of the call.
pub(crate) fn receive_call<AB: ZKMAirBuilder>(
    builder: &mut AB,
    shard: AB::Var,
    clk: AB::Var,
    syscall_id: AB::Expr,
    x_ptr: [AB::Expr; 2],
    arg2: [AB::Expr; 2],
    is_real: AB::Expr,
) {
    builder.receive_syscall_halves(
        shard,
        clk,
        syscall_id,
        x_ptr,
        arg2,
        AB::Expr::ZERO,
        is_real,
        LookupScope::Local,
    );
}

/// The 16-bit limb `k` (`0..16`) of a slot given as eight words of bytes.
pub(crate) fn limb16<AB: ZKMAirBuilder, E: Into<AB::Expr> + Copy>(
    words: &[[E; 4]; 8],
    k: usize,
) -> AB::Expr {
    let w = &words[k / 2];
    let j = 2 * (k % 2);
    w[j].into() + w[j + 1].into() * AB::Expr::from_u32(256)
}

/// The rows of the events of one chip, padded with zero rows.
pub(crate) fn rows_of<F: PrimeField32, const W: usize>(
    input: &ExecutionRecord,
    kind: U256WordChipKind,
    name: &str,
    row: impl Fn(&U256WordEvent, &mut [F], &mut Vec<zkm_core_executor::events::ByteLookupEvent>) + Sync,
) -> Vec<F> {
    use p3_maybe_rayon::prelude::{IntoParallelIterator, ParallelIterator};
    let events: Vec<&U256WordEvent> = u256_events(input, kind).collect();
    let n = crate::utils::next_multiple_of_32(events.len(), None, name);
    let mut values = vec![F::ZERO; n * W];
    let filled: Vec<[F; W]> = events
        .into_par_iter()
        .map(|e| {
            let mut r = [F::ZERO; W];
            let mut blu = Vec::new();
            row(e, &mut r, &mut blu);
            r
        })
        .collect();
    for (i, r) in filled.iter().enumerate() {
        values[i * W..(i + 1) * W].copy_from_slice(r);
    }
    values
}

/// The byte lookups of the events of one chip.
pub(crate) fn lookups_of<F: PrimeField32, const W: usize>(
    input: &ExecutionRecord,
    output: &mut ExecutionRecord,
    kind: U256WordChipKind,
    row: impl Fn(&U256WordEvent, &mut [F], &mut zkm_core_executor::events::ByteLookupMap) + Sync,
) {
    use p3_maybe_rayon::prelude::{ParallelIterator, ParallelSlice};
    let events: Vec<&U256WordEvent> = u256_events(input, kind).collect();
    let chunk = std::cmp::max(events.len() / num_cpus::get(), 1);
    let maps: Vec<zkm_core_executor::events::ByteLookupMap> = events
        .par_chunks(chunk)
        .map(|chunk| {
            let mut blu = zkm_core_executor::events::ByteLookupMap::default();
            for e in chunk {
                let mut r = [F::ZERO; W];
                row(e, &mut r, &mut blu);
            }
            blu
        })
        .collect();
    output.add_byte_lookup_events_from_maps(maps.iter().collect());
}

/// The `MachineAir` items shared by the chips: name, rows, trace, lookups and inclusion.
macro_rules! u256_machine_air {
    ($chip:ident, $name:literal, $cols:ident, $width:ident, $kind:expr) => {
        impl<F: p3_field::PrimeField32> zkm_pcs::air::MachineAir<F> for $chip {
            type Record = zkm_core_executor::ExecutionRecord;
            type Program = zkm_core_executor::Program;
            type Error = crate::CoreChipError;

            fn name(&self) -> String {
                $name.to_string()
            }

            fn picus_info(&self) -> zkm_pcs::air::PicusInfo {
                $cols::<u8>::picus_info()
            }

            /// `U256Shl` constrains `is_sar` to zero, so its `is_sar` module would be
            /// contradictory.
            fn picus_selector_specialization_allowed(&self, selector_name: &str) -> bool {
                !($name == "U256Shl" && selector_name == "is_sar")
            }

            fn num_rows(&self, input: &Self::Record) -> Option<usize> {
                Some(crate::utils::next_multiple_of_32(
                    crate::u256_word::u256_events(input, $kind).count(),
                    None,
                    $name,
                ))
            }

            fn generate_trace(
                &self,
                input: &Self::Record,
                _: &mut Self::Record,
            ) -> Result<p3_matrix::dense::RowMajorMatrix<F>, Self::Error> {
                let values =
                    crate::u256_word::rows_of::<F, $width>(input, $kind, $name, |e, row, blu| {
                        let cols: &mut $cols<F> = core::borrow::BorrowMut::borrow_mut(row);
                        cols.populate(e, blu);
                    });
                Ok(p3_matrix::dense::RowMajorMatrix::new(values, $width))
            }

            fn generate_dependencies(
                &self,
                input: &Self::Record,
                output: &mut Self::Record,
            ) -> Result<(), Self::Error> {
                crate::u256_word::lookups_of::<F, $width>(input, output, $kind, |e, row, blu| {
                    let cols: &mut $cols<F> = core::borrow::BorrowMut::borrow_mut(row);
                    cols.populate(e, blu);
                });
                Ok(())
            }

            fn included(&self, shard: &Self::Record) -> bool {
                crate::u256_word::u256_events(shard, $kind).next().is_some()
            }
        }

        impl<F> p3_air::BaseAir<F> for $chip {
            fn width(&self) -> usize {
                $width
            }
        }
    };
}
pub(crate) use u256_machine_air;
