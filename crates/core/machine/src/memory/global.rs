use core::{
    borrow::{Borrow, BorrowMut},
    mem::size_of,
};
use zkm_derive::PicusAnnotations;
use zkm_pcs::PicusInfo;

use p3_air::{Air, AirBuilder, BaseAir, WindowAccess};
use p3_field::{Field, PrimeCharacteristicRing, PrimeField32};
use p3_matrix::dense::RowMajorMatrix;
use p3_maybe_rayon::prelude::*;
use zkm_core_executor::events::{ByteLookupMap, ByteRecord, MemoryInitializeFinalizeEvent};
use zkm_core_executor::{ByteOpcode, ExecutionRecord, Program, INPUT_FLOOR, STACK_GUARD_FLOOR};
use zkm_derive::AlignedBorrow;
use zkm_pcs::{
    air::{AirLookup, LookupScope, MachineAir, ZKMAirBuilder},
    LookupKind,
};

use crate::{
    air::WordAirBuilder,
    utils::{next_multiple_of_32, zeroed_f_vec},
    CoreChipError,
};

use super::MemoryChipType;

/// The high limb of the largest address, `0x7F000000`: the field's order less one.
pub(crate) const TOP_ADDR_HI: u32 = 0x7F00;

/// The high limbs of [`INPUT_FLOOR`] and [`STACK_GUARD_FLOOR`]: an Initialize row may hold a
/// nonzero value only at a high limb in `[INPUT_FLOOR_HI, STACK_GUARD_HI)`, and no row may be
/// at the high limb `STACK_GUARD_HI`, the stack guard band below the stack's region.
pub(crate) const INPUT_FLOOR_HI: u32 = INPUT_FLOOR >> 16;
pub(crate) const STACK_GUARD_HI: u32 = STACK_GUARD_FLOOR >> 16;

/// Whether an Initialize row of `event` holds its value under the flag that allows a
/// nonzero value: only where the value is nonzero, which an honest run has only for
/// input, read into `[INPUT_FLOOR, STACK_GUARD_FLOOR)`.
const fn may_hold_value(event: &MemoryInitializeFinalizeEvent) -> bool {
    event.value != 0
}

/// The low and the high 16 bits of an address.
const fn addr_limbs(addr: u32) -> [u32; 2] {
    [addr & 0xffff, addr >> 16]
}

/// How a row's address compares with the address before it: the previous address, which the
/// control bus gives the row, and the flags and difference the row derives from the two.
struct AddrComparison {
    prev_addr: u32,
    prev_valid: bool,
    is_comp: bool,
    hi_differs: bool,
    /// The difference of the limbs the comparison is decided by, as an integer that wraps.
    gap: u32,
}

impl AddrComparison {
    /// The comparison of row `index`, where `sorted` holds the table's events by address and
    /// `first_prev_addr` is the address the public values give row 0.
    fn new(sorted: &[MemoryInitializeFinalizeEvent], first_prev_addr: u32, index: usize) -> Self {
        let addr = sorted[index].addr;
        let prev_addr = if index == 0 { first_prev_addr } else { sorted[index - 1].addr };
        let [lo, hi] = addr_limbs(addr);
        let [prev_lo, prev_hi] = addr_limbs(prev_addr);
        let hi_differs = hi != prev_hi;
        Self {
            prev_addr,
            prev_valid: index != 1 || first_prev_addr != 0,
            is_comp: index != 0 || prev_addr != 0,
            hi_differs,
            gap: if hi_differs { hi.wrapping_sub(prev_hi) } else { lo.wrapping_sub(prev_lo) },
        }
    }
}

/// The byte lookups one row emits, shared by `generate_dependencies` and the constraints so
/// the two cannot drift: the value bytes in two pairs, both address limbs, the distance of the
/// high limb from [`TOP_ADDR_HI`], on a compared row the gap less one, and on an Initialize
/// row that may hold a nonzero value the two distances that place it in the input region.
fn row_blu_events(
    kind: MemoryChipType,
    event: &MemoryInitializeFinalizeEvent,
    cmp: &AddrComparison,
    blu: &mut impl ByteRecord,
) {
    let [lo, hi] = addr_limbs(event.addr);
    blu.add_u8_range_checks(&event.value.to_le_bytes());
    blu.add_u16_range_check(lo as u16);
    blu.add_u16_range_check(hi as u16);
    blu.add_u16_range_check(TOP_ADDR_HI.wrapping_sub(hi) as u16);
    if cmp.is_comp {
        blu.add_u16_range_check(cmp.gap.wrapping_sub(1) as u16);
    }
    if kind == MemoryChipType::Initialize && may_hold_value(event) {
        blu.add_u16_range_check(hi.wrapping_sub(INPUT_FLOOR_HI) as u16);
        blu.add_u16_range_check((STACK_GUARD_HI - 1).wrapping_sub(hi) as u16);
    }
}

/// A memory chip that can initialize or finalize values in memory.
///
/// A row holds one address as two 16-bit limbs and its value as four bytes. The table lists
/// its addresses in strictly increasing order, across the shards of an execution, so no
/// address is initialized or finalized twice. No constraint spans two rows: a row receives the
/// limbs of the address before it over the `MemoryGlobal{Init,Finalize}Control` bus and sends
/// its own, and the public values close the chain at both ends of a shard.
///
/// # One limb pair per address
///
/// The global memory message carries the address as one field element,
/// `addr[0] + 2^16 * addr[1]`. Both limbs are range-checked to 16 bits, the high limb is at
/// most [`TOP_ADDR_HI`], and at that high limb the low one is zero. The integer the limbs
/// spell is therefore below the field's order, and two rows with different limbs name
/// different field elements.
///
/// # No address in the stack guard band
///
/// A real row holds the inverse of [`STACK_GUARD_HI`] less its high limb, so no row is at an
/// address in `[STACK_GUARD_FLOOR, STACK_FLOOR)`. Every address a run touches outside the
/// program image has a row, and the image is below `MAX_CODE_MEMORY` or at the initial stack
/// top, so no load, store or precompile access of a provable run reaches the band.
///
/// # The limbs a row receives are 16-bit limbs
///
/// The comparison of `prev_addr` with `addr` reads the limbs of `prev_addr` as integers below
/// `2^16`. This row does not range-check them. They are in range because of where they come
/// from:
///
/// * A row with `index > 0` receives the tuple the row with the index before it sent: the
///   indices of a table's real rows are `0, 1, 2, ...`, each once, as a row's index needs a
///   sender and the public values send index 0 alone. That sender range-checked the limbs as
///   its own address.
/// * The row with `index = 0` receives the two sums the public values spell from the 32
///   elements of the previous address. A shard without rows of this chip sends and receives
///   one tuple, so its two sums of the last address equal those of the previous one; a shard
///   with rows receives the limbs of its last row; and the verifier of an execution equates
///   the 32 elements of a shard's previous address with those of the shard before it, and
///   with zero for the first shard. The sums are therefore zero or the range-checked limbs of
///   the last row of an earlier shard.
///
/// # Which rows compare
///
/// A real row compares, `is_comp = 1`, unless `index`, `prev_addr[0]` and `prev_addr[1]` are
/// all zero. The one row that does not compare holds address zero with value zero. It is not
/// a table's last row, as the public values receive `is_comp = 1` from the last row, so the
/// last address of a shard with rows is above zero and no later shard has a row that does not
/// compare.
pub struct MemoryGlobalChip {
    pub kind: MemoryChipType,
}

impl MemoryGlobalChip {
    /// Creates a new memory chip with a certain type.
    pub const fn new(kind: MemoryChipType) -> Self {
        Self { kind }
    }

    /// The table's events by address, and the address the public values give its first
    /// row.
    fn sorted_events(&self, input: &ExecutionRecord) -> (Vec<MemoryInitializeFinalizeEvent>, u32) {
        let (mut events, previous_addr_bits) = match self.kind {
            MemoryChipType::Initialize => (
                input.global_memory_initialize_events.clone(),
                input.public_values.previous_init_addr_bits,
            ),
            MemoryChipType::Finalize => (
                input.global_memory_finalize_events.clone(),
                input.public_values.previous_finalize_addr_bits,
            ),
        };
        events.sort_by_key(|event| event.addr);
        let first_prev_addr =
            previous_addr_bits.iter().enumerate().map(|(j, bit)| bit * (1 << j)).sum();
        (events, first_prev_addr)
    }
}

impl<F> BaseAir<F> for MemoryGlobalChip {
    fn width(&self) -> usize {
        NUM_MEMORY_INIT_COLS
    }
}

/// The rows whose byte lookups one task counts.
const BLU_CHUNK_ROWS: usize = 1 << 16;

impl<F: PrimeField32> MachineAir<F> for MemoryGlobalChip {
    type Record = ExecutionRecord;

    type Program = Program;

    type Error = CoreChipError;

    fn name(&self) -> String {
        match self.kind {
            MemoryChipType::Initialize => "MemoryGlobalInit".to_string(),
            MemoryChipType::Finalize => "MemoryGlobalFinalize".to_string(),
        }
    }

    fn picus_info(&self) -> PicusInfo {
        MemoryInitCols::<u8>::picus_info()
    }

    fn generate_dependencies(
        &self,
        input: &ExecutionRecord,
        output: &mut ExecutionRecord,
    ) -> Result<(), Self::Error> {
        let (events, first_prev_addr) = self.sorted_events(input);
        let maps = events
            .par_chunks(BLU_CHUNK_ROWS)
            .enumerate()
            .map(|(chunk, rows)| {
                let mut blu = ByteLookupMap::default();
                for (offset, event) in rows.iter().enumerate() {
                    let cmp = AddrComparison::new(
                        &events,
                        first_prev_addr,
                        chunk * BLU_CHUNK_ROWS + offset,
                    );
                    row_blu_events(self.kind, event, &cmp, &mut blu);
                }
                blu
            })
            .collect::<Vec<_>>();
        output.add_byte_lookup_events_from_maps(maps.iter().collect());
        Ok(())
    }

    fn num_rows(&self, input: &Self::Record) -> Option<usize> {
        let events = match self.kind {
            MemoryChipType::Initialize => &input.global_memory_initialize_events,
            MemoryChipType::Finalize => &input.global_memory_finalize_events,
        };
        let nb_rows = events.len();
        let padded_nb_rows = next_multiple_of_32(
            nb_rows,
            None,
            <MemoryGlobalChip as MachineAir<F>>::name(self).as_str(),
        );
        Some(padded_nb_rows)
    }

    fn generate_trace(
        &self,
        input: &ExecutionRecord,
        _output: &mut ExecutionRecord,
    ) -> Result<RowMajorMatrix<F>, Self::Error> {
        let (events, first_prev_addr) = self.sorted_events(input);

        let padded_nb_rows = <MemoryGlobalChip as MachineAir<F>>::num_rows(self, input).unwrap();
        let mut values = zeroed_f_vec::<F>(padded_nb_rows * NUM_MEMORY_INIT_COLS);
        values.par_chunks_mut(NUM_MEMORY_INIT_COLS).zip(events.par_iter()).enumerate().for_each(
            |(index, (row, event))| {
                let cmp = AddrComparison::new(&events, first_prev_addr, index);
                debug_assert!(
                    !cmp.is_comp || cmp.prev_addr < event.addr,
                    "memory ordering: prev_addr {} < addr {}",
                    cmp.prev_addr,
                    event.addr
                );
                let cols: &mut MemoryInitCols<F> = row.borrow_mut();
                cols.populate(self.kind, event, &cmp, index);
            },
        );

        Ok(RowMajorMatrix::new(values, NUM_MEMORY_INIT_COLS))
    }

    fn included(&self, shard: &Self::Record) -> bool {
        match self.kind {
            MemoryChipType::Initialize => !shard.global_memory_initialize_events.is_empty(),
            MemoryChipType::Finalize => !shard.global_memory_finalize_events.is_empty(),
        }
    }
}

#[derive(PicusAnnotations, AlignedBorrow, Clone, Copy)]
#[repr(C)]
pub struct MemoryInitCols<T: Copy> {
    /// The shard number of the memory access. An Initialize row sends no shard, and holds
    /// here instead whether its value may be nonzero: a flag that puts the address in the
    /// input region, `[INPUT_FLOOR, STACK_GUARD_FLOOR)`, by two range checks. Every other address
    /// that is not in the program image starts at zero.
    pub shard: T,

    /// The timestamp of the memory access.
    pub timestamp: T,

    /// The address of the memory access: its low and its high 16 bits, each range-checked.
    pub addr: [T; 2],

    /// The inverse of [`TOP_ADDR_HI`] less `addr[1]`, which shows that the high limb is not
    /// the top one. A row cannot hold it at the top high limb, and its low limb is then zero.
    pub top_inv: T,

    /// The inverse of [`STACK_GUARD_HI`] less `addr[1]` on a real row, which shows that the
    /// address is not in the stack guard band.
    pub guard_inv: T,

    /// The row's place in the chain of the `MemoryGlobal*Control` bus, from zero.
    pub index: T,

    /// The limbs of the address before this one, received from the bus: the address of the
    /// row before, or what the public values give the row with index zero. They are 16-bit
    /// limbs by the argument in [`MemoryGlobalChip`], which this row does not repeat.
    pub prev_addr: [T; 2],

    /// The flag received with `prev_addr`: the `is_comp` of the row before, and one from the
    /// public values.
    pub prev_valid: T,

    /// Whether the high limbs of `prev_addr` and `addr` differ. The high limbs decide the
    /// comparison when it is one; they are equal and the low limbs decide it when it is zero.
    pub hi_differs: T,

    /// The limb of `addr` less that of `prev_addr`, at the limbs that decide the comparison.
    /// A compared row range-checks `gap - 1` to 16 bits. Both limbs are integers below `2^16`
    /// (those of `prev_addr` by the argument in [`MemoryGlobalChip`]), so the check holds
    /// only where the limb of `addr` is the larger one, and `prev_addr < addr` follows: the
    /// high limb is larger, or the high limbs are equal and the low limb is larger.
    pub gap: T,

    /// The bytes of the value of the memory access, each range-checked.
    pub value: [T; 4],

    /// Whether the memory access is a real access.
    pub is_real: T,

    /// Whether this row asserts `prev_addr < addr`: every real row but the one with index
    /// zero and a zero `prev_addr`.
    pub is_comp: T,

    /// The inverse of `index + prev_addr[0] + prev_addr[1]` on a compared row, which shows
    /// that the three are not all zero.
    pub zero_inv: T,
}

pub(crate) const NUM_MEMORY_INIT_COLS: usize = size_of::<MemoryInitCols<u8>>();

impl<F: Field> MemoryInitCols<F> {
    /// Fills the row of `event`, which stands at `index` in a table of `kind` with the
    /// address comparison `cmp`.
    fn populate(
        &mut self,
        kind: MemoryChipType,
        event: &MemoryInitializeFinalizeEvent,
        cmp: &AddrComparison,
        index: usize,
    ) {
        let [lo, hi] = addr_limbs(event.addr);
        let [prev_lo, prev_hi] = addr_limbs(cmp.prev_addr);
        self.shard = match kind {
            MemoryChipType::Initialize => F::from_bool(may_hold_value(event)),
            MemoryChipType::Finalize => F::from_u32(event.shard),
        };
        self.timestamp = F::from_u32(event.timestamp);
        self.addr = [F::from_u32(lo), F::from_u32(hi)];
        self.top_inv = (F::from_u32(TOP_ADDR_HI) - self.addr[1]).try_inverse().unwrap_or(F::ZERO);
        self.guard_inv =
            (F::from_u32(STACK_GUARD_HI) - self.addr[1]).try_inverse().unwrap_or(F::ZERO);
        self.index = F::from_usize(index);
        self.prev_addr = [F::from_u32(prev_lo), F::from_u32(prev_hi)];
        self.prev_valid = F::from_bool(cmp.prev_valid);
        self.hi_differs = F::from_bool(cmp.hi_differs);
        self.gap = if cmp.hi_differs {
            self.addr[1] - self.prev_addr[1]
        } else {
            self.addr[0] - self.prev_addr[0]
        };
        self.value = event.value.to_le_bytes().map(F::from_u8);
        self.is_real = F::ONE;
        self.is_comp = F::from_bool(cmp.is_comp);
        self.zero_inv = if cmp.is_comp {
            (self.index + self.prev_addr[0] + self.prev_addr[1]).try_inverse().unwrap_or(F::ZERO)
        } else {
            F::ZERO
        };
    }
}

impl<AB> Air<AB> for MemoryGlobalChip
where
    AB: ZKMAirBuilder,
{
    fn eval(&self, builder: &mut AB) {
        let main = builder.main();
        let local = main.current_slice();
        let local: &MemoryInitCols<AB::Var> = (*local).borrow();

        builder.assert_bool(local.is_real);
        builder.assert_bool(local.is_comp);
        builder.assert_bool(local.hi_differs);

        let [addr_lo, addr_hi] = local.addr;
        let [prev_lo, prev_hi] = local.prev_addr;
        let top_distance = AB::Expr::from_u32(TOP_ADDR_HI) - addr_hi;
        let u16_range = AB::Expr::from_u8(ByteOpcode::U16Range as u8);

        builder.slice_range_check_u8(&local.value, local.is_real);
        builder.slice_range_check_u16(&local.addr, local.is_real);
        builder.send_byte(
            u16_range.clone(),
            top_distance.clone(),
            AB::Expr::ZERO,
            AB::Expr::ZERO,
            local.is_real,
        );
        builder.assert_zero(addr_lo * (AB::Expr::ONE - local.top_inv * top_distance));
        builder.assert_eq(
            local.guard_inv * (AB::Expr::from_u32(STACK_GUARD_HI) - addr_hi),
            local.is_real,
        );

        let addr = addr_lo.into() + addr_hi.into() * AB::F::from_u32(1 << 16);
        let value: [AB::Expr; 4] = local.value.map(Into::into);
        if self.kind == MemoryChipType::Initialize {
            let mut values = vec![AB::Expr::ZERO, AB::Expr::ZERO, addr];
            values.extend(value);
            builder.send(
                AirLookup::new(values, local.is_real.into(), LookupKind::Memory),
                LookupScope::Global,
            );
        } else {
            let mut values = vec![local.shard.into(), local.timestamp.into(), addr];
            values.extend(value);
            builder.receive(
                AirLookup::new(values, local.is_real.into(), LookupKind::Memory),
                LookupScope::Global,
            );
        }

        builder.assert_eq(
            local.is_comp,
            local.is_real * local.zero_inv * (local.index + prev_lo + prev_hi),
        );
        let is_not_comp = local.is_real.into() - local.is_comp.into();
        for zero in [local.index, prev_lo, prev_hi, addr_lo, addr_hi].into_iter().chain(local.value)
        {
            builder.when(is_not_comp.clone()).assert_zero(zero);
        }

        builder.when_not(local.hi_differs).assert_eq(addr_hi, prev_hi);
        builder.assert_eq(
            local.gap,
            local.hi_differs * (addr_hi - prev_hi)
                + (AB::Expr::ONE - local.hi_differs) * (addr_lo - prev_lo),
        );
        builder.send_byte(
            u16_range,
            local.gap - AB::Expr::ONE,
            AB::Expr::ZERO,
            AB::Expr::ZERO,
            local.is_comp,
        );

        let control_kind = match self.kind {
            MemoryChipType::Initialize => LookupKind::MemoryGlobalInitControl,
            MemoryChipType::Finalize => LookupKind::MemoryGlobalFinalizeControl,
        };
        builder.receive(
            AirLookup::new(
                vec![local.index.into(), prev_lo.into(), prev_hi.into(), local.prev_valid.into()],
                local.is_real.into(),
                control_kind,
            ),
            LookupScope::Local,
        );
        builder.send(
            AirLookup::new(
                vec![
                    local.index.into() + AB::Expr::ONE,
                    addr_lo.into(),
                    addr_hi.into(),
                    local.is_comp.into(),
                ],
                local.is_real.into(),
                control_kind,
            ),
            LookupScope::Local,
        );

        if self.kind == MemoryChipType::Initialize {
            builder.when(local.is_real).assert_eq(local.timestamp, AB::F::ONE);

            let may_hold_value = local.shard;
            builder.assert_bool(may_hold_value);
            builder.when_not(local.is_real).assert_zero(may_hold_value);
            for byte in local.value {
                builder.when_not(may_hold_value).assert_zero(byte);
            }
            for distance in [
                AB::Expr::from(addr_hi) - AB::Expr::from_u32(INPUT_FLOOR_HI),
                AB::Expr::from_u32(STACK_GUARD_HI - 1) - addr_hi,
            ] {
                builder.send_byte(
                    AB::Expr::from_u8(ByteOpcode::U16Range as u8),
                    distance,
                    AB::Expr::ZERO,
                    AB::Expr::ZERO,
                    may_hold_value,
                );
            }
        }
    }
}

#[cfg(test)]
mod tests {

    use super::*;
    use crate::programs::tests::simple_program;
    use crate::{
        mips::MipsAir, syscall::precompiles::sha256::extend_tests::sha_extend_program,
        utils::setup_logger,
    };
    use p3_koala_bear::KoalaBear;
    use zkm_core_executor::{Executor, STACK_FLOOR};
    use zkm_pcs::{
        debug_lookups_with_all_chips, koala_bear_poseidon2::KoalaBearPoseidon2, StarkMachine,
        ZKMCoreOpts,
    };

    #[test]
    fn test_memory_generate_trace() {
        let program = simple_program();
        let mut runtime = Executor::new(program, ZKMCoreOpts::default());
        runtime.run().unwrap();
        let shard = runtime.record.clone();

        let chip: MemoryGlobalChip = MemoryGlobalChip::new(MemoryChipType::Initialize);

        let trace: RowMajorMatrix<KoalaBear> =
            chip.generate_trace(&shard, &mut ExecutionRecord::default()).unwrap();
        println!("{:?}", trace.values);

        let chip: MemoryGlobalChip = MemoryGlobalChip::new(MemoryChipType::Finalize);
        let trace: RowMajorMatrix<KoalaBear> =
            chip.generate_trace(&shard, &mut ExecutionRecord::default()).unwrap();
        println!("{:?}", trace.values);

        for mem_event in shard.global_memory_finalize_events {
            println!("{mem_event:?}");
        }
    }

    #[test]
    fn test_memory_lookups() {
        setup_logger();
        let program = sha_extend_program();
        let program_clone = program.clone();
        let mut runtime = Executor::new(program, ZKMCoreOpts::default());
        runtime.run().unwrap();
        let machine: StarkMachine<KoalaBearPoseidon2, MipsAir<KoalaBear>> =
            MipsAir::machine(KoalaBearPoseidon2::new());
        let (pkey, _) = machine.setup(&program_clone);
        let opts = ZKMCoreOpts::default();
        machine.generate_dependencies(&mut runtime.records, &opts, None).unwrap();

        let shards = runtime.records;
        for shard in shards.clone() {
            debug_lookups_with_all_chips::<KoalaBearPoseidon2, MipsAir<KoalaBear>>(
                &machine,
                &pkey,
                &[shard],
                vec![LookupKind::Memory],
                LookupScope::Local,
            );
        }
        debug_lookups_with_all_chips::<KoalaBearPoseidon2, MipsAir<KoalaBear>>(
            &machine,
            &pkey,
            &shards,
            vec![LookupKind::Memory],
            LookupScope::Global,
        );
    }

    #[test]
    fn test_byte_lookups() {
        setup_logger();
        let program = sha_extend_program();
        let program_clone = program.clone();
        let mut runtime = Executor::new(program, ZKMCoreOpts::default());
        runtime.run().unwrap();
        let machine = MipsAir::machine(KoalaBearPoseidon2::new());
        let (pkey, _) = machine.setup(&program_clone);
        let opts = ZKMCoreOpts::default();
        machine.generate_dependencies(&mut runtime.records, &opts, None).unwrap();

        let shards = runtime.records;
        debug_lookups_with_all_chips::<KoalaBearPoseidon2, MipsAir<KoalaBear>>(
            &machine,
            &pkey,
            &shards,
            vec![LookupKind::Byte],
            LookupScope::Global,
        );
    }

    type F = KoalaBear;
    type EF = p3_field::extension::QuinticTrinomialExtensionField<F>;

    /// The row at `index` of a table that holds `addrs`, each with value `value`, after the
    /// previous address `first_prev_addr`.
    fn chain_row(addrs: &[u32], first_prev_addr: u32, index: usize, value: u32) -> Vec<F> {
        let events = addrs
            .iter()
            .map(|&addr| MemoryInitializeFinalizeEvent { addr, value, shard: 3, timestamp: 1 })
            .collect::<Vec<_>>();
        let mut row = vec![F::ZERO; NUM_MEMORY_INIT_COLS];
        let cols: &mut MemoryInitCols<F> = row.as_mut_slice().borrow_mut();
        cols.populate(
            MemoryChipType::Initialize,
            &events[index],
            &AddrComparison::new(&events, first_prev_addr, index),
            index,
        );
        row
    }

    /// Whether the constraints of both kinds of the chip hold on `row` after `edit`. The
    /// lookups are not checked.
    fn holds_after(row: &[F], edit: impl Fn(&mut MemoryInitCols<F>)) -> bool {
        let mut row = row.to_vec();
        edit(row.as_mut_slice().borrow_mut());
        [MemoryChipType::Initialize, MemoryChipType::Finalize].into_iter().all(|kind| {
            zkm_pcs::constraints_hold_on_row::<F, EF, _>(
                &MemoryGlobalChip::new(kind),
                &row,
                &row,
                &[],
            )
        })
    }

    /// The values of the U16Range lookups an Initialize `row` sends.
    fn u16_range_sends(row: &[F]) -> Vec<F> {
        let chip = zkm_pcs::Chip::<F, _>::new(MemoryGlobalChip::new(MemoryChipType::Initialize));
        chip.sends()
            .iter()
            .filter(|lookup| {
                lookup.kind == LookupKind::Byte
                    && lookup.multiplicity.apply::<F, F>(&[], row) != F::ZERO
            })
            .map(|lookup| lookup.values.iter().map(|v| v.apply::<F, F>(&[], row)).collect())
            .filter(|values: &Vec<F>| values[0] == F::from_u8(ByteOpcode::U16Range as u8))
            .map(|values| values[1])
            .collect()
    }

    /// An Initialize row holds a nonzero value only under its flag, and the flag's range
    /// checks hold only at an address in `[INPUT_FLOOR, STACK_GUARD_FLOOR)`: not at the
    /// registers, the heap, or the stack's reserved region.
    #[test]
    fn only_an_input_address_starts_at_a_nonzero_value() {
        let holds = |row: &[F]| {
            zkm_pcs::constraints_hold_on_row::<F, EF, _>(
                &MemoryGlobalChip::new(MemoryChipType::Initialize),
                row,
                row,
                &[],
            )
        };
        let in_range =
            |row: &[F]| u16_range_sends(row).iter().all(|v| v.as_canonical_u32() < 1 << 16);
        let without_flag = |row: &[F]| {
            let mut row = row.to_vec();
            let cols: &mut MemoryInitCols<F> = row.as_mut_slice().borrow_mut();
            cols.shard = F::ZERO;
            row
        };

        for addr in [INPUT_FLOOR, INPUT_FLOOR + 0x10_0000, STACK_GUARD_FLOOR - 4] {
            let row = chain_row(&[addr], addr - 1, 0, 7);
            assert!(holds(&row) && in_range(&row), "{addr:#x}");
            assert!(!holds(&without_flag(&row)), "{addr:#x}");
        }
        for addr in [
            4,
            0x8C,
            0x2000_0000,
            INPUT_FLOOR - 4,
            STACK_FLOOR,
            STACK_FLOOR + 0x10_0000,
            TOP_ADDR_HI << 16,
        ] {
            let row = chain_row(&[addr], addr - 1, 0, 7);
            assert!(holds(&row) && !in_range(&row), "{addr:#x}");
            assert!(!holds(&without_flag(&row)), "{addr:#x}");
            let zero = chain_row(&[addr], addr - 1, 0, 0);
            assert!(holds(&zero) && in_range(&zero), "{addr:#x}");
        }
    }

    /// No row of either kind is at an address in the stack guard band, whatever inverse it
    /// holds, while the addresses on either side of the band have rows.
    #[test]
    fn no_row_is_in_the_stack_guard_band() {
        for addr in [STACK_GUARD_FLOOR, STACK_GUARD_FLOOR + 0x8000, STACK_FLOOR - 4] {
            let row = chain_row(&[addr], addr - 4, 0, 0);
            for guard_inv in [F::ZERO, F::ONE, F::from_u32(STACK_GUARD_HI).inverse()] {
                assert!(!holds_after(&row, |cols| cols.guard_inv = guard_inv), "{addr:#x}");
            }
        }
        for addr in [STACK_GUARD_FLOOR - 4, STACK_FLOOR] {
            let row = chain_row(&[addr], addr - 4, 0, 0);
            assert!(holds_after(&row, |_| {}), "{addr:#x}");
            assert!(!holds_after(&row, |cols| cols.guard_inv = F::ZERO), "{addr:#x}");
        }
    }

    #[test]
    fn only_the_row_at_the_start_of_the_chain_skips_the_comparison() {
        let start = chain_row(&[0, 5], 0, 0, 0);
        assert!(holds_after(&start, |_| {}));
        assert!(!holds_after(&start, |cols| cols.value[2] = F::ONE));
        assert!(!holds_after(&start, |cols| cols.addr[0] = F::from_u32(4)));
        assert!(!holds_after(&start, |cols| cols.addr[1] = F::ONE));
        assert!(!holds_after(&start, |cols| cols.index = F::ONE));
        assert!(!holds_after(&start, |cols| cols.prev_addr[0] = F::ONE));
        assert!(!holds_after(&start, |cols| cols.prev_addr[1] = F::ONE));
        for zero_inv in [F::ZERO, F::ONE] {
            assert!(!holds_after(&start, |cols| {
                cols.is_comp = F::ONE;
                cols.zero_inv = zero_inv;
            }));
        }

        for (addrs, first_prev_addr, index) in
            [(&[0, 5][..], 0, 1), (&[0x1_0004, 0x1_0008], 0x1_0000, 0), (&[8, 12], 4, 0)]
        {
            let compared = chain_row(addrs, first_prev_addr, index, 0);
            assert!(holds_after(&compared, |_| {}));
            let honest: &MemoryInitCols<F> = compared.as_slice().borrow();
            for zero_inv in [F::ZERO, honest.zero_inv] {
                assert!(!holds_after(&compared, |cols: &mut MemoryInitCols<F>| {
                    cols.is_comp = F::ZERO;
                    cols.zero_inv = zero_inv;
                }));
            }
        }
    }

    #[test]
    fn the_top_high_limb_holds_only_the_last_address() {
        let top = TOP_ADDR_HI << 16;
        let last = chain_row(&[top - 4, top], 0, 1, 0);
        assert!(holds_after(&last, |_| {}));
        for top_inv in [F::ZERO, F::ONE, F::from_u32(TOP_ADDR_HI).inverse()] {
            assert!(!holds_after(&last, |cols| {
                cols.addr[0] = F::from_u32(4);
                cols.top_inv = top_inv;
            }));
        }
        let below = chain_row(&[top - 8, top - 4], 0, 1, 0);
        assert!(holds_after(&below, |_| {}));
        assert!(!holds_after(&below, |cols| cols.top_inv = F::ZERO));
    }

    #[test]
    fn the_gap_is_of_the_limbs_that_decide_the_comparison() {
        let low = chain_row(&[0x2_0010, 0x2_0030], 0, 1, 0);
        let high = chain_row(&[0x2_0010, 0x5_0004], 0, 1, 0);
        for row in [&low, &high] {
            assert!(holds_after(row, |_| {}));
            assert!(!holds_after(row, |cols| cols.gap += F::ONE));
        }
        assert!(!holds_after(&high, |cols| {
            cols.hi_differs = F::ZERO;
            cols.gap = cols.addr[0] - cols.prev_addr[0];
        }));
        assert!(!holds_after(&low, |cols| {
            cols.hi_differs = F::ONE;
            cols.gap = F::from_u32(0x20);
        }));
    }

    /// Two stores whose addresses differ in the high limb alone, with no address touched
    /// between them: the second row's comparison is decided by the high limbs, at equal low
    /// limbs.
    #[test]
    fn prove_neighbours_that_differ_in_the_high_limb_alone() {
        use zkm_core_executor::{Instruction, Opcode};

        let (first, second) = (0x2765_4320, 0x2766_4320);
        let program = Program::new(
            vec![
                Instruction::new(Opcode::ADD, 29, 0, 5, false, true),
                Instruction::new(Opcode::SW, 29, 0, first, false, true),
                Instruction::new(Opcode::SW, 29, 0, second, false, true),
            ],
            0,
            0,
        );
        let mut runtime = Executor::new(program.clone(), ZKMCoreOpts::default());
        runtime.run().unwrap();
        let mut addrs = runtime
            .records
            .iter()
            .flat_map(|record| record.global_memory_initialize_events.iter())
            .map(|event| event.addr)
            .collect::<Vec<_>>();
        addrs.sort_unstable();
        assert!(addrs.windows(2).any(|pair| pair == [first, second]), "initialized: {addrs:x?}");

        crate::utils::run_test::<zkm_pcs::CpuProver<_, _>>(program).unwrap();
    }

    /// Rows appended after the last honest row of each memory table, proven and
    /// checked by the honest verifier. MemoryGlobalInit and MemoryGlobalFinalize
    /// list their addresses in increasing order as pairs of 16-bit limbs chained
    /// over a control bus. A prover that wants an address in a table twice, or a
    /// value that is not a word of bytes, appends one Initialize row and one
    /// Finalize row of the same address and value, which close on the global
    /// bus by themselves. Each row is completed the way the constraints ask: the
    /// chain columns from the row before it, the Byte table multiplicities of
    /// the range lookups it sends, and the public values of the last address
    /// and of the row count. The appended address is outside the input region,
    /// so it starts at zero: a pair with canonical limbs and a zero value
    /// therefore verifies, and a forged pair is rejected at the check its test
    /// names.
    mod appended_rows {
        use p3_field::PrimeField32;
        use zkm_pcs::MachineProver;

        use super::*;
        use crate::utils::{
            fibonacci_stdin, prove_edited, rejection, verify_core_proof, RawTraces,
        };

        const TABLES: [(&str, MemoryChipType); 2] = [
            ("MemoryGlobalInit", MemoryChipType::Initialize),
            ("MemoryGlobalFinalize", MemoryChipType::Finalize),
        ];

        /// The field's order.
        const P: u32 = 0x7F00_0001;

        /// What the verifier's rejection names for a row that breaks a
        /// constraint, and for a shard whose lookups do not balance.
        const BY_CONSTRAINTS: &str = "zerocheck";
        const BY_LOOKUPS: &str = "LogUp-GKR";

        /// Options that put the memory events of fibonacci in two shards of
        /// their own: the Initialize rows and the first Finalize rows in one,
        /// the other Finalize rows in the next, which has no Initialize row.
        fn two_memory_shards() -> ZKMCoreOpts {
            let mut opts = ZKMCoreOpts::default();
            opts.split_opts.memory = 1 << 13;
            opts.split_opts.combine_memory_threshold = 0;
            opts
        }

        fn cols(row: &[F]) -> &MemoryInitCols<F> {
            row.borrow()
        }

        /// The limbs of the integer `addr`, which need not be an address.
        fn limbs_of(addr: u32) -> [F; 2] {
            [F::from_u32(addr & 0xffff), F::from_u32(addr >> 16)]
        }

        fn bytes(value: [u32; 4]) -> [F; 4] {
            value.map(F::from_u32)
        }

        /// The rows of a memory table before its padding.
        fn real_rows(trace: &RowMajorMatrix<F>) -> usize {
            trace.values.chunks(trace.width).take_while(|row| cols(row).is_real == F::ONE).count()
        }

        /// The shards with rows in the table `name`, in order.
        fn shards_with(shards: &[RawTraces], name: &str) -> Vec<usize> {
            (0..shards.len()).filter(|&i| shards[i].contains_key(name)).collect()
        }

        /// The last address of both memory tables, which end at the same one.
        fn last_addr(shards: &[RawTraces]) -> u32 {
            let last = TABLES.map(|(name, _)| {
                let trace = &shards[*shards_with(shards, name).last().unwrap()][name];
                let row = real_rows(trace) - 1;
                let row = cols(&trace.values[row * trace.width..(row + 1) * trace.width]);
                row.addr[0].as_canonical_u32() + (row.addr[1].as_canonical_u32() << 16)
            });
            assert_eq!(last[0], last[1], "the two memory tables end at different addresses");
            last[0]
        }

        /// Adds `count` to the Byte table multiplicities of the range lookups
        /// the chip of `kind` sends on `row`, for the tuples the table holds.
        fn count_range_lookups(
            byte: &mut RowMajorMatrix<F>,
            kind: MemoryChipType,
            row: &[F],
            count: F,
        ) {
            let chip = zkm_pcs::Chip::<F, _>::new(MemoryGlobalChip::new(kind));
            for lookup in chip.sends().iter().filter(|lookup| lookup.kind == LookupKind::Byte) {
                let multiplicity = lookup.multiplicity.apply::<F, F>(&[], row);
                let v: Vec<u32> = lookup
                    .values
                    .iter()
                    .map(|value| value.apply::<F, F>(&[], row).as_canonical_u32())
                    .collect();
                let table_row = if v[0] == ByteOpcode::U8Range as u32 {
                    (v[1] == 0 && v[2] == 0 && v[3] < 256 && v[4] < 256)
                        .then_some((v[3] << 8) + v[4])
                } else {
                    assert_eq!(v[0], ByteOpcode::U16Range as u32, "a memory row sends ranges");
                    (v[1] < 1 << 16 && v[2..] == [0, 0, 0]).then_some(v[1])
                };
                if let Some(table_row) = table_row {
                    let byte_row: &mut crate::bytes::columns::ByteMultCols<F> =
                        byte.row_mut(table_row as usize).borrow_mut();
                    byte_row.multiplicities[v[0] as usize] += multiplicity * count;
                }
            }
        }

        /// The 32 public value elements whose two sums are `limbs`: the bits of
        /// a limb below `2^16`, and otherwise the limb whole in the lowest
        /// element of its half.
        fn limb_elements(limbs: [F; 2]) -> [u32; 32] {
            let mut elements = [0; 32];
            for (half, limb) in elements.chunks_mut(16).zip(limbs) {
                let limb = limb.as_canonical_u32();
                if limb < 1 << 16 {
                    for (i, bit) in half.iter_mut().enumerate() {
                        *bit = (limb >> i) & 1;
                    }
                } else {
                    half[0] = limb;
                }
            }
            elements
        }

        /// Fills `new` as a compared row of address `addr` and value `value` that follows
        /// the row `last` in the chain of a table of `kind`.
        fn fill_compared(
            new: &mut MemoryInitCols<F>,
            last: &MemoryInitCols<F>,
            kind: MemoryChipType,
            addr: [F; 2],
            value: [F; 4],
        ) {
            new.shard = F::ZERO;
            new.timestamp = F::from_bool(kind == MemoryChipType::Initialize);
            new.addr = addr;
            new.top_inv = (F::from_u32(TOP_ADDR_HI) - addr[1]).try_inverse().unwrap_or(F::ZERO);
            new.guard_inv =
                (F::from_u32(STACK_GUARD_HI) - addr[1]).try_inverse().unwrap_or(F::ZERO);
            new.index = last.index + F::ONE;
            new.prev_addr = last.addr;
            new.prev_valid = last.is_comp;
            new.hi_differs = F::from_bool(addr[1] != last.addr[1]);
            new.gap = if addr[1] != last.addr[1] {
                addr[1] - last.addr[1]
            } else {
                addr[0] - last.addr[0]
            };
            new.value = value;
            new.is_real = F::ONE;
            new.is_comp = F::ONE;
            new.zero_inv = (new.index + last.addr[0] + last.addr[1]).inverse();
        }

        /// The address a row holds.
        fn addr_of(row: &[F]) -> u32 {
            let [lo, hi] = cols(row).addr.map(|limb| limb.as_canonical_u32());
            lo + (hi << 16)
        }

        /// Inserts a row of address `addr` and value `value` into the table `name`, which
        /// one shard holds, between the rows of the addresses around it. The row is
        /// completed as a compared row of the chain and then edited by `forge`; the rows
        /// after it move one index up, and the first of them takes the new address as its
        /// previous one. The Byte table follows the range lookups that changed, and the
        /// record counts the row.
        fn insert_row(
            shards: &mut [RawTraces],
            records: &mut [ExecutionRecord],
            (name, kind): (&str, MemoryChipType),
            addr: u32,
            value: [F; 4],
            forge: &dyn Fn(&mut MemoryInitCols<F>),
        ) {
            let holders = shards_with(shards, name);
            assert_eq!(holders.len(), 1, "{name} is in one shard");
            let shard = holders[0];
            let trace = shards[shard].get_mut(name).unwrap();
            let width = trace.width;
            let rows = real_rows(trace);
            let at = (0..rows)
                .find(|&row| addr_of(&trace.values[row * width..(row + 1) * width]) >= addr)
                .expect("a row above the inserted address");
            assert!(at > 0 && addr_of(&trace.values[at * width..(at + 1) * width]) > addr);
            if rows * width == trace.values.len() {
                trace.values.resize((rows + 32) * width, F::ZERO);
            }
            let moved = trace.values[at * width..(at + 1) * width].to_vec();
            trace.values.copy_within(at * width..rows * width, (at + 1) * width);
            let before = *cols(&trace.values[(at - 1) * width..at * width]);

            trace.values[at * width..(at + 1) * width].fill(F::ZERO);
            let new: &mut MemoryInitCols<F> =
                trace.values[at * width..(at + 1) * width].borrow_mut();
            fill_compared(new, &before, kind, limbs_of(addr), value);
            let inserted = *new;
            forge(new);
            let forged = trace.values[at * width..(at + 1) * width].to_vec();

            let next: &mut MemoryInitCols<F> =
                trace.values[(at + 1) * width..(at + 2) * width].borrow_mut();
            let (next_addr, next_value) = (next.addr, next.value);
            fill_compared(next, &inserted, kind, next_addr, next_value);
            let (shard_col, timestamp) = (cols(&moved).shard, cols(&moved).timestamp);
            next.shard = shard_col;
            next.timestamp = timestamp;
            let relinked = trace.values[(at + 1) * width..(at + 2) * width].to_vec();

            for row in at + 2..=rows {
                let row: &mut MemoryInitCols<F> =
                    trace.values[row * width..(row + 1) * width].borrow_mut();
                row.index += F::ONE;
                row.zero_inv = (row.index + row.prev_addr[0] + row.prev_addr[1]).inverse();
            }

            let byte = shards[shard].get_mut("Byte").unwrap();
            count_range_lookups(byte, kind, &moved, -F::ONE);
            count_range_lookups(byte, kind, &relinked, F::ONE);
            count_range_lookups(byte, kind, &forged, F::ONE);
            let counted =
                MemoryInitializeFinalizeEvent { addr: 0, value: 0, shard: 0, timestamp: 0 };
            match kind {
                MemoryChipType::Initialize => {
                    records[shard].global_memory_initialize_events.push(counted)
                }
                MemoryChipType::Finalize => {
                    records[shard].global_memory_finalize_events.push(counted)
                }
            }
        }

        /// Appends a row of address `addr` and value `value` to the table
        /// `name`, after the last row of the last shard with rows of it,
        /// completed as a compared row of the chain, then edited by `forge`.
        /// The Byte table counts the range lookups it sends, and the public
        /// values name its address as the table's last and count the row.
        fn append_row(
            shards: &mut [RawTraces],
            records: &mut [ExecutionRecord],
            (name, kind): (&str, MemoryChipType),
            addr: [F; 2],
            value: [F; 4],
            forge: &impl Fn(&mut MemoryInitCols<F>),
        ) {
            let shard = *shards_with(shards, name).last().unwrap();
            let trace = shards[shard].get_mut(name).unwrap();
            let width = trace.width;
            let rows = real_rows(trace);
            if rows * width == trace.values.len() {
                trace.values.resize((rows + 32) * width, F::ZERO);
            }
            let last = *cols(&trace.values[(rows - 1) * width..rows * width]);
            let row = &mut trace.values[rows * width..(rows + 1) * width];
            let new: &mut MemoryInitCols<F> = row.borrow_mut();
            fill_compared(new, &last, kind, addr, value);
            forge(new);
            let last_elements = limb_elements(new.addr);
            let row = row.to_vec();
            count_range_lookups(shards[shard].get_mut("Byte").unwrap(), kind, &row, F::ONE);

            let counted =
                MemoryInitializeFinalizeEvent { addr: 0, value: 0, shard: 0, timestamp: 0 };
            for (i, record) in records.iter_mut().enumerate().skip(shard) {
                let pv = &mut record.public_values;
                let (events, previous, last) = match kind {
                    MemoryChipType::Initialize => (
                        &mut record.global_memory_initialize_events,
                        &mut pv.previous_init_addr_bits,
                        &mut pv.last_init_addr_bits,
                    ),
                    MemoryChipType::Finalize => (
                        &mut record.global_memory_finalize_events,
                        &mut pv.previous_finalize_addr_bits,
                        &mut pv.last_finalize_addr_bits,
                    ),
                };
                *last = last_elements;
                if i == shard {
                    events.push(counted);
                } else {
                    *previous = last_elements;
                }
            }
        }

        /// [`append_row`] to both memory tables.
        fn append_pair(
            shards: &mut [RawTraces],
            records: &mut [ExecutionRecord],
            addr: [F; 2],
            value: [F; 4],
            forge: impl Fn(&mut MemoryInitCols<F>),
        ) {
            for table in TABLES {
                append_row(shards, records, table, addr, value, &forge);
            }
        }

        /// The honest verifier's result on fibonacci in two memory shards,
        /// proven after `edit` changed the shards' traces and records, with
        /// the rejection named by [`rejection`].
        fn verify_edited(
            edit: impl FnOnce(&mut [RawTraces], &mut [ExecutionRecord]),
        ) -> Result<(), String> {
            let program = crate::programs::tests::fibonacci_program();
            let prover = zkm_pcs::CpuProver::new(MipsAir::machine(KoalaBearPoseidon2::new()));
            let proof = prove_edited(
                &prover,
                &program,
                &fibonacci_stdin(),
                two_memory_shards(),
                edit,
                |_, global| global.clone(),
                1,
            );
            verify_core_proof(&program, &proof).map_err(|e| rejection(&e))
        }

        fn assert_rejected(res: Result<(), String>, check: &str, case: &str) {
            match res {
                Err(reason) => {
                    assert!(reason.contains(check), "{case}: expected {check}: {reason}")
                }
                Ok(()) => panic!("{case}: verified"),
            }
        }

        /// An appended pair with canonical limbs and a zero value verifies.
        /// The program's last address is one word below `0x7F000000`, whose
        /// high limb is the top one and whose low limb is zero, so that address
        /// is the one a table can still take. The Initialize row goes in a
        /// shard before the last, whose public values pass its address on
        /// unchanged.
        #[test]
        fn a_canonical_pair_verifies() {
            let res = verify_edited(|shards, records| {
                let [init, finalize] = TABLES.map(|(name, _)| shards_with(shards, name));
                assert!(finalize.len() >= 2, "the Finalize rows are in one shard");
                assert!(init.last() < finalize.last(), "every memory shard has Initialize rows");
                assert_eq!(last_addr(shards) + 4, TOP_ADDR_HI << 16);
                append_pair(shards, records, limbs_of(TOP_ADDR_HI << 16), bytes([0; 4]), |_| {});
            });
            assert_eq!(res, Ok(()));
        }

        /// A second limb pair for an address a table already holds. The
        /// integers the forged limbs spell are above every address, so the rows
        /// compare as increasing, and the field element they send to the global
        /// bus is the address of an honest row:
        ///
        /// * the address plus the field's order: the high limb is the top one
        ///   and the low limb is not zero;
        /// * the address plus twice the order: the high limb is above the top
        ///   one;
        /// * a high limb of minus one, which names the last honest address: the
        ///   limb is not a 16-bit integer, and neither is its distance to the
        ///   limb before.
        #[test]
        fn aliased_address_limbs_are_rejected() {
            for case in 0..3 {
                let res = verify_edited(|shards, records| {
                    let init =
                        &shards[shards_with(shards, "MemoryGlobalInit")[0]]["MemoryGlobalInit"];
                    let second = cols(&init.values[init.width..2 * init.width]);
                    let held = second.addr[0].as_canonical_u32()
                        + (second.addr[1].as_canonical_u32() << 16);
                    assert!(held > 0 && held < 1 << 16, "the second address is a register's");
                    let last = last_addr(shards);
                    let alias = match case {
                        0 => limbs_of(held + P),
                        1 => limbs_of(held + 2 * P),
                        _ => [F::from_u32((last & 0xffff) - 1), -F::ONE],
                    };
                    let named = alias[0] + alias[1] * F::from_u32(1 << 16);
                    assert_eq!(named, F::from_u32(if case < 2 { held } else { last }));
                    append_pair(shards, records, alias, bytes([0; 4]), |_| {});
                });
                let check = if case == 0 { BY_CONSTRAINTS } else { BY_LOOKUPS };
                assert_rejected(res, check, &format!("limb pair {case} of a held address"));
            }
        }

        /// An appended pair that does not increase the address: the last
        /// address again, the address one word below it, and the address one
        /// high limb below it with `hi_differs` set. The gap is zero or wraps
        /// below zero, so the gap less one is in no row of the range table.
        #[test]
        fn an_address_that_does_not_increase_is_rejected() {
            for case in 0..3 {
                let res = verify_edited(|shards, records| {
                    let last = last_addr(shards);
                    assert!(last & 0xffff >= 4 && last >> 16 >= 1);
                    let addr = [last, last - 4, last - (1 << 16)][case];
                    append_pair(shards, records, limbs_of(addr), bytes([0; 4]), |row| {
                        assert_eq!(row.hi_differs, F::from_bool(case == 2));
                    });
                });
                assert_rejected(res, BY_LOOKUPS, &format!("address {case} that does not increase"));
            }
        }

        /// An appended pair at the largest address whose first value limb is
        /// 256.
        #[test]
        fn a_value_limb_past_a_byte_is_rejected() {
            let res = verify_edited(|shards, records| {
                append_pair(
                    shards,
                    records,
                    limbs_of(TOP_ADDR_HI << 16),
                    bytes([256, 0, 0, 0]),
                    |_| {},
                );
            });
            assert_rejected(res, BY_LOOKUPS, "a value limb past a byte");
        }

        /// An appended pair that does not compare, with a value that is not
        /// zero: a row may skip the comparison only at index zero after a zero
        /// address, with address and value zero. In the first case the pair
        /// repeats the last address and a canonical compared pair at the
        /// largest address follows it, so the public values still receive
        /// `is_comp = 1` from the last row and the row's constraints alone
        /// reject; in the second the forged pair is at the largest address and
        /// is the last row, and the control bus does not balance either.
        #[test]
        fn a_row_that_skips_the_comparison_is_rejected() {
            for followed in [true, false] {
                let res = verify_edited(|shards, records| {
                    let top = limbs_of(TOP_ADDR_HI << 16);
                    let addr = if followed { limbs_of(last_addr(shards)) } else { top };
                    append_pair(shards, records, addr, bytes([9, 0, 0, 0]), |row| {
                        row.is_comp = F::ZERO;
                        row.zero_inv = F::ZERO;
                    });
                    if followed {
                        append_pair(shards, records, top, bytes([0; 4]), |row| {
                            assert_eq!(row.prev_valid, F::ZERO);
                        });
                    }
                });
                let check = if followed { BY_CONSTRAINTS } else { BY_LOOKUPS };
                assert_rejected(res, check, &format!("comparison skipped, followed {followed}"));
            }
        }

        /// The first Finalize row of the second memory shard takes the address
        /// one word below the one the public values send it as its previous
        /// address, with the rest of the row and the Byte table following. With
        /// the shard's public values edited to send that address, the shards
        /// verify: what rejects that statement is the equality of a shard's
        /// previous address with the last address of the shard before it, which
        /// the verifier of an execution checks over the shards. With the honest
        /// public values the control bus of the shard does not balance.
        #[test]
        fn a_chain_broken_across_shards_is_rejected() {
            let (name, kind) = TABLES[1];
            for statement_follows in [true, false] {
                let res = verify_edited(|shards, records| {
                    let shard = shards_with(shards, name)[1];
                    let trace = shards[shard].get_mut(name).unwrap();
                    let width = trace.width;
                    let honest = trace.values[..width].to_vec();
                    let first: &mut MemoryInitCols<F> = trace.values[..width].borrow_mut();
                    assert!(first.is_comp == F::ONE && first.index == F::ZERO);
                    assert!(
                        first.hi_differs == F::ZERO && first.prev_addr[0].as_canonical_u32() >= 4
                    );
                    first.prev_addr[0] -= F::from_u32(4);
                    first.gap += F::from_u32(4);
                    first.zero_inv = (first.prev_addr[0] + first.prev_addr[1]).inverse();
                    let previous = limb_elements(first.prev_addr);
                    let forged = trace.values[..width].to_vec();
                    let byte = shards[shard].get_mut("Byte").unwrap();
                    count_range_lookups(byte, kind, &honest, -F::ONE);
                    count_range_lookups(byte, kind, &forged, F::ONE);
                    if statement_follows {
                        records[shard].public_values.previous_finalize_addr_bits = previous;
                    }
                });
                if statement_follows {
                    assert_eq!(res, Ok(()), "the shards of the edited statement");
                } else {
                    assert_rejected(res, BY_LOOKUPS, "a chain broken under the honest statement");
                }
            }
        }

        /// The zero-tail program with a tail of `tail_words` words, proven after `edit`
        /// changed its one shard, as the honest verifier takes it.
        fn verify_zero_tail(
            tail_words: u32,
            edit: impl FnOnce(&mut [RawTraces], &mut [ExecutionRecord]),
        ) -> Result<(), String> {
            let program = crate::programs::tests::zero_tail_program(tail_words);
            let prover = zkm_pcs::CpuProver::new(MipsAir::machine(KoalaBearPoseidon2::new()));
            let proof = prove_edited(
                &prover,
                &program,
                &crate::io::ZKMStdin::new(),
                ZKMCoreOpts::default(),
                edit,
                |_, global| global.clone(),
                1,
            );
            verify_core_proof(&program, &proof).map_err(|e| rejection(&e))
        }

        /// The Initialize row of `addr`, if the table has one.
        fn init_row(shards: &[RawTraces], addr: u32) -> Option<MemoryInitCols<F>> {
            let trace = &shards[shards_with(shards, "MemoryGlobalInit")[0]]["MemoryGlobalInit"];
            trace
                .values
                .chunks(trace.width)
                .take(real_rows(trace))
                .find(|row| addr_of(row) == addr)
                .map(|row| *cols(row))
        }

        /// A program whose zero-filled tail is larger than the image table can be proves
        /// and verifies: the image holds none of the tail, and the two tail words the
        /// program reads before any write are Initialize rows of value zero.
        #[test]
        fn a_program_with_a_large_zero_tail_proves() {
            use test_artifacts::ZERO_TAIL_DATA;
            let tail_words = (1 << 22) + 16;
            let res = verify_zero_tail(tail_words, |shards, records| {
                assert!(records.iter().all(|record| record.public_values.exit_code == 0));
                assert!(records[0].program.image.len() < 1 << 10);
                for addr in [ZERO_TAIL_DATA + 8, ZERO_TAIL_DATA + 4 * tail_words] {
                    let row = init_row(shards, addr).expect("a tail word the program read");
                    assert_eq!((row.value, row.shard), ([F::ZERO; 4], F::ZERO), "{addr:#x}");
                }
                assert!(init_row(shards, ZERO_TAIL_DATA).is_none(), "the file word is image");
            });
            assert_eq!(res, Ok(()));
        }

        /// A prover gives a word of the zero-filled tail, which the image does not hold and
        /// the program does not touch, a first value: an Initialize row and a Finalize row
        /// of that value, inserted in address order, close on the global bus by themselves.
        /// With the value zero the pair verifies. A first value that is not zero is
        /// rejected by the row's constraints without the flag that allows one, and with
        /// the flag by its range lookups, as the tail is below the input region.
        #[test]
        fn a_zero_tail_word_cannot_start_at_a_nonzero_value() {
            use test_artifacts::ZERO_TAIL_DATA;
            let addr = ZERO_TAIL_DATA + 0x40;
            let pair = |value: u32, flag: bool| {
                verify_zero_tail(64, |shards, records| {
                    assert!(!records[0].program.image.contains_key(&addr));
                    assert!(init_row(shards, addr).is_none(), "the program touched {addr:#x}");
                    let value = bytes(value.to_le_bytes().map(u32::from));
                    insert_row(shards, records, TABLES[0], addr, value, &|row| {
                        row.shard = F::from_bool(flag);
                    });
                    insert_row(shards, records, TABLES[1], addr, value, &|_| {});
                })
            };
            assert_eq!(pair(0, false), Ok(()));
            assert_rejected(pair(1, false), BY_CONSTRAINTS, "a first value without the flag");
            assert_rejected(pair(0x0100_0000, false), BY_CONSTRAINTS, "a high byte, no flag");
            assert_rejected(pair(1, true), BY_LOOKUPS, "a first value under the flag");
        }
    }
}
