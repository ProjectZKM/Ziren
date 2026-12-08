use std::{array, cell::UnsafeCell, mem::MaybeUninit, sync::Arc};

use hashbrown::HashMap;
use p3_field::{Field, PrimeCharacteristicRing, PrimeField32};
use serde::{Deserialize, Serialize};
use zkm_pcs::{air::MachineAir, MachineRecord, ZKMCoreOpts, PROOF_MAX_NUM_PVS};

use crate::machine::RecursionAirEventCount;

use super::{
    BaseAluEvent, BatchFRIEvent, Blake3CompressEvent, CommitPublicValuesEvent, ExpReverseBitsEvent,
    ExtAluEvent, FeltLimbsEvent, FriFoldEvent, MemEvent, Poseidon2Event, PrefixSumChecksEvent,
    RecursionProgram, RecursionPublicValues, SelectEvent,
};

#[derive(Clone, Default, Debug, Serialize, Deserialize)]
#[serde(bound(serialize = "F: Serialize", deserialize = "F: Deserialize<'de> + Default"))]
pub struct ExecutionRecord<F> {
    /// Skipped on the wire — the coordinator sends `program` separately
    /// (cached server-side by `program_cache_key`) and the shard-server
    /// re-attaches it to the deserialized record before driving the
    /// shard-level prover.  Avoids paying the program serialization cost
    /// per shard when many shards share the same compose program
    /// (process-per-GPU architecture).
    #[serde(skip)]
    pub program: Arc<RecursionProgram<F>>,
    /// The index of the shard.
    pub index: u32,

    pub base_alu_events: Vec<BaseAluEvent<F>>,
    pub ext_alu_events: Vec<ExtAluEvent<F>>,
    pub mem_const_count: usize,
    pub mem_var_events: Vec<MemEvent<F>>,
    /// One event per `Ext2Felts` instruction; `inner` is the input block.
    pub ext2felt_events: Vec<MemEvent<F>>,
    /// One event per bit of every `PrefixSumChecks` instruction.
    pub prefix_sum_checks_events: Vec<PrefixSumChecksEvent<F>>,
    /// The public values.
    pub public_values: RecursionPublicValues<F>,

    pub poseidon2_events: Vec<Poseidon2Event<F>>,
    pub blake3_compress_events: Vec<Blake3CompressEvent<F>>,
    pub felt_limbs_events: Vec<FeltLimbsEvent<F>>,
    pub select_events: Vec<SelectEvent<F>>,
    pub exp_reverse_bits_len_events: Vec<ExpReverseBitsEvent<F>>,
    pub fri_fold_events: Vec<FriFoldEvent<F>>,
    pub batch_fri_events: Vec<BatchFRIEvent<F>>,
    pub commit_pv_hash_events: Vec<CommitPublicValuesEvent<F>>,
}

impl<F: PrimeField32> MachineRecord for ExecutionRecord<F> {
    type Config = ZKMCoreOpts;

    fn area_pins(&self) -> Option<zkm_pcs::jagged::RecursionPins> {
        zkm_pcs::air::MachineProgram::<F>::area_pins(&*self.program)
    }

    fn stats(&self) -> hashbrown::HashMap<String, usize> {
        let mut stats = HashMap::new();
        stats.insert("base_alu_events".to_string(), self.base_alu_events.len());
        stats.insert("ext_alu_events".to_string(), self.ext_alu_events.len());
        stats.insert("mem_var_events".to_string(), self.mem_var_events.len());
        stats.insert("ext2felt_events".to_string(), self.ext2felt_events.len());
        stats.insert("prefix_sum_checks_events".to_string(), self.prefix_sum_checks_events.len());

        stats.insert("poseidon2_events".to_string(), self.poseidon2_events.len());
        stats.insert("blake3_compress_events".to_string(), self.blake3_compress_events.len());
        stats.insert("felt_limbs_events".to_string(), self.felt_limbs_events.len());
        stats.insert("exp_reverse_bits_events".to_string(), self.exp_reverse_bits_len_events.len());
        stats.insert("fri_fold_events".to_string(), self.fri_fold_events.len());

        stats
    }

    fn append(&mut self, other: &mut Self) {
        let Self {
            program: _,
            index: _,
            base_alu_events,
            ext_alu_events,
            mem_const_count,
            mem_var_events,
            ext2felt_events,
            prefix_sum_checks_events,
            public_values: _,
            poseidon2_events,
            blake3_compress_events,
            felt_limbs_events,
            select_events,
            exp_reverse_bits_len_events,
            fri_fold_events,
            batch_fri_events,
            commit_pv_hash_events,
        } = self;
        base_alu_events.append(&mut other.base_alu_events);
        ext_alu_events.append(&mut other.ext_alu_events);
        *mem_const_count += other.mem_const_count;
        mem_var_events.append(&mut other.mem_var_events);
        ext2felt_events.append(&mut other.ext2felt_events);
        prefix_sum_checks_events.append(&mut other.prefix_sum_checks_events);
        poseidon2_events.append(&mut other.poseidon2_events);
        blake3_compress_events.append(&mut other.blake3_compress_events);
        felt_limbs_events.append(&mut other.felt_limbs_events);
        select_events.append(&mut other.select_events);
        exp_reverse_bits_len_events.append(&mut other.exp_reverse_bits_len_events);
        fri_fold_events.append(&mut other.fri_fold_events);
        batch_fri_events.append(&mut other.batch_fri_events);
        commit_pv_hash_events.append(&mut other.commit_pv_hash_events);
    }

    fn public_values<T: PrimeCharacteristicRing>(&self) -> Vec<T> {
        let pv_elms = self.public_values.as_array();

        let ret: [T; PROOF_MAX_NUM_PVS] = array::from_fn(|i| {
            if i < pv_elms.len() {
                T::from_u32(pv_elms[i].as_canonical_u32())
            } else {
                T::ZERO
            }
        });

        ret.to_vec()
    }
}

impl<F: Field> ExecutionRecord<F> {
    #[inline]
    pub fn fixed_rows<A: MachineAir<F>>(&self, air: &A) -> Option<usize> {
        self.program.fixed_rows(air)
    }
}

/// Pre-sized, interior-mutable record for parallel-safe event writes.
///
/// Each event Vec is sized at `new()` time from the analyzed event
/// counts; events are then written by
/// offset (computed by the analyze pass) into `MaybeUninit<UnsafeCell<...>>`
/// slots. With the `RawProgram::Parallel` disjoint-address invariant in
/// place, parallel sub-walks can write into disjoint offsets through a
/// shared `&UnsafeRecord` without locking.
///
/// **Soundness condition**: every slot must be initialized exactly once
/// before `into_record()` is called. The analyze pass guarantees one
/// offset per event-emitting instruction; the runtime walker ensures
/// each instruction is executed exactly once.
#[derive(Debug)]
pub struct UnsafeRecord<F> {
    pub base_alu_events: Vec<MaybeUninit<UnsafeCell<BaseAluEvent<F>>>>,
    pub ext_alu_events: Vec<MaybeUninit<UnsafeCell<ExtAluEvent<F>>>>,
    pub mem_const_count: usize,
    pub mem_var_events: Vec<MaybeUninit<UnsafeCell<MemEvent<F>>>>,
    pub ext2felt_events: Vec<MaybeUninit<UnsafeCell<MemEvent<F>>>>,
    pub prefix_sum_checks_events: Vec<MaybeUninit<UnsafeCell<PrefixSumChecksEvent<F>>>>,
    pub public_values: MaybeUninit<UnsafeCell<RecursionPublicValues<F>>>,
    pub poseidon2_events: Vec<MaybeUninit<UnsafeCell<Poseidon2Event<F>>>>,
    pub blake3_compress_events: Vec<MaybeUninit<UnsafeCell<Blake3CompressEvent<F>>>>,
    pub felt_limbs_events: Vec<MaybeUninit<UnsafeCell<FeltLimbsEvent<F>>>>,
    pub select_events: Vec<MaybeUninit<UnsafeCell<SelectEvent<F>>>>,
    pub exp_reverse_bits_len_events: Vec<MaybeUninit<UnsafeCell<ExpReverseBitsEvent<F>>>>,
    pub fri_fold_events: Vec<MaybeUninit<UnsafeCell<FriFoldEvent<F>>>>,
    pub batch_fri_events: Vec<MaybeUninit<UnsafeCell<BatchFRIEvent<F>>>>,
    pub commit_pv_hash_events: Vec<MaybeUninit<UnsafeCell<CommitPublicValuesEvent<F>>>>,
}

// SAFETY: caller is responsible for the discipline that no two threads
// write to the same offset concurrently — provided by `RawProgram::Parallel`'s
// disjoint-address invariant + analyze()'s monotonic offset assignment.
unsafe impl<F> Sync for UnsafeRecord<F> {}

impl<F> UnsafeRecord<F> {
    /// Allocate event vectors of the exact sizes from the analyzed counts.
    /// Slots start uninitialized; the runtime is expected to write each
    /// slot exactly once before [`Self::into_record`].
    pub fn new(event_counts: RecursionAirEventCount) -> Self
    where
        F: Field,
    {
        /// A `Vec` of `len` uninitialized slots. `set_len(len)` is sound because the
        /// capacity is `len` and `MaybeUninit<T>` needs no initialization.
        #[inline]
        fn create_uninit_vec<T>(len: usize) -> Vec<MaybeUninit<T>> {
            let mut vec: Vec<MaybeUninit<T>> = Vec::with_capacity(len);
            unsafe { vec.set_len(len) };
            vec
        }
        Self {
            base_alu_events: create_uninit_vec(event_counts.base_alu_events),
            ext_alu_events: create_uninit_vec(event_counts.ext_alu_events),
            mem_const_count: event_counts.mem_const_events,
            mem_var_events: create_uninit_vec(event_counts.mem_var_events),
            ext2felt_events: create_uninit_vec(event_counts.ext2felt_events),
            prefix_sum_checks_events: create_uninit_vec(event_counts.prefix_sum_checks_events),
            public_values: MaybeUninit::uninit(),
            poseidon2_events: create_uninit_vec(event_counts.poseidon2_wide_events),
            blake3_compress_events: create_uninit_vec(event_counts.blake3_compress_events),
            felt_limbs_events: create_uninit_vec(event_counts.felt_limbs_events),
            select_events: create_uninit_vec(event_counts.select_events),
            exp_reverse_bits_len_events: create_uninit_vec(
                event_counts.exp_reverse_bits_len_events,
            ),
            fri_fold_events: create_uninit_vec(event_counts.fri_fold_events),
            batch_fri_events: create_uninit_vec(event_counts.batch_fri_events),
            commit_pv_hash_events: create_uninit_vec(event_counts.commit_pv_hash_events),
        }
    }

    /// Convert into the standard `ExecutionRecord`.
    ///
    /// # Safety
    /// Every event slot pre-allocated in `new()` must have been written
    /// exactly once by the runtime walker. `public_values` must also
    /// have been written. The transmute relies on `T` and
    /// `MaybeUninit<UnsafeCell<T>>` having the same memory layout — true
    /// since both `UnsafeCell<T>` and `MaybeUninit<T>` are
    /// `repr(transparent)` over `T`.
    pub unsafe fn into_record(
        self,
        program: Arc<RecursionProgram<F>>,
        index: u32,
    ) -> ExecutionRecord<F> {
        ExecutionRecord {
            program,
            index,
            base_alu_events: std::mem::transmute::<
                Vec<MaybeUninit<UnsafeCell<BaseAluEvent<F>>>>,
                Vec<BaseAluEvent<F>>,
            >(self.base_alu_events),
            ext_alu_events: std::mem::transmute::<
                Vec<MaybeUninit<UnsafeCell<ExtAluEvent<F>>>>,
                Vec<ExtAluEvent<F>>,
            >(self.ext_alu_events),
            mem_const_count: self.mem_const_count,
            mem_var_events: std::mem::transmute::<
                Vec<MaybeUninit<UnsafeCell<MemEvent<F>>>>,
                Vec<MemEvent<F>>,
            >(self.mem_var_events),
            ext2felt_events: std::mem::transmute::<
                Vec<MaybeUninit<UnsafeCell<MemEvent<F>>>>,
                Vec<MemEvent<F>>,
            >(self.ext2felt_events),
            prefix_sum_checks_events: std::mem::transmute::<
                Vec<MaybeUninit<UnsafeCell<PrefixSumChecksEvent<F>>>>,
                Vec<PrefixSumChecksEvent<F>>,
            >(self.prefix_sum_checks_events),
            public_values: self.public_values.assume_init().into_inner(),
            poseidon2_events: std::mem::transmute::<
                Vec<MaybeUninit<UnsafeCell<Poseidon2Event<F>>>>,
                Vec<Poseidon2Event<F>>,
            >(self.poseidon2_events),
            blake3_compress_events: std::mem::transmute::<
                Vec<MaybeUninit<UnsafeCell<Blake3CompressEvent<F>>>>,
                Vec<Blake3CompressEvent<F>>,
            >(self.blake3_compress_events),
            felt_limbs_events: std::mem::transmute::<
                Vec<MaybeUninit<UnsafeCell<FeltLimbsEvent<F>>>>,
                Vec<FeltLimbsEvent<F>>,
            >(self.felt_limbs_events),
            select_events: std::mem::transmute::<
                Vec<MaybeUninit<UnsafeCell<SelectEvent<F>>>>,
                Vec<SelectEvent<F>>,
            >(self.select_events),
            exp_reverse_bits_len_events: std::mem::transmute::<
                Vec<MaybeUninit<UnsafeCell<ExpReverseBitsEvent<F>>>>,
                Vec<ExpReverseBitsEvent<F>>,
            >(self.exp_reverse_bits_len_events),
            fri_fold_events: std::mem::transmute::<
                Vec<MaybeUninit<UnsafeCell<FriFoldEvent<F>>>>,
                Vec<FriFoldEvent<F>>,
            >(self.fri_fold_events),
            batch_fri_events: std::mem::transmute::<
                Vec<MaybeUninit<UnsafeCell<BatchFRIEvent<F>>>>,
                Vec<BatchFRIEvent<F>>,
            >(self.batch_fri_events),
            commit_pv_hash_events: std::mem::transmute::<
                Vec<MaybeUninit<UnsafeCell<CommitPublicValuesEvent<F>>>>,
                Vec<CommitPublicValuesEvent<F>>,
            >(self.commit_pv_hash_events),
        }
    }
}

#[cfg(test)]
mod unsafe_record_tests {
    use super::*;
    use crate::air::Block;
    use p3_field::PrimeCharacteristicRing;
    use p3_koala_bear::KoalaBear;

    fn k(v: u32) -> KoalaBear {
        KoalaBear::from_u32(v)
    }

    #[test]
    fn new_pre_sizes_to_event_counts() {
        let counts = RecursionAirEventCount {
            base_alu_events: 4,
            ext_alu_events: 2,
            poseidon2_wide_events: 1,
            ..Default::default()
        };
        let rec = UnsafeRecord::<KoalaBear>::new(counts);
        assert_eq!(rec.base_alu_events.len(), 4);
        assert_eq!(rec.ext_alu_events.len(), 2);
        assert_eq!(rec.poseidon2_events.len(), 1);
        assert_eq!(rec.select_events.len(), 0);
    }

    /// Slots written as `MaybeUninit::new(UnsafeCell::new(ev))` survive `into_record`;
    /// the call is sound because every event slot and `public_values` is initialized.
    #[test]
    fn into_record_round_trip_after_offset_writes() {
        let counts = RecursionAirEventCount { base_alu_events: 3, ..Default::default() };
        let mut rec = UnsafeRecord::<KoalaBear>::new(counts);
        let evs = [
            BaseAluEvent { out: k(7), in1: k(1), in2: k(2) },
            BaseAluEvent { out: k(8), in1: k(3), in2: k(4) },
            BaseAluEvent { out: k(9), in1: k(5), in2: k(6) },
        ];
        for (i, e) in evs.iter().enumerate() {
            rec.base_alu_events[i] = MaybeUninit::new(UnsafeCell::new(*e));
        }
        rec.public_values = MaybeUninit::new(UnsafeCell::new(RecursionPublicValues::default()));
        let exec = unsafe { rec.into_record(Arc::new(RecursionProgram::default()), 0) };
        assert_eq!(exec.base_alu_events.len(), 3);
        assert_eq!(exec.base_alu_events[0].out, k(7));
        assert_eq!(exec.base_alu_events[2].in2, k(6));
        assert_eq!(exec.ext_alu_events.len(), 0);
        assert_eq!(exec.poseidon2_events.len(), 0);
        let _ = Block([k(0); crate::D]);
    }
}
