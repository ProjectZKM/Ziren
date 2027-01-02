use crate::{
    events::{
        MemoryLocalEvent, MemoryReadRecord, MemoryWriteRecord, PrecompileEvent, SyscallEvent,
    },
    record::ExecutionRecord,
    ExecutionError, Executor, ExecutorMode, Opcode, Register, MAX_MEMORY,
};

use super::SyscallCode;
use num::BigUint;

/// The lowest address a precompile may access: above the registers and every reserved address
/// (programs are loaded at `0x10000` and above).  The precompile chips check it.
pub const PRECOMPILE_PTR_MIN: u32 = 0x1_0000;

/// The end of the memory a precompile may access, `MAX_MEMORY`: below the KoalaBear modulus,
/// so no word address of a call wraps.  The precompile chips check it.
pub const PRECOMPILE_PTR_END: u32 = MAX_MEMORY as u32;

/// Whether a precompile may access the `span` bytes at `ptr`: `ptr` aligned, at least
/// [`PRECOMPILE_PTR_MIN`], and `ptr + span` at most [`PRECOMPILE_PTR_END`].
#[must_use]
pub fn precompile_ptr_ok(ptr: u32, span: u32) -> bool {
    ptr.is_multiple_of(4)
        && ptr >= PRECOMPILE_PTR_MIN
        && ptr.checked_add(span).is_some_and(|end| end <= PRECOMPILE_PTR_END)
}

/// A runtime for syscalls that is protected so that developers cannot arbitrarily modify the
/// runtime.
pub struct SyscallContext<'a, 'b: 'a> {
    /// The current shard.
    pub current_shard: u32,
    /// The clock cycle.
    pub clk: u32,
    /// The next program counter: the pending one, which in the delay slot of a branch or jump is
    /// its target, unless the call sets another.
    pub next_pc: u32,
    /// The exit code.
    pub exit_code: u32,
    /// The runtime.
    pub rt: &'a mut Executor<'b>,
    /// The local memory access events for the syscall.
    pub local_memory_access: nohash_hasher::IntMap<u32, MemoryLocalEvent>,
}

impl<'a, 'b> SyscallContext<'a, 'b> {
    /// Refuse a call whose `span` bytes at `ptr` a precompile may not access (see
    /// [`precompile_ptr_ok`]).
    pub fn check_ptr(&self, ptr: u32, span: u32) -> Result<(), ExecutionError> {
        if precompile_ptr_ok(ptr, span) {
            Ok(())
        } else {
            Err(ExecutionError::InvalidMemoryAccess(Opcode::SYSCALL, ptr))
        }
    }

    /// Refuse two operands, given as pointer and length in bytes, that share a word, for a call
    /// that accesses both at one clock. Operands accessed at different clocks, one read at `clk`
    /// and the other written at `clk + 1`, may overlap. Both must have passed
    /// [`Self::check_ptr`].
    pub(crate) fn check_disjoint(a: (u32, u32), b: (u32, u32)) -> Result<(), ExecutionError> {
        if a.0 < b.0 + b.1 && b.0 < a.0 + a.1 {
            Err(ExecutionError::OverlappingOperands(a.0, b.0))
        } else {
            Ok(())
        }
    }

    /// Refuse a coordinate that is not below `modulus`.
    pub(crate) fn check_canonical(
        element: &BigUint,
        modulus: &BigUint,
    ) -> Result<(), ExecutionError> {
        if element < modulus {
            Ok(())
        } else {
            Err(ExecutionError::ElementNotCanonical(element.to_string(), modulus.to_string()))
        }
    }

    /// Refuse a call that reduces `product` by `modulus` when the quotient takes more than
    /// `bytes` bytes, the quotient columns of its chip. A product with one factor below the
    /// modulus and the other of at most `bytes` bytes never does.
    pub(crate) fn check_quotient(
        code: SyscallCode,
        product: &BigUint,
        modulus: &BigUint,
        bytes: usize,
    ) -> Result<(), ExecutionError> {
        // The bit lengths decide almost every call without an allocation: a product with fewer
        // bits than `modulus << (8 * bytes)` is below it.
        let shift = 8 * bytes as u64;
        let fits = modulus.bits() > 0 && product.bits() < modulus.bits() + shift;
        if fits || *product < (modulus << (8 * bytes)) {
            Ok(())
        } else {
            Err(ExecutionError::ModularQuotientTooLarge(code, bytes))
        }
    }

    /// Create a new [`SyscallContext`].
    pub fn new(runtime: &'a mut Executor<'b>) -> Self {
        let current_shard = runtime.shard();
        let clk = runtime.state.clk;
        Self {
            current_shard,
            clk,
            next_pc: runtime.state.next_pc,
            exit_code: 0,
            rt: runtime,
            local_memory_access: nohash_hasher::IntMap::default(),
        }
    }

    /// Get a mutable reference to the execution record.
    pub fn record_mut(&mut self) -> &mut ExecutionRecord {
        &mut self.rt.record
    }

    #[inline]
    /// Add a precompile event to the execution record.
    pub fn add_precompile_event(
        &mut self,
        syscall_code: SyscallCode,
        syscall_event: SyscallEvent,
        event: PrecompileEvent,
    ) {
        if self.rt.executor_mode == ExecutorMode::Trace {
            self.record_mut().precompile_events.add_event(syscall_code, syscall_event, event);
        }
    }

    /// Get the current shard.
    #[must_use]
    pub fn current_shard(&self) -> u32 {
        self.rt.state.current_shard
    }

    /// Read a word from memory.
    pub fn mr(&mut self, addr: u32) -> (MemoryReadRecord, u32) {
        let record =
            self.rt.mr(addr, self.current_shard, self.clk, Some(&mut self.local_memory_access));
        (record, record.value)
    }

    /// Read a slice of words from memory.
    pub fn mr_slice(&mut self, addr: u32, len: usize) -> (Vec<MemoryReadRecord>, Vec<u32>) {
        let mut records = Vec::with_capacity(len);
        let mut values = Vec::with_capacity(len);
        for i in 0..len {
            let (record, value) = self.mr(addr + i as u32 * 4);
            records.push(record);
            values.push(value);
        }
        (records, values)
    }

    /// Write a word to memory.
    pub fn mw(&mut self, addr: u32, value: u32) -> MemoryWriteRecord {
        self.rt.mw(addr, value, self.current_shard, self.clk, Some(&mut self.local_memory_access))
    }

    /// Write a slice of words to memory.
    pub fn mw_slice(&mut self, addr: u32, values: &[u32]) -> Vec<MemoryWriteRecord> {
        let mut records = Vec::with_capacity(values.len());
        #[allow(clippy::needless_range_loop)]
        for i in 0..values.len() {
            let record = self.mw(addr + i as u32 * 4, values[i]);
            records.push(record);
        }
        records
    }

    /// Read a register and record the memory access.
    pub fn rr_traced(&mut self, register: Register) -> (MemoryReadRecord, u32) {
        let record = self.rt.rr_traced(
            register,
            self.current_shard,
            self.clk,
            Some(&mut self.local_memory_access),
        );
        (record, record.value)
    }

    /// Write a register and record the memory access.
    pub fn rw_traced(&mut self, register: Register, value: u32) -> MemoryWriteRecord {
        self.rt.rw_cpu_traced(
            register,
            value,
            self.current_shard,
            self.clk,
            Some(&mut self.local_memory_access),
        )
    }

    /// Postprocess the syscall.  Specifically will process the syscall's memory local events.
    pub fn postprocess(&mut self) -> Vec<MemoryLocalEvent> {
        let mut syscall_local_mem_events = Vec::new();

        if !self.rt.unconstrained && self.rt.executor_mode == ExecutorMode::Trace {
            for (addr, event) in self.local_memory_access.drain() {
                let local_mem_access = self.rt.local_memory_access.take(addr);
                let is_register = (addr as usize) < 36;
                let mut closed = false;

                if let Some(local_mem_access) = local_mem_access {
                    self.rt.record.cpu_local_memory_access.push(local_mem_access);
                    closed = true;
                }

                if is_register {
                    if let Some(reg_event) = self.rt.local_reg_access[addr as usize].take() {
                        self.rt.record.cpu_local_memory_access.push(reg_event);
                        closed = true;
                    }
                }

                if !closed {
                    if let Some(misses) = self.rt.replay_close_misses.as_mut() {
                        misses.push((addr, self.rt.record.cpu_local_memory_access.len() as u32));
                    }
                }

                syscall_local_mem_events.push(event);
            }
        }

        syscall_local_mem_events
    }

    /// Get a slice of words, but doesn't use a memory record.
    #[must_use]
    pub fn slice_unsafe(&mut self, addr: u32, len: usize) -> Vec<u32> {
        let mut values = Vec::with_capacity(len);
        for i in 0..len {
            values.push(self.rt.word_traced(addr + i as u32 * 4));
        }
        values
    }

    /// Set the next program counter.
    pub fn set_next_pc(&mut self, next_pc: u32) {
        self.next_pc = next_pc;
    }

    /// Set the exit code.
    pub fn set_exit_code(&mut self, exit_code: u32) {
        self.exit_code = exit_code;
    }
}
