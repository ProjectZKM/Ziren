use chips::poseidon2_wide::WIDTH;
use core::fmt::Debug;
use instruction::{
    FieldEltType, HintBitsInstr, HintExt2FeltsInstr, HintInstr, PrefixSumChecksInstr, PrintInstr,
};
use itertools::Itertools;
use p3_field::{
    ExtensionField, Field, PrimeCharacteristicRing, PrimeField, PrimeField64, TwoAdicField,
};
use std::{borrow::Borrow, collections::HashMap, mem::transmute};
use vec_map::VecMap;
use zkm_core_machine::utils::{zkm_debug_mode, SpanBuilder};
use zkm_recursion_core::{
    air::{Block, RecursionPublicValues, RECURSIVE_PROOF_NUM_PV_ELTS},
    BaseAluInstr, BaseAluOpcode,
};

use zkm_recursion_core::*;

use crate::prelude::*;

/// The number of instructions to preallocate in a recursion program
const PREALLOC_INSTRUCTIONS: usize = 10000000;

/// Panic unless the parallel sub-blocks' written-address ranges are pairwise
/// disjoint.
///
/// Sorting by start reduces the pairwise question to adjacent pairs: in sorted
/// order some two ranges overlap iff some neighbouring two do. Empty ranges
/// (`start == end`) satisfy `end <= next.start` and so never conflict.
fn assert_disjoint_written_ranges(ranges: &[core::ops::Range<u32>]) {
    let mut sorted: Vec<core::ops::Range<u32>> = ranges.to_vec();
    sorted.sort_unstable_by_key(|r| r.start);
    for pair in sorted.windows(2) {
        assert!(
            pair[0].end <= pair[1].start,
            "parallel sub-blocks write overlapping addresses ({:?} and {:?}): \
             the runtime writes these concurrently through shared references, \
             which requires disjoint ranges",
            pair[0],
            pair[1],
        );
    }
}

/// The backend for the circuit compiler.
#[derive(Debug, Clone, Default)]
pub struct AsmCompiler<C: Config> {
    pub next_addr: C::F,
    /// Map the frame pointers of the variables to the "physical" addresses.
    pub virtual_to_physical: VecMap<Address<C::F>>,
    /// Map base or extension field constants to their "physical" addresses.
    ///
    /// One address per distinct value, for the whole program. Multiplicities
    /// live in `addr_to_mult` alongside every other address, so a variable
    /// aliased onto a constant reads through the ordinary `read_vaddr` path.
    pub consts: HashMap<Imm<C::F, C::EF>, Address<C::F>>,
    /// Map each "physical" address to its read count.
    pub addr_to_mult: VecMap<C::F>,
    /// The addresses of the hinted felts, for
    /// [`RecursionProgram::hinted_felts`].
    pub hinted_felts: Vec<Address<C::F>>,
}

impl<C: Config> AsmCompiler<C>
where
    C::F: PrimeField64,
{
    /// Allocate a fresh address. Checks that the address space is not full.
    pub fn alloc(next_addr: &mut C::F) -> Address<C::F> {
        let id = Address(*next_addr);
        *next_addr += C::F::ONE;
        if next_addr.is_zero() {
            panic!("out of address space");
        }
        id
    }

    /// Map `fp` to its existing address without changing its mult.
    ///
    /// Ensures that `fp` has already been assigned an address.
    pub fn read_ghost_vaddr(&mut self, vaddr: usize) -> Address<C::F> {
        self.read_vaddr_internal(vaddr, false)
    }

    /// Map `fp` to its existing address and increment its mult.
    ///
    /// Ensures that `fp` has already been assigned an address.
    pub fn read_vaddr(&mut self, vaddr: usize) -> Address<C::F> {
        self.read_vaddr_internal(vaddr, true)
    }

    pub fn read_vaddr_internal(&mut self, vaddr: usize, increment_mult: bool) -> Address<C::F> {
        use vec_map::Entry;
        match self.virtual_to_physical.entry(vaddr) {
            Entry::Vacant(_) => panic!("expected entry: virtual_physical[{vaddr:?}]"),
            Entry::Occupied(entry) => {
                if increment_mult {
                    match self.addr_to_mult.get_mut(entry.get().as_usize()) {
                        Some(mult) => *mult += C::F::ONE,
                        None => panic!("expected entry: virtual_physical[{vaddr:?}]"),
                    }
                }
                *entry.into_mut()
            }
        }
    }

    /// Map `fp` to a fresh address and initialize the mult to 0.
    ///
    /// Ensures that `fp` has not already been written to.
    pub fn write_fp(&mut self, vaddr: usize) -> Address<C::F> {
        use vec_map::Entry;
        match self.virtual_to_physical.entry(vaddr) {
            Entry::Vacant(entry) => {
                let addr = Self::alloc(&mut self.next_addr);
                if let Some(x) = self.addr_to_mult.insert(addr.as_usize(), C::F::ZERO) {
                    panic!("unexpected entry in addr_to_mult: {x:?}");
                }
                *entry.insert(addr)
            }
            Entry::Occupied(entry) => {
                panic!("unexpected entry: virtual_to_physical[{:?}] = {:?}", vaddr, entry.get())
            }
        }
    }

    /// Increment the existing `mult` associated with `addr`.
    ///
    /// Ensures that `addr` has already been assigned a `mult`.
    pub fn read_addr(&mut self, addr: Address<C::F>) -> &mut C::F {
        self.read_addr_internal(addr, true)
    }

    /// Retrieves `mult` associated with `addr`.
    ///
    /// Ensures that `addr` has already been assigned a `mult`.
    pub fn read_ghost_addr(&mut self, addr: Address<C::F>) -> &mut C::F {
        self.read_addr_internal(addr, true)
    }

    fn read_addr_internal(&mut self, addr: Address<C::F>, increment_mult: bool) -> &mut C::F {
        use vec_map::Entry;
        match self.addr_to_mult.entry(addr.as_usize()) {
            Entry::Vacant(_) => panic!("expected entry: addr_to_mult[{:?}]", addr.as_usize()),
            Entry::Occupied(entry) => {
                let mult = entry.into_mut();
                if increment_mult {
                    *mult += C::F::ONE;
                }
                mult
            }
        }
    }

    /// Associate a `mult` of zero with `addr`.
    ///
    /// Ensures that `addr` has not already been written to.
    pub fn write_addr(&mut self, addr: Address<C::F>) -> &mut C::F {
        use vec_map::Entry;
        match self.addr_to_mult.entry(addr.as_usize()) {
            Entry::Vacant(entry) => entry.insert(C::F::ZERO),
            Entry::Occupied(entry) => {
                panic!("unexpected entry: addr_to_mult[{:?}] = {:?}", addr.as_usize(), entry.get())
            }
        }
    }

    /// The single address holding `imm`, allocating it on first use.
    fn const_addr(&mut self, imm: Imm<C::F, C::EF>) -> Address<C::F> {
        if let Some(addr) = self.consts.get(&imm) {
            return *addr;
        }
        let addr = Self::alloc(&mut self.next_addr);
        if let Some(x) = self.addr_to_mult.insert(addr.as_usize(), C::F::ZERO) {
            panic!("unexpected entry in addr_to_mult: {x:?}");
        }
        self.consts.insert(imm, addr);
        addr
    }

    /// Read a constant (a.k.a. immediate).
    ///
    /// Increments the mult, first creating an entry if it does not yet exist.
    pub fn read_const(&mut self, imm: Imm<C::F, C::EF>) -> Address<C::F> {
        let addr = self.const_addr(imm);
        self.read_addr(addr);
        addr
    }

    /// Read a constant (a.k.a. immediate).
    ///
    /// Does not increment the mult. Creates an entry if it does not yet exist.
    pub fn read_ghost_const(&mut self, imm: Imm<C::F, C::EF>) -> Address<C::F> {
        self.const_addr(imm)
    }

    /// Point `vaddr` at the shared address for `imm` instead of giving it an
    /// address of its own.
    ///
    /// This makes `ImmF`/`ImmE`/`ImmV` emit no instruction: the constant pool
    /// materialises each distinct value once in the prologue, so the variable
    /// is that address.
    ///
    /// Sound because a variable is written exactly once: every other write
    /// path goes through [`Self::write_fp`], which panics on a second write,
    /// and this one keeps that check. Were a variable rewritten after being
    /// aliased, it would clobber the shared constant for every other reader.
    fn alias_const(&mut self, vaddr: usize, imm: Imm<C::F, C::EF>) {
        use vec_map::Entry;
        let addr = self.const_addr(imm);
        match self.virtual_to_physical.entry(vaddr) {
            Entry::Vacant(entry) => {
                entry.insert(addr);
            }
            Entry::Occupied(entry) => {
                panic!("unexpected entry: virtual_to_physical[{vaddr:?}] = {:?}", entry.get())
            }
        }
    }

    fn base_alu(
        &mut self,
        opcode: BaseAluOpcode,
        dst: impl Reg<C>,
        lhs: impl Reg<C>,
        rhs: impl Reg<C>,
    ) -> Instruction<C::F> {
        Instruction::BaseAlu(BaseAluInstr {
            opcode,
            mult: C::F::ZERO,
            addrs: BaseAluIo { out: dst.write(self), in1: lhs.read(self), in2: rhs.read(self) },
        })
    }

    fn ext_alu(
        &mut self,
        opcode: ExtAluOpcode,
        dst: impl Reg<C>,
        lhs: impl Reg<C>,
        rhs: impl Reg<C>,
    ) -> Instruction<C::F> {
        Instruction::ExtAlu(ExtAluInstr {
            opcode,
            mult: C::F::ZERO,
            addrs: ExtAluIo { out: dst.write(self), in1: lhs.read(self), in2: rhs.read(self) },
        })
    }

    /// Emit `lhs == rhs` as `(lhs - rhs) / 0 = out` (DivF by 0).
    /// The AIR catches `lhs != rhs` because the constraint
    /// `divisor * out = numerator` becomes `0 * out = (lhs - rhs)`,
    /// which has no solution unless `lhs == rhs`.
    ///
    /// The four assert lowerings below emit `DivFAssert`/`DivEAssert`.  A
    /// plain `DivF` assert row has `mult = 0` (nothing reads `out`), so
    /// `is_div_active = is_div ∧ mult ≠ 0 = 0` and the identity
    /// `(is_div_active + is_div_soundness)·(in2·out − in1) = 0` would impose
    /// nothing.  `DivFAssert` sets `is_div_soundness = 1`, so the identity
    /// always applies.  Computational `DivF`s keep the `mult = 0` dead-branch
    /// guard (Select branches); assert lowerings must not.
    ///
    /// History: an earlier version lowered asserts to plain `DivF` —
    /// that conflated the dead-branch guard (needed for computational
    /// DivFs only) with assert lowering, and silently disabled every
    /// structural soundness check in the recursion machine.  Do not
    /// revert to `DivF` here.
    fn base_assert_eq(
        &mut self,
        lhs: impl Reg<C>,
        rhs: impl Reg<C>,
        mut f: impl FnMut(Instruction<C::F>),
    ) {
        use BaseAluOpcode::*;
        let [diff, out] = core::array::from_fn(|_| Self::alloc(&mut self.next_addr));
        f(self.base_alu(SubF, diff, lhs, rhs));
        f(self.base_alu(DivFAssert, out, diff, Imm::F(C::F::ZERO)));
    }

    /// `base_assert_eq(lhs, 0)` without the copy: `SubF(diff, lhs, 0)` is the
    /// identity map, so bind `lhs` to the assertion divide directly.  The AIR
    /// constraint is unchanged (`in2 * out == in1` with `in2 = 0` forces
    /// `in1 == 0`), and the runtime sees the same `0/0` case an honest
    /// `base_assert_eq` already produces — one instruction instead of two, on
    /// the most common assert in the tree (booleanity, padded-row and digest
    /// zero checks).
    fn base_assert_zero(&mut self, lhs: impl Reg<C>, mut f: impl FnMut(Instruction<C::F>)) {
        use BaseAluOpcode::*;
        let [out] = core::array::from_fn(|_| Self::alloc(&mut self.next_addr));
        f(self.base_alu(DivFAssert, out, lhs, Imm::F(C::F::ZERO)));
    }

    fn base_assert_ne(
        &mut self,
        lhs: impl Reg<C>,
        rhs: impl Reg<C>,
        mut f: impl FnMut(Instruction<C::F>),
    ) {
        use BaseAluOpcode::*;
        let [diff, out] = core::array::from_fn(|_| Self::alloc(&mut self.next_addr));

        f(self.base_alu(SubF, diff, lhs, rhs));
        f(self.base_alu(DivFAssert, out, Imm::F(C::F::ONE), diff));
    }

    fn ext_assert_eq(
        &mut self,
        lhs: impl Reg<C>,
        rhs: impl Reg<C>,
        mut f: impl FnMut(Instruction<C::F>),
    ) {
        use ExtAluOpcode::*;
        let [diff, out] = core::array::from_fn(|_| Self::alloc(&mut self.next_addr));

        f(self.ext_alu(SubE, diff, lhs, rhs));
        f(self.ext_alu(DivEAssert, out, diff, Imm::EF(C::EF::ZERO)));
    }

    /// Ext twin of `base_assert_zero`: `ext_assert_eq(lhs, 0)` as the single
    /// assertion divide, the `SubE` copy elided.
    fn ext_assert_zero(&mut self, lhs: impl Reg<C>, mut f: impl FnMut(Instruction<C::F>)) {
        use ExtAluOpcode::*;
        let [out] = core::array::from_fn(|_| Self::alloc(&mut self.next_addr));
        f(self.ext_alu(DivEAssert, out, lhs, Imm::EF(C::EF::ZERO)));
    }

    fn ext_assert_ne(
        &mut self,
        lhs: impl Reg<C>,
        rhs: impl Reg<C>,
        mut f: impl FnMut(Instruction<C::F>),
    ) {
        use ExtAluOpcode::*;
        let [diff, out] = core::array::from_fn(|_| Self::alloc(&mut self.next_addr));

        f(self.ext_alu(SubE, diff, lhs, rhs));
        f(self.ext_alu(DivEAssert, out, Imm::EF(C::EF::ONE), diff));
    }

    #[inline(always)]
    fn poseidon2_permute(
        &mut self,
        dst: [impl Reg<C>; WIDTH],
        src: [impl Reg<C>; WIDTH],
    ) -> Instruction<C::F> {
        Instruction::Poseidon2(Box::new(Poseidon2Instr {
            addrs: Poseidon2Io {
                input: src.map(|r| r.read(self)),
                output: dst.map(|r| r.write(self)),
            },
            mults: [C::F::ZERO; WIDTH],
        }))
    }

    #[inline(always)]
    fn select(
        &mut self,
        bit: impl Reg<C>,
        dst1: impl Reg<C>,
        dst2: impl Reg<C>,
        lhs: impl Reg<C>,
        rhs: impl Reg<C>,
    ) -> Instruction<C::F> {
        Instruction::Select(SelectInstr {
            addrs: SelectIo {
                bit: bit.read(self),
                out1: dst1.write(self),
                out2: dst2.write(self),
                in1: lhs.read(self),
                in2: rhs.read(self),
            },
            mult1: C::F::ZERO,
            mult2: C::F::ZERO,
        })
    }

    fn hint_bit_decomposition(
        &mut self,
        value: impl Reg<C>,
        output: impl IntoIterator<Item = impl Reg<C>>,
    ) -> Instruction<C::F> {
        Instruction::HintBits(HintBitsInstr {
            output_addrs_mults: output.into_iter().map(|r| (r.write(self), C::F::ZERO)).collect(),
            input_addr: value.read_ghost(self),
        })
    }

    fn commit_public_values(
        &mut self,
        public_values: &RecursionPublicValues<Felt<C::F>>,
    ) -> Instruction<C::F> {
        public_values.digest.iter().for_each(|x| {
            let _ = x.read(self);
        });
        let pv_addrs =
            unsafe {
                transmute::<
                    RecursionPublicValues<Felt<C::F>>,
                    [Felt<C::F>; RECURSIVE_PROOF_NUM_PV_ELTS],
                >(*public_values)
            }
            .map(|pv| pv.read_ghost(self));

        let public_values_a: &RecursionPublicValues<Address<C::F>> = pv_addrs.as_slice().borrow();
        Instruction::CommitPublicValues(Box::new(CommitPublicValuesInstr {
            pv_addrs: *public_values_a,
        }))
    }

    fn print_f(&mut self, addr: impl Reg<C>) -> Instruction<C::F> {
        Instruction::Print(PrintInstr {
            field_elt_type: FieldEltType::Base,
            addr: addr.read_ghost(self),
        })
    }

    fn print_e(&mut self, addr: impl Reg<C>) -> Instruction<C::F> {
        Instruction::Print(PrintInstr {
            field_elt_type: FieldEltType::Extension,
            addr: addr.read_ghost(self),
        })
    }

    fn ext2felts(&mut self, felts: [impl Reg<C>; D], ext: impl Reg<C>) -> Instruction<C::F> {
        Instruction::HintExt2Felts(Box::new(HintExt2FeltsInstr {
            output_addrs_mults: felts.map(|r| (r.write(self), C::F::ZERO)),
            input_addr: ext.read_ghost(self),
        }))
    }

    fn ext2felts_constrained(
        &mut self,
        felts: [impl Reg<C>; D],
        ext: impl Reg<C>,
    ) -> Instruction<C::F> {
        Instruction::Ext2Felts(Box::new(HintExt2FeltsInstr {
            output_addrs_mults: felts.map(|r| (r.write(self), C::F::ZERO)),
            input_addr: ext.read(self),
        }))
    }

    /// Records `felts`, which an instruction just hinted.
    fn record_hinted_felts(&mut self, felts: &[Felt<C::F>]) {
        for felt in felts {
            let addr = felt.read_ghost(self);
            self.hinted_felts.push(addr);
        }
    }

    fn hint(&mut self, output: &[impl Reg<C>]) -> Instruction<C::F> {
        Instruction::Hint(HintInstr {
            output_addrs_mults: output.iter().map(|r| (r.write(self), C::F::ZERO)).collect(),
        })
    }

    fn prefix_sum_checks(
        &mut self,
        zero: Felt<C::F>,
        one: Ext<C::F, C::EF>,
        accs: Vec<Ext<C::F, C::EF>>,
        field_accs: Vec<Felt<C::F>>,
        x1: Vec<Felt<C::F>>,
        x2: Vec<Ext<C::F, C::EF>>,
    ) -> Instruction<C::F> {
        // The chain's outputs are written first; then every output but the
        // last is read back by the next row, which the backfill counts.
        let acc_write_addrs: Vec<_> = accs.iter().map(|r| r.write(self)).collect();
        let field_acc_write_addrs: Vec<_> = field_accs.iter().map(|r| r.write(self)).collect();
        for r in accs.iter().take(accs.len().saturating_sub(1)) {
            r.read(self);
        }
        for r in field_accs.iter().take(field_accs.len().saturating_sub(1)) {
            r.read(self);
        }
        Instruction::PrefixSumChecks(Box::new(PrefixSumChecksInstr {
            addrs: PrefixSumChecksIo {
                zero: zero.read(self),
                one: one.read(self),
                x1: x1.iter().map(|r| r.read(self)).collect(),
                x2: x2.iter().map(|r| r.read(self)).collect(),
                accs: acc_write_addrs,
                field_accs: field_acc_write_addrs,
            },
            acc_mults: vec![C::F::ZERO; accs.len()],
            field_acc_mults: vec![C::F::ZERO; field_accs.len()],
        }))
    }

    /// Compiles one instruction, passing one or more instructions to `consumer`.
    ///
    /// We do not simply return a `Vec` for performance reasons --- results would be immediately fed
    /// to `flat_map`, so we employ fusion/deforestation to eliminate intermediate data structures.
    #[inline]
    pub fn compile_one<F>(
        &mut self,
        ir_instr: DslIr<C>,
        mut consumer: impl FnMut(Result<Instruction<C::F>, CompileOneErr<C>>),
    ) where
        F: PrimeField + TwoAdicField,
        C: Config<N = F, F = F> + Debug,
    {
        use BaseAluOpcode::*;
        use ExtAluOpcode::*;

        let mut f = |instr| consumer(Ok(instr));
        match ir_instr {
            DslIr::ImmV(dst, src) => self.alias_const(dst.idx as usize, Imm::F(src)),
            DslIr::ImmF(dst, src) => self.alias_const(dst.idx as usize, Imm::F(src)),
            DslIr::ImmE(dst, src) => self.alias_const(dst.idx as usize, Imm::EF(src)),

            DslIr::AddV(dst, lhs, rhs) => f(self.base_alu(AddF, dst, lhs, rhs)),
            DslIr::AddVI(dst, lhs, rhs) => f(self.base_alu(AddF, dst, lhs, Imm::F(rhs))),
            DslIr::AddF(dst, lhs, rhs) => f(self.base_alu(AddF, dst, lhs, rhs)),
            DslIr::AddFI(dst, lhs, rhs) => f(self.base_alu(AddF, dst, lhs, Imm::F(rhs))),
            DslIr::AddE(dst, lhs, rhs) => f(self.ext_alu(AddE, dst, lhs, rhs)),
            DslIr::AddEI(dst, lhs, rhs) => f(self.ext_alu(AddE, dst, lhs, Imm::EF(rhs))),
            DslIr::AddEF(dst, lhs, rhs) => f(self.ext_alu(AddE, dst, lhs, rhs)),
            DslIr::AddEFI(dst, lhs, rhs) => f(self.ext_alu(AddE, dst, lhs, Imm::F(rhs))),
            DslIr::AddEFFI(dst, lhs, rhs) => f(self.ext_alu(AddE, dst, lhs, Imm::EF(rhs))),

            DslIr::SubV(dst, lhs, rhs) => f(self.base_alu(SubF, dst, lhs, rhs)),
            DslIr::SubVI(dst, lhs, rhs) => f(self.base_alu(SubF, dst, lhs, Imm::F(rhs))),
            DslIr::SubVIN(dst, lhs, rhs) => f(self.base_alu(SubF, dst, Imm::F(lhs), rhs)),
            DslIr::SubF(dst, lhs, rhs) => f(self.base_alu(SubF, dst, lhs, rhs)),
            DslIr::SubFI(dst, lhs, rhs) => f(self.base_alu(SubF, dst, lhs, Imm::F(rhs))),
            DslIr::SubFIN(dst, lhs, rhs) => f(self.base_alu(SubF, dst, Imm::F(lhs), rhs)),
            DslIr::SubE(dst, lhs, rhs) => f(self.ext_alu(SubE, dst, lhs, rhs)),
            DslIr::SubEI(dst, lhs, rhs) => f(self.ext_alu(SubE, dst, lhs, Imm::EF(rhs))),
            DslIr::SubEIN(dst, lhs, rhs) => f(self.ext_alu(SubE, dst, Imm::EF(lhs), rhs)),
            DslIr::SubEFI(dst, lhs, rhs) => f(self.ext_alu(SubE, dst, lhs, Imm::F(rhs))),
            DslIr::SubEF(dst, lhs, rhs) => f(self.ext_alu(SubE, dst, lhs, rhs)),

            DslIr::MulV(dst, lhs, rhs) => f(self.base_alu(MulF, dst, lhs, rhs)),
            DslIr::MulVI(dst, lhs, rhs) => f(self.base_alu(MulF, dst, lhs, Imm::F(rhs))),
            DslIr::MulF(dst, lhs, rhs) => f(self.base_alu(MulF, dst, lhs, rhs)),
            DslIr::MulFI(dst, lhs, rhs) => f(self.base_alu(MulF, dst, lhs, Imm::F(rhs))),
            DslIr::MulE(dst, lhs, rhs) => f(self.ext_alu(MulE, dst, lhs, rhs)),
            DslIr::MulEI(dst, lhs, rhs) => f(self.ext_alu(MulE, dst, lhs, Imm::EF(rhs))),
            DslIr::MulEFI(dst, lhs, rhs) => f(self.ext_alu(MulE, dst, lhs, Imm::F(rhs))),
            DslIr::MulEF(dst, lhs, rhs) => f(self.ext_alu(MulE, dst, lhs, rhs)),

            DslIr::DivF(dst, lhs, rhs) => f(self.base_alu(DivF, dst, lhs, rhs)),
            DslIr::DivFI(dst, lhs, rhs) => f(self.base_alu(DivF, dst, lhs, Imm::F(rhs))),
            DslIr::DivFIN(dst, lhs, rhs) => f(self.base_alu(DivF, dst, Imm::F(lhs), rhs)),
            DslIr::DivE(dst, lhs, rhs) => f(self.ext_alu(DivE, dst, lhs, rhs)),
            DslIr::DivEI(dst, lhs, rhs) => f(self.ext_alu(DivE, dst, lhs, Imm::EF(rhs))),
            DslIr::DivEIN(dst, lhs, rhs) => f(self.ext_alu(DivE, dst, Imm::EF(lhs), rhs)),
            DslIr::DivEFI(dst, lhs, rhs) => f(self.ext_alu(DivE, dst, lhs, Imm::F(rhs))),
            DslIr::DivEFIN(dst, lhs, rhs) => f(self.ext_alu(DivE, dst, Imm::F(lhs), rhs)),
            DslIr::DivEF(dst, lhs, rhs) => f(self.ext_alu(DivE, dst, lhs, rhs)),

            DslIr::NegV(dst, src) => f(self.base_alu(SubF, dst, Imm::F(C::F::ZERO), src)),
            DslIr::NegF(dst, src) => f(self.base_alu(SubF, dst, Imm::F(C::F::ZERO), src)),
            DslIr::NegE(dst, src) => f(self.ext_alu(SubE, dst, Imm::EF(C::EF::ZERO), src)),
            DslIr::InvV(dst, src) => f(self.base_alu(DivF, dst, Imm::F(C::F::ONE), src)),
            DslIr::InvF(dst, src) => f(self.base_alu(DivF, dst, Imm::F(C::F::ONE), src)),
            DslIr::InvE(dst, src) => f(self.ext_alu(DivE, dst, Imm::F(C::F::ONE), src)),

            DslIr::Select(bit, dst1, dst2, lhs, rhs) => f(self.select(bit, dst1, dst2, lhs, rhs)),

            DslIr::AssertEqV(lhs, rhs) => self.base_assert_eq(lhs, rhs, f),
            DslIr::AssertEqF(lhs, rhs) => self.base_assert_eq(lhs, rhs, f),
            DslIr::AssertEqE(lhs, rhs) => self.ext_assert_eq(lhs, rhs, f),
            DslIr::AssertEqVI(lhs, rhs) if rhs == C::F::ZERO => self.base_assert_zero(lhs, f),
            DslIr::AssertEqVI(lhs, rhs) => self.base_assert_eq(lhs, Imm::F(rhs), f),
            DslIr::AssertEqFI(lhs, rhs) if rhs == C::F::ZERO => self.base_assert_zero(lhs, f),
            DslIr::AssertEqFI(lhs, rhs) => self.base_assert_eq(lhs, Imm::F(rhs), f),
            DslIr::AssertEqEI(lhs, rhs) if rhs == C::EF::ZERO => self.ext_assert_zero(lhs, f),
            DslIr::AssertEqEI(lhs, rhs) => self.ext_assert_eq(lhs, Imm::EF(rhs), f),

            DslIr::AssertNeV(lhs, rhs) => self.base_assert_ne(lhs, rhs, f),
            DslIr::AssertNeF(lhs, rhs) => self.base_assert_ne(lhs, rhs, f),
            DslIr::AssertNeE(lhs, rhs) => self.ext_assert_ne(lhs, rhs, f),
            DslIr::AssertNeVI(lhs, rhs) => self.base_assert_ne(lhs, Imm::F(rhs), f),
            DslIr::AssertNeFI(lhs, rhs) => self.base_assert_ne(lhs, Imm::F(rhs), f),
            DslIr::AssertNeEI(lhs, rhs) => self.ext_assert_ne(lhs, Imm::EF(rhs), f),

            DslIr::CircuitV2Poseidon2PermuteKoalaBear(data) => {
                f(self.poseidon2_permute(data.0, data.1))
            }
            DslIr::CircuitV2HintBitsF(output, value) => {
                f(self.hint_bit_decomposition(value, &output));
                self.record_hinted_felts(&output);
            }
            DslIr::CircuitV2CommitPublicValues(public_values) => {
                f(self.commit_public_values(&public_values))
            }

            DslIr::PrintV(dst) => f(self.print_f(dst)),
            DslIr::PrintF(dst) => f(self.print_f(dst)),
            DslIr::PrintE(dst) => f(self.print_e(dst)),
            DslIr::CircuitV2HintFelts(output) => {
                f(self.hint(&output));
                self.record_hinted_felts(&output);
            }
            DslIr::CircuitV2HintExts(output) => f(self.hint(&output)),
            DslIr::CircuitExt2Felt(felts, ext) => {
                f(self.ext2felts(felts, ext));
                self.record_hinted_felts(&felts);
            }
            DslIr::CircuitV2Ext2Felt(felts, ext) => f(self.ext2felts_constrained(felts, ext)),
            DslIr::CircuitV2PrefixSumChecks(data) => {
                let (zero, one, accs, field_accs, x1, x2) = *data;
                f(self.prefix_sum_checks(zero, one, accs, field_accs, x1, x2))
            }
            DslIr::CycleTrackerV2Enter(name) => {
                consumer(Err(CompileOneErr::CycleTrackerEnter(name)))
            }
            DslIr::CycleTrackerV2Exit => consumer(Err(CompileOneErr::CycleTrackerExit)),
            DslIr::ReduceE(_) => {}
            instr => consumer(Err(CompileOneErr::Unsupported(instr))),
        }
    }

    /// Emit the instructions from a list of operations in the DSL.
    pub fn compile<F>(&mut self, operations: TracedVec<DslIr<C>>) -> RecursionProgram<C::F>
    where
        F: PrimeField + TwoAdicField,
        C: Config<N = F, F = F> + Debug,
    {
        let debug_mode = zkm_debug_mode();
        let region_op_counts = std::env::var_os("ZIREN_RECURSION_REGION_OP_COUNTS").is_some();
        let (mut top_seq_blocks, traces) =
            tracing::debug_span!("compile_one loop").in_scope(|| {
                let mut traces = vec![];
                let mut span_builder = if debug_mode || region_op_counts {
                    Some(SpanBuilder::<_, &'static str>::new("cycle_tracker".to_string()))
                } else {
                    None
                };
                let blocks =
                    self.compile_block(operations, debug_mode, &mut traces, span_builder.as_mut());
                if let Some(span_builder) = span_builder {
                    let cycle_tracker_root_span = span_builder.finish().unwrap();
                    if region_op_counts {
                        tracing::info!("REGION_OP_COUNTS_BEGIN");
                        for line in cycle_tracker_root_span.lines() {
                            tracing::info!("REGION_OP_COUNTS {}", line);
                        }
                        tracing::info!("REGION_OP_COUNTS_END");
                    } else {
                        for line in cycle_tracker_root_span.lines() {
                            tracing::info!("{}", line);
                        }
                    }
                }
                (blocks, traces)
            });

        let total_memory = self.addr_to_mult.len();
        let mut backfill = |(mult, addr): (&mut F, &Address<F>)| {
            *mult = self.addr_to_mult.remove(addr.as_usize()).unwrap()
        };
        tracing::debug_span!("backfill mult").in_scope(|| {
            for asm_instr in top_seq_blocks.iter_mut().flatten() {
                match asm_instr {
                    Instruction::BaseAlu(BaseAluInstr {
                        mult,
                        addrs: BaseAluIo { out: ref addr, .. },
                        ..
                    }) => backfill((mult, addr)),
                    Instruction::ExtAlu(ExtAluInstr {
                        mult,
                        addrs: ExtAluIo { out: ref addr, .. },
                        ..
                    }) => backfill((mult, addr)),
                    Instruction::Mem(MemInstr {
                        addrs: MemIo { inner: ref addr },
                        mult,
                        kind: MemAccessKind::Write,
                        ..
                    }) => backfill((mult, addr)),
                    Instruction::Poseidon2(instr) => {
                        let Poseidon2SkinnyInstr {
                            addrs: Poseidon2Io { output: ref addrs, .. },
                            mults,
                        } = instr.as_mut();
                        mults.iter_mut().zip(addrs).for_each(&mut backfill);
                    }
                    Instruction::Select(SelectInstr {
                        addrs: SelectIo { out1: ref addr1, out2: ref addr2, .. },
                        mult1,
                        mult2,
                    }) => {
                        backfill((mult1, addr1));
                        backfill((mult2, addr2));
                    }
                    Instruction::HintBits(HintBitsInstr { output_addrs_mults, .. })
                    | Instruction::Hint(HintInstr { output_addrs_mults, .. }) => {
                        output_addrs_mults
                            .iter_mut()
                            .for_each(|(addr, mult)| backfill((mult, addr)));
                    }
                    Instruction::HintExt2Felts(instr) | Instruction::Ext2Felts(instr) => {
                        instr
                            .output_addrs_mults
                            .iter_mut()
                            .for_each(|(addr, mult)| backfill((mult, addr)));
                    }
                    Instruction::PrefixSumChecks(instr) => {
                        let PrefixSumChecksInstr {
                            addrs: PrefixSumChecksIo { accs, field_accs, .. },
                            acc_mults,
                            field_acc_mults,
                        } = instr.as_mut();
                        acc_mults.iter_mut().zip(accs.iter()).for_each(&mut backfill);
                        field_acc_mults.iter_mut().zip(field_accs.iter()).for_each(&mut backfill);
                    }
                    Instruction::Mem(MemInstr { kind: MemAccessKind::Read, .. })
                    | Instruction::CommitPublicValues(_)
                    | Instruction::Print(_) => (),
                }
            }
        });
        let total_consts = self.consts.len();
        let consts: Vec<(Imm<C::F, C::EF>, Address<C::F>)> =
            self.consts.drain().sorted_by_key(|x| x.1 .0).collect();
        let instrs_consts: Vec<Instruction<C::F>> = consts
            .into_iter()
            .map(|(imm, addr)| {
                Instruction::Mem(MemInstr {
                    addrs: MemIo { inner: addr },
                    vals: MemIo { inner: imm.as_block() },
                    mult: self.addr_to_mult.remove(addr.as_usize()).unwrap(),
                    kind: MemAccessKind::Write,
                })
            })
            .collect();
        debug_assert!(self.addr_to_mult.is_empty());
        tracing::debug!("number of consts to initialize: {}", instrs_consts.len());
        self.next_addr = Default::default();
        self.virtual_to_physical.clear();
        let final_traces: Vec<_> = tracing::debug_span!("construct program").in_scope(|| {
            if debug_mode {
                std::iter::repeat_n(None, total_consts).chain(traces).collect()
            } else {
                traces
            }
        });
        let mut final_seq_blocks: Vec<SeqBlock<Instruction<C::F>>> =
            Vec::with_capacity(top_seq_blocks.len() + 1);
        if !instrs_consts.is_empty() {
            final_seq_blocks.push(SeqBlock::Basic(BasicBlock { instrs: instrs_consts }));
        }
        final_seq_blocks.extend(top_seq_blocks);
        let seq_blocks = zkm_recursion_core::runtime::RawProgram { seq_blocks: final_seq_blocks };
        let mut program = RecursionProgram::new(seq_blocks, total_memory, final_traces, None);
        program.hinted_felts = std::mem::take(&mut self.hinted_felts);
        program
    }

    /// Compile a TracedVec of DSL ops into a `Vec<SeqBlock<Instruction<F>>>`.
    ///
    /// Most ops accumulate into a "current Basic block" buffer.
    /// `DslIr::Parallel(par_blocks)` flushes the current buffer to a
    /// `SeqBlock::Basic`, then recursively compiles each sub-block
    /// into its own `RawProgram`, and pushes a `SeqBlock::Parallel`.
    /// Cycle-tracker enter/exit ops thread through `span_builder`.
    fn compile_block<F>(
        &mut self,
        operations: TracedVec<DslIr<C>>,
        debug_mode: bool,
        traces: &mut Vec<Option<backtrace::Backtrace>>,
        mut span_builder: Option<&mut SpanBuilder<String, &'static str>>,
    ) -> Vec<SeqBlock<Instruction<C::F>>>
    where
        F: PrimeField + TwoAdicField,
        C: Config<N = F, F = F> + Debug,
    {
        let mut seq_blocks: Vec<SeqBlock<Instruction<C::F>>> = Vec::new();
        let mut current_basic: Vec<Instruction<C::F>> = Vec::with_capacity(PREALLOC_INSTRUCTIONS);
        for (ir_instr, trace) in operations {
            enum Outcome<F> {
                Push(F),
                Enter(String),
                Exit,
            }
            let mut outcomes: Vec<Outcome<Instruction<C::F>>> = Vec::new();
            match ir_instr {
                DslIr::Parallel(par_blocks) => {
                    assert_disjoint_written_ranges(
                        &par_blocks.iter().map(|b| b.addrs_written.clone()).collect::<Vec<_>>(),
                    );
                    if !current_basic.is_empty() {
                        seq_blocks.push(SeqBlock::Basic(BasicBlock {
                            instrs: std::mem::take(&mut current_basic),
                        }));
                    }
                    let sub_progs: Vec<zkm_recursion_core::runtime::RawProgram<Instruction<C::F>>> =
                        par_blocks
                            .into_iter()
                            .map(|b| {
                                let blocks = self.compile_block(
                                    b.ops,
                                    debug_mode,
                                    traces,
                                    span_builder.as_deref_mut(),
                                );
                                zkm_recursion_core::runtime::RawProgram { seq_blocks: blocks }
                            })
                            .collect();
                    seq_blocks.push(SeqBlock::Parallel(sub_progs));
                }
                other => {
                    let trace_clone = trace.clone();
                    self.compile_one(other, |item| match item {
                        Ok(instr) => outcomes.push(Outcome::Push(instr)),
                        Err(CompileOneErr::CycleTrackerEnter(name)) => {
                            outcomes.push(Outcome::Enter(name))
                        }
                        Err(CompileOneErr::CycleTrackerExit) => outcomes.push(Outcome::Exit),
                        Err(CompileOneErr::Unsupported(instr)) => {
                            panic!("unsupported instruction: {instr:?}\nbacktrace: {trace_clone:?}")
                        }
                    });
                    for outcome in outcomes {
                        match outcome {
                            Outcome::Push(instr) => {
                                if debug_mode {
                                    println!("instr: {instr:?}");
                                    #[cfg(feature = "debug")]
                                    traces.push(trace.clone());
                                }
                                if let Some(sb) = span_builder.as_deref_mut() {
                                    sb.item(instr_name(&instr));
                                }
                                current_basic.push(instr);
                            }
                            Outcome::Enter(name) => {
                                if let Some(sb) = span_builder.as_deref_mut() {
                                    sb.enter(name);
                                }
                            }
                            Outcome::Exit => {
                                if let Some(sb) = span_builder.as_deref_mut() {
                                    sb.exit().unwrap();
                                }
                            }
                        }
                    }
                }
            }
        }
        if !current_basic.is_empty() {
            seq_blocks.push(SeqBlock::Basic(BasicBlock { instrs: current_basic }));
        }
        seq_blocks
    }
}

/// Used for cycle tracking.
const fn instr_name<F>(instr: &Instruction<F>) -> &'static str {
    match instr {
        Instruction::BaseAlu(_) => "BaseAlu",
        Instruction::ExtAlu(_) => "ExtAlu",
        Instruction::Mem(_) => "Mem",
        Instruction::Poseidon2(_) => "Poseidon2",
        Instruction::Select(_) => "Select",
        Instruction::HintBits(_) => "HintBits",
        Instruction::Print(_) => "Print",
        Instruction::HintExt2Felts(_) => "HintExt2Felts",
        Instruction::Ext2Felts(_) => "Ext2Felts",
        Instruction::Hint(_) => "Hint",
        Instruction::PrefixSumChecks(_) => "PrefixSumChecks",
        Instruction::CommitPublicValues(_) => "CommitPublicValues",
    }
}

#[derive(Debug, Clone)]
#[allow(clippy::large_enum_variant)]
pub enum CompileOneErr<C: Config> {
    Unsupported(DslIr<C>),
    CycleTrackerEnter(String),
    CycleTrackerExit,
}

/// Immediate (i.e. constant) field element.
///
/// Required to distinguish a base and extension field element at the type level,
/// since the IR's instructions do not provide this information.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Imm<F, EF> {
    /// Element of the base field `F`.
    F(F),
    /// Element of the extension field `EF`.
    EF(EF),
}

impl<F, EF> Imm<F, EF>
where
    F: Field + Copy,
    EF: ExtensionField<F>,
{
    // Get a `Block` of memory representing this immediate.
    pub fn as_block(&self) -> Block<F> {
        match self {
            Imm::F(f) => Block::from(*f),
            Imm::EF(ef) => ef.as_basis_coefficients_slice().into(),
        }
    }
}

/// Utility functions for various register types.
trait Reg<C: Config> {
    /// Mark the register as to be read from, returning the "physical" address.
    fn read(&self, compiler: &mut AsmCompiler<C>) -> Address<C::F>;

    /// Get the "physical" address of the register, assigning a new address if necessary.
    fn read_ghost(&self, compiler: &mut AsmCompiler<C>) -> Address<C::F>;

    /// Mark the register as to be written to, returning the "physical" address.
    fn write(&self, compiler: &mut AsmCompiler<C>) -> Address<C::F>;
}

macro_rules! impl_reg_borrowed {
    ($a:ty) => {
        impl<C, T> Reg<C> for $a
        where
            C: Config,
            T: Reg<C> + ?Sized,
        {
            fn read(&self, compiler: &mut AsmCompiler<C>) -> Address<C::F> {
                (**self).read(compiler)
            }

            fn read_ghost(&self, compiler: &mut AsmCompiler<C>) -> Address<C::F> {
                (**self).read_ghost(compiler)
            }

            fn write(&self, compiler: &mut AsmCompiler<C>) -> Address<C::F> {
                (**self).write(compiler)
            }
        }
    };
}

// Allow for more flexibility in arguments.
impl_reg_borrowed!(&T);
impl_reg_borrowed!(&mut T);
impl_reg_borrowed!(Box<T>);

macro_rules! impl_reg_vaddr {
    ($a:ty) => {
        impl<C: Config<F: PrimeField64>> Reg<C> for $a {
            fn read(&self, compiler: &mut AsmCompiler<C>) -> Address<C::F> {
                compiler.read_vaddr(self.idx as usize)
            }
            fn read_ghost(&self, compiler: &mut AsmCompiler<C>) -> Address<C::F> {
                compiler.read_ghost_vaddr(self.idx as usize)
            }
            fn write(&self, compiler: &mut AsmCompiler<C>) -> Address<C::F> {
                compiler.write_fp(self.idx as usize)
            }
        }
    };
}

// These three types wrap a `u32` but they don't share a trait.
impl_reg_vaddr!(Var<C::F>);
impl_reg_vaddr!(Felt<C::F>);
impl_reg_vaddr!(Ext<C::F, C::EF>);

impl<C: Config<F: PrimeField64>> Reg<C> for Imm<C::F, C::EF> {
    fn read(&self, compiler: &mut AsmCompiler<C>) -> Address<C::F> {
        compiler.read_const(*self)
    }

    fn read_ghost(&self, compiler: &mut AsmCompiler<C>) -> Address<C::F> {
        compiler.read_ghost_const(*self)
    }

    fn write(&self, _compiler: &mut AsmCompiler<C>) -> Address<C::F> {
        panic!("cannot write to immediate in register: {self:?}")
    }
}

impl<C: Config<F: PrimeField64>> Reg<C> for Address<C::F> {
    fn read(&self, compiler: &mut AsmCompiler<C>) -> Address<C::F> {
        compiler.read_addr(*self);
        *self
    }

    fn read_ghost(&self, compiler: &mut AsmCompiler<C>) -> Address<C::F> {
        compiler.read_ghost_addr(*self);
        *self
    }

    fn write(&self, compiler: &mut AsmCompiler<C>) -> Address<C::F> {
        compiler.write_addr(*self);
        *self
    }
}

#[cfg(test)]
mod tests {

    /// The runtime writes parallel children concurrently through shared
    /// references, so overlapping written-address ranges are a data race. These
    /// pin the predicate that decides it.
    mod parallel_written_ranges {
        use crate::circuit::compiler::assert_disjoint_written_ranges;

        #[test]
        fn disjoint_ranges_are_accepted() {
            assert_disjoint_written_ranges(&[0..10, 10..20, 20..30]);
        }

        #[test]
        fn touching_ranges_are_disjoint() {
            assert_disjoint_written_ranges(&[0..10, 10..11]);
        }

        #[test]
        fn empty_ranges_never_conflict() {
            assert_disjoint_written_ranges(&[5..5, 5..5, 0..5]);
        }

        #[test]
        fn order_of_the_blocks_does_not_matter() {
            assert_disjoint_written_ranges(&[20..30, 0..10, 10..20]);
        }

        #[test]
        #[should_panic(expected = "write overlapping addresses")]
        fn a_shared_address_is_rejected() {
            assert_disjoint_written_ranges(&[0..10, 9..20]);
        }

        #[test]
        #[should_panic(expected = "write overlapping addresses")]
        fn a_contained_range_is_rejected() {
            assert_disjoint_written_ranges(&[0..100, 40..50]);
        }

        #[test]
        #[should_panic(expected = "write overlapping addresses")]
        fn an_overlap_between_non_adjacent_blocks_is_still_found() {
            assert_disjoint_written_ranges(&[0..10, 30..40, 5..8]);
        }
    }
    use std::{collections::VecDeque, io::BufRead, iter::zip, sync::Arc};

    use p3_field::{BasedVectorSpace, Field, PrimeCharacteristicRing, PrimeField32};
    use p3_koala_bear::Poseidon2InternalLayerKoalaBear;
    use p3_symmetric::{CryptographicHasher, Permutation};
    use rand::{rngs::StdRng, Rng, SeedableRng};

    /// Generate random field elements using rand 0.8 compatible approach.
    fn rand_felt_iter(seed: u64) -> impl Iterator<Item = F> {
        let mut rng = StdRng::seed_from_u64(seed);
        std::iter::from_fn(move || Some(F::from_u64(rng.gen::<u64>())))
    }

    /// Generate random ext coefficient arrays using rand 0.8 compatible approach.
    fn rand_felt4_iter(seed: u64) -> impl Iterator<Item = [F; D]> {
        let mut rng = StdRng::seed_from_u64(seed);
        std::iter::from_fn(move || Some(core::array::from_fn(|_| F::from_u64(rng.gen::<u64>()))))
    }

    /// Generate random [F; 16] arrays using rand 0.8 compatible approach.
    fn rand_felt16_iter(seed: u64) -> impl Iterator<Item = [F; 16]> {
        let mut rng = StdRng::seed_from_u64(seed);
        std::iter::from_fn(move || Some(core::array::from_fn(|_| F::from_u64(rng.gen::<u64>()))))
    }

    use zkm_core_machine::utils::setup_logger;
    use zkm_pcs::test_harness::run_test_machine;
    use zkm_pcs::{
        inner_perm, koala_bear_poseidon2::KoalaBearPoseidon2, InnerHash, StarkGenericConfig,
    };
    use zkm_recursion_core::{machine::RecursionAir, RecursionProgram, Runtime};

    use crate::circuit::{AsmBuilder, AsmConfig, CircuitV2Builder};

    use super::*;

    type SC = KoalaBearPoseidon2;
    type F = <SC as StarkGenericConfig>::Val;
    type EF = <SC as StarkGenericConfig>::Challenge;
    fn test_operations(operations: TracedVec<DslIr<AsmConfig<F, EF>>>) {
        test_operations_with_runner(operations, |program| {
            let mut runtime = Runtime::<F, EF, Poseidon2InternalLayerKoalaBear<16>>::new(
                program,
                KoalaBearPoseidon2::new().perm,
            );
            runtime.run().unwrap();
            runtime.record
        });
    }

    fn test_operations_with_runner(
        operations: TracedVec<DslIr<AsmConfig<F, EF>>>,
        run: impl FnOnce(Arc<RecursionProgram<F>>) -> ExecutionRecord<F>,
    ) {
        let mut compiler = super::AsmCompiler::<AsmConfig<F, EF>>::default();
        let program = Arc::new(compiler.compile(operations));
        let record = run(program.clone());

        let machine = RecursionAir::<_, 3>::compress_machine(KoalaBearPoseidon2::default());
        let (pk, vk) = machine.setup(&program);
        let result = run_test_machine(vec![record.clone()], machine, pk, vk);
        if let Err(e) = result {
            panic!("Verification failed: {e:?}");
        }
    }

    #[test]
    fn test_poseidon2() {
        setup_logger();

        let mut builder = AsmBuilder::<F, EF>::default();
        let mut rng = rand_felt16_iter(0xCAFEDA7E);
        for _ in 0..1 {
            let input_1: [F; WIDTH] = rng.next().unwrap();
            let output_1 = inner_perm().permute(input_1);

            let input_1_felts = input_1.map(|x| builder.eval(x));
            let output_1_felts = builder.poseidon2_permute_v2(input_1_felts);
            let expected: [Felt<_>; WIDTH] = output_1.map(|x| builder.eval(x));
            for (lhs, rhs) in output_1_felts.into_iter().zip(expected) {
                builder.assert_felt_eq(lhs, rhs);
            }
        }

        test_operations(builder.into_operations());
    }

    #[test]
    fn test_poseidon2_hash() {
        let perm = inner_perm();
        let hasher = InnerHash::new(perm.clone());

        let input: [F; 26] = [
            F::from_u32(0),
            F::from_u32(1),
            F::from_u32(2),
            F::from_u32(2),
            F::from_u32(2),
            F::from_u32(2),
            F::from_u32(2),
            F::from_u32(2),
            F::from_u32(2),
            F::from_u32(2),
            F::from_u32(2),
            F::from_u32(2),
            F::from_u32(2),
            F::from_u32(2),
            F::from_u32(2),
            F::from_u32(3),
            F::from_u32(3),
            F::from_u32(3),
            F::from_u32(3),
            F::from_u32(3),
            F::from_u32(3),
            F::from_u32(3),
            F::from_u32(3),
            F::from_u32(3),
            F::from_u32(3),
            F::from_u32(3),
        ];
        let expected = hasher.hash_iter(input);
        println!("{expected:?}");

        let mut builder = AsmBuilder::<F, EF>::default();
        let input_felts: [Felt<_>; 26] = input.map(|x| builder.eval(x));
        let result = builder.poseidon2_hash_v2(&input_felts);

        for (actual_f, expected_f) in zip(result, expected) {
            builder.assert_felt_eq(actual_f, expected_f);
        }
    }

    #[test]
    fn test_hint_bit_decomposition() {
        setup_logger();

        let mut builder = AsmBuilder::<F, EF>::default();
        let mut rng = rand_felt_iter(0xC0FFEE7AB1E);
        for _ in 0..100 {
            let input_f = rng.next().unwrap();
            let input = input_f.as_canonical_u32();
            let output = (0..NUM_BITS).map(|i| (input >> i) & 1).collect::<Vec<_>>();

            let input_felt = builder.eval(input_f);
            let output_felts = builder.num2bits_v2_f(input_felt, NUM_BITS);
            let expected: Vec<Felt<_>> =
                output.into_iter().map(|x| builder.eval(F::from_u32(x))).collect();
            for (lhs, rhs) in output_felts.into_iter().zip(expected) {
                builder.assert_felt_eq(lhs, rhs);
            }
        }
        test_operations(builder.into_operations());
    }

    #[test]
    fn test_print_and_cycle_tracker() {
        const ITERS: usize = 5;

        setup_logger();

        let mut builder = AsmBuilder::<F, EF>::default();

        let input_fs = rand_felt_iter(0xC0FFEE7AB1E).take(ITERS).collect::<Vec<_>>();

        let input_efs = rand_felt4_iter(0x7EA7AB1E).take(ITERS).collect::<Vec<_>>();

        let mut buf = VecDeque::<u8>::new();

        builder.cycle_tracker_v2_enter("printing felts".to_string());
        for (i, &input_f) in input_fs.iter().enumerate() {
            builder.cycle_tracker_v2_enter(format!("printing felt {i}"));
            let input_felt = builder.eval(input_f);
            builder.print_f(input_felt);
            builder.cycle_tracker_v2_exit();
        }
        builder.cycle_tracker_v2_exit();

        builder.cycle_tracker_v2_enter("printing exts".to_string());
        for (i, input_block) in input_efs.iter().enumerate() {
            builder.cycle_tracker_v2_enter(format!("printing ext {i}"));
            let input_ext =
                builder.eval(EF::from_basis_coefficients_slice(input_block).unwrap().cons());
            builder.print_e(input_ext);
            builder.cycle_tracker_v2_exit();
        }
        builder.cycle_tracker_v2_exit();

        test_operations_with_runner(builder.into_operations(), |program| {
            let mut runtime = Runtime::<F, EF, Poseidon2InternalLayerKoalaBear<16>>::new(
                program,
                KoalaBearPoseidon2::new().perm,
            );
            runtime.debug_stdout = Box::new(&mut buf);
            runtime.run().unwrap();
            runtime.record
        });

        let input_str_fs = input_fs.into_iter().map(|elt| format!("{elt}"));
        let input_str_efs = input_efs.into_iter().map(|elt| format!("{elt:?}"));
        let input_strs = input_str_fs.chain(input_str_efs);

        for (input_str, line) in zip(input_strs, buf.lines()) {
            let line = line.unwrap();
            assert!(line.contains(&input_str));
        }
    }

    #[test]
    fn test_ext2felts() {
        setup_logger();

        let mut builder = AsmBuilder::<F, EF>::default();
        let mut ext_iter = rand_felt4_iter(0x3264);
        let mut random_ext =
            move || EF::from_basis_coefficients_slice(&ext_iter.next().unwrap()).unwrap();
        for _ in 0..100 {
            let input = random_ext();
            let output: &[F] = input.as_basis_coefficients_slice();

            let input_ext = builder.eval(input.cons());
            let output_felts = builder.ext2felt_v2(input_ext);
            let expected: Vec<Felt<_>> = output.iter().map(|&x| builder.eval(x)).collect();
            for (lhs, rhs) in output_felts.into_iter().zip(expected) {
                builder.assert_felt_eq(lhs, rhs);
            }
        }
        test_operations(builder.into_operations());
    }

    /// A hinted felt that only extension arithmetic reads is reported; one
    /// that a base-field instruction reads as well is not, and neither is one
    /// that nothing reads or a hinted extension element.
    #[test]
    fn a_hinted_felt_read_only_as_a_block_is_reported() {
        let blocks_only = |base_read: bool| {
            let mut builder = AsmBuilder::<F, EF>::default();
            let _unread = builder.hint_felt_v2();
            let felt = builder.hint_felt_v2();
            let ext = builder.hint_ext_v2();
            let product: Ext<_, _> = builder.eval(ext * felt);
            builder.assert_ext_ne(product, ext);
            if base_read {
                let _: Felt<_> = builder.eval(felt + felt);
            }
            let program = super::AsmCompiler::<AsmConfig<F, EF>>::default()
                .compile(builder.into_operations());
            (program.hinted_felts.clone(), program.hinted_felts_read_as_blocks_only())
        };
        let (hinted, reported) = blocks_only(false);
        assert_eq!(hinted.len(), 2);
        assert_eq!(reported, hinted[1..]);
        assert!(blocks_only(true).1.is_empty());
    }

    /// The shrink and wrap programs decompose an extension element with a
    /// hint and a monomial reconstruction. The program below reads the first
    /// limb only, as the height derivations of the shard verifier do, and
    /// compares it with a second hinted felt.
    ///
    /// The honest decomposition verifies. A decomposition whose first limb is
    /// off by one and whose second limb is the extension element that makes
    /// the reconstruction hold again is not a decomposition over the base
    /// field, and it does not verify: every limb is read as a single felt.
    #[test]
    fn a_shrink_ext2felt_limb_outside_the_base_field_is_rejected() {
        use zkm_recursion_core::{air::Block, RawProgram};

        let mut builder = crate::ir::Builder::<AsmConfig<F, EF>>::new(
            zkm_primitives::types::RecursionProgramType::Shrink,
        );
        let ext = builder.hint_ext_v2();
        let first = builder.hint_felt_v2();
        let felts = builder.ext2felt_v2(ext);
        builder.assert_felt_eq(felts[0], first);
        let mut compiler = super::AsmCompiler::<AsmConfig<F, EF>>::default();
        let program = Arc::new(compiler.compile(builder.into_operations()));

        // The same instructions with the decomposition taken from the witness
        // stream: it writes the same addresses in the same order, so the
        // record it leaves is a record of `program` with limbs of our choice.
        let free_limbs = Arc::new(RecursionProgram::new(
            RawProgram::from_linear(
                program
                    .iter_instructions()
                    .map(|instruction| match instruction {
                        Instruction::HintExt2Felts(instr) => Instruction::Hint(HintInstr {
                            output_addrs_mults: instr.output_addrs_mults.to_vec(),
                        }),
                        other => other.clone(),
                    })
                    .collect(),
            ),
            program.total_memory,
            Vec::new(),
            None,
        ));

        let verifies = |first: F, limbs: [EF; D]| -> bool {
            let mut runtime = Runtime::<F, EF, Poseidon2InternalLayerKoalaBear<16>>::new(
                free_limbs.clone(),
                KoalaBearPoseidon2::new().perm,
            );
            runtime.witness_stream = [ext_value(), EF::from(first)]
                .into_iter()
                .chain(limbs)
                .map(|x| Block::from(x.as_basis_coefficients_slice()))
                .collect();
            runtime.run().unwrap();
            let mut record = runtime.record;
            record.program = program.clone();

            let machine = RecursionAir::<_, 3>::compress_machine(KoalaBearPoseidon2::default());
            let (pk, vk) = machine.setup(&program);
            let result = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
                run_test_machine(vec![record], machine, pk, vk)
            }));
            matches!(result, Ok(Ok(_)))
        };
        fn ext_value() -> EF {
            EF::from_basis_coefficients_slice(&rand_felt4_iter(0x1DB5).next().unwrap()).unwrap()
        }

        let value = ext_value();
        let coefficients: [F; D] = value.as_basis_coefficients_slice().try_into().unwrap();
        assert!(verifies(coefficients[0], coefficients.map(EF::from)));

        // first limb + 1, and the second limb absorbs the difference:
        // (c_0 + 1) + X * (c_1 - 1/X) + ... = value.
        let basis = |i: usize| <EF as BasedVectorSpace<F>>::ith_basis_element(i).unwrap();
        let mut limbs = coefficients.map(EF::from);
        limbs[0] += EF::ONE;
        limbs[1] -= basis(1).inverse();
        assert_eq!(
            (0..D).map(|i| basis(i) * limbs[i]).sum::<EF>(),
            value,
            "the changed limbs still reconstruct the element"
        );
        assert!(
            !verifies(coefficients[0] + F::ONE, limbs),
            "a limb outside the base field was accepted"
        );
    }

    macro_rules! test_assert_fixture {
        ($assert_felt:ident, $assert_ext:ident, $should_offset:literal) => {{
            use std::convert::identity;
            let mut builder = AsmBuilder::<F, EF>::default();
            // Test with F (felt)
            {
                let mut elts = rand_felt_iter(0xDEADBEEF);
                for _ in 0..100 {
                    let a: F = elts.next().unwrap();
                    let b: F = elts.next().unwrap();
                    let c = a + b;
                    let ar: Felt<_> = builder.eval(identity(a));
                    let br: Felt<_> = builder.eval(identity(b));
                    let cr: Felt<_> = builder.eval(ar + br);
                    let cm =
                        if $should_offset { c + elts.find(|x| !x.is_zero()).unwrap() } else { c };
                    builder.$assert_felt(cr, identity(cm));
                }
            }
            // Test with EF (ext)
            {
                let mut ext_iter = rand_felt4_iter(0xABADCAFE);
                let mut elts = std::iter::from_fn(move || {
                    Some(EF::from_basis_coefficients_slice(&ext_iter.next().unwrap()).unwrap())
                });
                for _ in 0..100 {
                    let a: EF = elts.next().unwrap();
                    let b: EF = elts.next().unwrap();
                    let c = a + b;
                    let ar: Ext<_, _> = builder.eval(EF::cons(a));
                    let br: Ext<_, _> = builder.eval(EF::cons(b));
                    let cr: Ext<_, _> = builder.eval(ar + br);
                    let cm =
                        if $should_offset { c + elts.find(|x| !x.is_zero()).unwrap() } else { c };
                    builder.$assert_ext(cr, EF::cons(cm));
                }
            }
            test_operations(builder.into_operations());
        }};
    }

    #[test]
    fn test_assert_eq_noop() {
        test_assert_fixture!(assert_felt_eq, assert_ext_eq, false);
    }

    #[test]
    #[should_panic]
    fn test_assert_eq_panics() {
        test_assert_fixture!(assert_felt_eq, assert_ext_eq, true);
    }

    #[test]
    fn test_assert_ne_noop() {
        test_assert_fixture!(assert_felt_ne, assert_ext_ne, true);
    }

    #[test]
    #[should_panic]
    fn test_assert_ne_panics() {
        test_assert_fixture!(assert_felt_ne, assert_ext_ne, false);
    }
}
