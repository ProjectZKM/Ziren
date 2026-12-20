use std::ops::{Add, AddAssign};

use p3_field::{extension::QuinticTrinomialExtendable, PrimeField32};
use zkm_pcs::{
    air::{MachineAir, PicusInfo},
    shape::OrderedShape,
    stacked_shapes::types::consts::RECURSION_MAX_LOG_ROW_COUNT,
    Chip, StarkGenericConfig, StarkMachine, PROOF_MAX_NUM_PVS,
};

use crate::{
    chips::{
        alu_base::{BaseAluChip, NUM_BASE_ALU_ENTRIES_PER_ROW},
        alu_ext::{ExtAluChip, NUM_EXT_ALU_ENTRIES_PER_ROW},
        blake3::Blake3CompressChip,
        byte::{ByteChip, NUM_BYTE_ROWS},
        ext2felt::Ext2FeltChip,
        felt_limbs::FeltLimbsChip,
        mem::{
            constant::NUM_CONST_MEM_ENTRIES_PER_ROW, variable::NUM_VAR_MEM_ENTRIES_PER_ROW,
            MemoryConstChip, MemoryVarChip,
        },
        poseidon2_wide::Poseidon2WideChip,
        prefix_sum_checks::PrefixSumChecksChip,
        public_values::{PublicValuesChip, PUB_VALUES_LOG_HEIGHT},
        select::SelectChip,
    },
    instruction::{HintBitsInstr, HintInstr},
    shape::RecursionShape,
    Instruction, RecursionProgram,
};

#[derive(zkm_derive::MachineAir)]
#[zkm_core_path = "zkm_core_machine"]
#[execution_record_path = "crate::ExecutionRecord<F>"]
#[program_path = "crate::RecursionProgram<F>"]
#[builder_path = "crate::builder::ZKMRecursionAirBuilder<F = F>"]
#[error_path = "crate::RecursionChipError"]
#[eval_trait_bound = "AB::Var: 'static"]
pub enum RecursionAir<F: PrimeField32 + QuinticTrinomialExtendable, const DEGREE: usize> {
    MemoryConst(MemoryConstChip<F>),
    MemoryVar(MemoryVarChip<F>),
    BaseAlu(BaseAluChip),
    ExtAlu(ExtAluChip),
    Poseidon2Wide(Poseidon2WideChip<DEGREE>),
    Blake3Compress(Blake3CompressChip),
    FeltLimbs(FeltLimbsChip),
    Byte(ByteChip),
    Select(SelectChip),
    Ext2Felt(Ext2FeltChip<F>),
    PrefixSumChecks(PrefixSumChecksChip),
    PublicValues(PublicValuesChip),
}

// Serialized as part of `RecursionProgram`, which now carries the analyzed
// program and the counts derived with it rather than re-deriving both.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct RecursionAirEventCount {
    pub mem_const_events: usize,
    pub mem_var_events: usize,
    pub base_alu_events: usize,
    pub ext_alu_events: usize,
    pub poseidon2_wide_events: usize,
    /// One per `Blake3Compress` instruction.
    pub blake3_compress_events: usize,
    /// One per `FeltLimbs` instruction.
    pub felt_limbs_events: usize,
    pub fri_fold_events: usize,
    pub batch_fri_events: usize,
    pub select_events: usize,
    pub exp_reverse_bits_len_events: usize,
    /// One per `Ext2Felts` instruction (the constrained decomposition chip).
    pub ext2felt_events: usize,
    /// One per bit of every `PrefixSumChecks` instruction (one chip row each).
    pub prefix_sum_checks_events: usize,
    /// Counter for commit_pv_hash events (CommitPublicValues match arm
    /// in `Runtime::run`). Populated by
    /// `AddAssign<&Instruction>` so `UnsafeRecord::new` can pre-size
    /// the vec once the runtime walker swaps to offset-based writes.
    pub commit_pv_hash_events: usize,
}

impl<F: PrimeField32 + QuinticTrinomialExtendable, const DEGREE: usize> RecursionAir<F, DEGREE> {
    /// A machine with dynamic chip sizes that includes the wide variant of the
    /// Poseidon2 chip.
    pub fn compress_machine<SC: StarkGenericConfig<Val = F>>(config: SC) -> StarkMachine<SC, Self> {
        let chips = [
            RecursionAir::MemoryConst(MemoryConstChip::default()),
            RecursionAir::MemoryVar(MemoryVarChip::default()),
            RecursionAir::BaseAlu(BaseAluChip),
            RecursionAir::ExtAlu(ExtAluChip),
            RecursionAir::Poseidon2Wide(Poseidon2WideChip::<DEGREE>),
            RecursionAir::Blake3Compress(Blake3CompressChip),
            RecursionAir::FeltLimbs(FeltLimbsChip),
            RecursionAir::Byte(ByteChip),
            RecursionAir::Select(SelectChip),
            RecursionAir::Ext2Felt(Ext2FeltChip::default()),
            RecursionAir::PrefixSumChecks(PrefixSumChecksChip),
            RecursionAir::PublicValues(PublicValuesChip),
        ]
        .into_iter()
        .filter(|chip| {
            SC::BLAKE3_RECURSION
                || !matches!(chip, Self::Blake3Compress(_) | Self::FeltLimbs(_) | Self::Byte(_))
        })
        .map(Chip::new)
        .collect::<Vec<_>>();
        StarkMachine::new(config, chips, PROOF_MAX_NUM_PVS)
            .with_recursion_pins(
                zkm_pcs::jagged::RecursionPins::classes_for::<SC>().last().copied(),
            )
            .with_max_log_row_count(RECURSION_MAX_LOG_ROW_COUNT)
    }

    pub fn shrink_machine<SC: StarkGenericConfig<Val = F>>(config: SC) -> StarkMachine<SC, Self> {
        let chips = [
            RecursionAir::MemoryConst(MemoryConstChip::default()),
            RecursionAir::MemoryVar(MemoryVarChip::default()),
            RecursionAir::BaseAlu(BaseAluChip),
            RecursionAir::ExtAlu(ExtAluChip),
            RecursionAir::Poseidon2Wide(Poseidon2WideChip::<DEGREE>),
            RecursionAir::Select(SelectChip),
            RecursionAir::PublicValues(PublicValuesChip),
        ]
        .map(Chip::new)
        .into_iter()
        .collect::<Vec<_>>();
        StarkMachine::new(config, chips, PROOF_MAX_NUM_PVS)
            .with_max_log_row_count(RECURSION_MAX_LOG_ROW_COUNT)
    }

    /// Compact degree-`DEGREE` shrink machine extended with the BLAKE3 recursion chips
    /// (`Blake3Compress`, `FeltLimbs`, `Byte`), used by the Poseidon2 → BLAKE3 bridge shrink
    /// so it verifies a Poseidon2 child proof and commits a pure-BLAKE3 statement digest
    /// without `CompressAir`'s wide degree-3 tables or oversized recursion area pins.
    pub fn blake3_shrink_machine<SC: StarkGenericConfig<Val = F>>(
        config: SC,
    ) -> StarkMachine<SC, Self> {
        let chips = [
            RecursionAir::MemoryConst(MemoryConstChip::default()),
            RecursionAir::MemoryVar(MemoryVarChip::default()),
            RecursionAir::BaseAlu(BaseAluChip),
            RecursionAir::ExtAlu(ExtAluChip),
            RecursionAir::Poseidon2Wide(Poseidon2WideChip::<DEGREE>),
            RecursionAir::Blake3Compress(Blake3CompressChip),
            RecursionAir::FeltLimbs(FeltLimbsChip),
            RecursionAir::Byte(ByteChip),
            RecursionAir::Select(SelectChip),
            RecursionAir::PublicValues(PublicValuesChip),
        ]
        .map(Chip::new)
        .into_iter()
        .collect::<Vec<_>>();
        StarkMachine::new(config, chips, PROOF_MAX_NUM_PVS)
            .with_max_log_row_count(RECURSION_MAX_LOG_ROW_COUNT)
    }

    /// A machine with dynamic chip sizes that includes the skinny variant of the Poseidon2 chip.
    ///
    /// This machine assumes that the `shrink` stage has a fixed shape, so there is no need to
    /// fix the trace sizes.  It keeps the core row cube: the outer circuit verifies its proof,
    /// and that circuit's constraints are a function of this machine's cube alone.
    pub fn wrap_machine<SC: StarkGenericConfig<Val = F>>(config: SC) -> StarkMachine<SC, Self> {
        let chips = [
            RecursionAir::MemoryConst(MemoryConstChip::default()),
            RecursionAir::MemoryVar(MemoryVarChip::default()),
            RecursionAir::BaseAlu(BaseAluChip),
            RecursionAir::ExtAlu(ExtAluChip),
            RecursionAir::Poseidon2Wide(Poseidon2WideChip::<DEGREE>),
            RecursionAir::Select(SelectChip),
            RecursionAir::PublicValues(PublicValuesChip),
        ]
        .map(Chip::new)
        .into_iter()
        .collect::<Vec<_>>();
        StarkMachine::new(config, chips, PROOF_MAX_NUM_PVS)
    }

    pub fn shrink_shape() -> RecursionShape {
        let shape: std::collections::BTreeMap<String, usize> = [
            (Self::MemoryVar(MemoryVarChip::default()), 1 << 18),
            (Self::Select(SelectChip), 1 << 18),
            (Self::MemoryConst(MemoryConstChip::default()), 1 << 17),
            (Self::BaseAlu(BaseAluChip), 1 << 17),
            (Self::ExtAlu(ExtAluChip), 1 << 15),
            (Self::Poseidon2Wide(Poseidon2WideChip::<DEGREE>), 1 << 16),
            (Self::PublicValues(PublicValuesChip), 1 << PUB_VALUES_LOG_HEIGHT),
        ]
        .into_iter()
        .map(|(chip, rows)| (chip.name(), rows))
        .collect();
        RecursionShape { inner: shape, pins: None }
    }

    pub fn heights(program: &RecursionProgram<F>) -> Vec<(String, usize)> {
        let heights = program
            .iter_instructions()
            .fold(RecursionAirEventCount::default(), |heights, instruction| heights + instruction);

        [
            (
                Self::MemoryConst(MemoryConstChip::default()),
                heights.mem_const_events.div_ceil(NUM_CONST_MEM_ENTRIES_PER_ROW),
            ),
            (
                Self::MemoryVar(MemoryVarChip::default()),
                heights.mem_var_events.div_ceil(NUM_VAR_MEM_ENTRIES_PER_ROW),
            ),
            (
                Self::BaseAlu(BaseAluChip),
                heights.base_alu_events.div_ceil(NUM_BASE_ALU_ENTRIES_PER_ROW),
            ),
            (
                Self::ExtAlu(ExtAluChip),
                heights.ext_alu_events.div_ceil(NUM_EXT_ALU_ENTRIES_PER_ROW),
            ),
            (Self::Poseidon2Wide(Poseidon2WideChip::<DEGREE>), heights.poseidon2_wide_events),
            (Self::Blake3Compress(Blake3CompressChip), heights.blake3_compress_events),
            (Self::FeltLimbs(FeltLimbsChip), heights.felt_limbs_events),
            (Self::Byte(ByteChip), NUM_BYTE_ROWS),
            (Self::Select(SelectChip), heights.select_events),
            (Self::Ext2Felt(Ext2FeltChip::default()), heights.ext2felt_events),
            (Self::PrefixSumChecks(PrefixSumChecksChip), heights.prefix_sum_checks_events),
            (Self::PublicValues(PublicValuesChip), 1 << PUB_VALUES_LOG_HEIGHT),
        ]
        .into_iter()
        .filter(|(chip, _)| {
            heights.blake3_compress_events > 0
                || heights.felt_limbs_events > 0
                || !matches!(chip, Self::Blake3Compress(_) | Self::FeltLimbs(_) | Self::Byte(_))
        })
        .map(|(chip, height)| (chip.name(), height))
        .collect()
    }
}

impl<F> AddAssign<&Instruction<F>> for RecursionAirEventCount {
    #[inline]
    fn add_assign(&mut self, rhs: &Instruction<F>) {
        match rhs {
            Instruction::BaseAlu(_) => self.base_alu_events += 1,
            Instruction::ExtAlu(_) => self.ext_alu_events += 1,
            Instruction::Mem(_) => self.mem_const_events += 1,
            Instruction::Poseidon2(_) => self.poseidon2_wide_events += 1,
            Instruction::Blake3Compress(_) => self.blake3_compress_events += 1,
            Instruction::FeltLimbs(_) => self.felt_limbs_events += 1,
            Instruction::Select(_) => self.select_events += 1,
            Instruction::Hint(HintInstr { output_addrs_mults })
            | Instruction::HintBits(HintBitsInstr { output_addrs_mults, input_addr: _ }) => {
                self.mem_var_events += output_addrs_mults.len()
            }
            Instruction::HintExt2Felts(instr) => {
                self.mem_var_events += instr.output_addrs_mults.len()
            }
            Instruction::Ext2Felts(_) => self.ext2felt_events += 1,
            Instruction::PrefixSumChecks(instr) => {
                self.prefix_sum_checks_events += instr.addrs.x1.len()
            }
            Instruction::CommitPublicValues(_) => self.commit_pv_hash_events += 1,
            Instruction::Print(_) => {}
        }
    }
}

impl<F> Add<&Instruction<F>> for RecursionAirEventCount {
    type Output = Self;

    #[inline]
    fn add(mut self, rhs: &Instruction<F>) -> Self::Output {
        self += rhs;
        self
    }
}

impl From<RecursionShape> for OrderedShape {
    fn from(value: RecursionShape) -> Self {
        value.inner.into_iter().collect()
    }
}

/// Compile-time proof that every
/// `RecursionAir` chip implements
/// `Air<ShardConstraintFolder<'a, KoalaBear, InnerChallenge, InnerChallenge>>`.
///
/// The host-side `ShardConstraintFolder` (defined at
/// `zkm-pcs::shard_level::constraint_folder`) is
/// `AirBuilder + EmptyMessageBuilder`, which by way of the blanket impls
/// `AB: AirBuilder<F: Field> + MessageBuilder<AirLookup<...>> => BaseAirBuilder`
/// (in `zkm_pcs::air`),
/// `AB: BaseAirBuilder => RecursionAirBuilder` and
/// `AB: RecursionAirBuilder => ZKMRecursionAirBuilder` (in `crate::builder`)
/// automatically becomes a `ZKMRecursionAirBuilder` — so the existing
/// generic `impl<AB: ZKMRecursionAirBuilder> Air<AB> for ChipName` on
/// every recursion chip already covers it.  No new per-chip code is
/// required; these assertions just make the bound resolution explicit
/// and act as a regression guard if any chip's bounds tighten.
///
/// The in-circuit folder
/// (`zkm-recursion-circuit::constraint_folder`) lives in a
/// downstream crate, so its assertion lives in `zkm-recursion-circuit`
/// (see `crates/recursion/circuit/src/constraint_folder.rs`).
#[cfg(test)]
mod jagged_air_assertions {
    use super::*;
    use crate::chips::{
        alu_base::BaseAluChip,
        alu_ext::ExtAluChip,
        mem::{constant::MemoryChip as MemoryConstChip, variable::MemoryChip as MemoryVarChip},
        poseidon2_wide::Poseidon2WideChip,
        public_values::PublicValuesChip,
        select::SelectChip,
    };
    use p3_air::Air;
    use p3_koala_bear::KoalaBear;
    use zkm_pcs::{shard_level::constraint_folder::ShardConstraintFolder, InnerChallenge};

    /// Compile-time bound: `T: for<'a> Air<ShardConstraintFolder<'a, KoalaBear, InnerChallenge, InnerChallenge>>`.
    fn assert_jagged_air<T>()
    where
        T: for<'a> Air<ShardConstraintFolder<'a, KoalaBear, InnerChallenge, InnerChallenge>>,
    {
    }

    /// Const used purely to force monomorphisation of every chip's
    /// `Air<ShardConstraintFolder>` bound at compile time.  Never called --
    /// the body is type-checked, which is the whole point, so it needs
    /// `allow(dead_code)` to keep the helper it references alive.
    /// Covers the 7 production chips plus the `RecursionAir` enum.
    #[allow(dead_code)]
    const _ASSERT_ALL_CHIPS: fn() = || {
        // 1. MemoryConst
        assert_jagged_air::<MemoryConstChip<KoalaBear>>();
        // 2. MemoryVar
        assert_jagged_air::<MemoryVarChip<KoalaBear>>();
        // 3. BaseAlu
        assert_jagged_air::<BaseAluChip>();
        // 4. ExtAlu
        assert_jagged_air::<ExtAluChip>();
        // 5. Poseidon2Wide (DEGREE=9, the production const)
        assert_jagged_air::<Poseidon2WideChip<9>>();
        // 6. Select
        assert_jagged_air::<SelectChip>();
        // 7. PublicValues
        assert_jagged_air::<PublicValuesChip>();

        // Enum-level: the `#[derive(MachineAir)]` macro emits a generic
        // `impl<AB: ZKMRecursionAirBuilder<F = F>, AB::Var: 'static>
        // Air<AB> for RecursionAir<F, DEGREE>`.

        // For `AB = ShardConstraintFolder<'a, KoalaBear, InnerChallenge>`,
        // `AB::F = KoalaBear` matches `F = KoalaBear` and `AB::Var =
        // InnerChallenge: 'static`, so the bound resolves.
        assert_jagged_air::<RecursionAir<KoalaBear, 9>>();
    };
}

#[cfg(test)]
pub mod tests {

    use std::{iter::once, sync::Arc};

    use crate::machine::RecursionAir;
    use p3_field::{
        extension::{HasFrobenius, QuinticTrinomialExtensionField},
        BasedVectorSpace, Field, PrimeCharacteristicRing,
    };
    use p3_koala_bear::Poseidon2InternalLayerKoalaBear;
    use rand::prelude::*;
    use zkm_pcs::test_harness::run_test_machine;
    use zkm_pcs::{koala_bear_poseidon2::KoalaBearPoseidon2, StarkGenericConfig};

    use crate::{
        runtime::{
            instruction as instr, BaseAluOpcode, ExtAluOpcode, Instruction, RecursionProgram,
            Runtime,
        },
        MemAccessKind, D,
    };

    type SC = KoalaBearPoseidon2;
    type F = <SC as StarkGenericConfig>::Val;
    type EF = <SC as StarkGenericConfig>::Challenge;
    type A = RecursionAir<F, 3>;

    /// Runs the given program on machines that use the wide and skinny Poseidon2 chips.
    pub fn run_recursion_test_machines(mut program: RecursionProgram<F>) {
        if program.total_memory == 0 {
            program.total_memory = program.computed_total_memory();
        }
        let program = Arc::new(program);
        let mut runtime = Runtime::<F, EF, Poseidon2InternalLayerKoalaBear<16>>::new(
            program.clone(),
            SC::new().perm,
        );
        runtime.run().unwrap();

        let machine = A::compress_machine(KoalaBearPoseidon2::default());
        let (pk, vk) = machine.setup(&program);
        let result = run_test_machine(vec![runtime.record], machine, pk, vk);
        if let Err(e) = result {
            panic!("Verification failed: {e:?}");
        }
    }

    fn test_instructions(instructions: Vec<Instruction<F>>) {
        let program = RecursionProgram::new(
            crate::RawProgram::from_linear(instructions),
            0,
            Vec::new(),
            None,
        );
        run_recursion_test_machines(program);
    }

    #[test]
    pub fn fibonacci() {
        let n = 10;

        let instructions = once(instr::mem(MemAccessKind::Write, 1, 0, 0))
            .chain(once(instr::mem(MemAccessKind::Write, 2, 1, 1)))
            .chain((2..=n).map(|i| instr::base_alu(BaseAluOpcode::AddF, 2, i, i - 2, i - 1)))
            .chain(once(instr::mem(MemAccessKind::Read, 1, n - 1, 34)))
            .chain(once(instr::mem(MemAccessKind::Read, 2, n, 55)))
            .collect::<Vec<_>>();

        test_instructions(instructions);
    }

    /// The fibonacci program on the shrink machine with `BaseAlu` and
    /// `MemoryVar` committed in a global round of their own: the split
    /// proof verifies, and neither layout's verifier accepts the other's proof.
    #[test]
    pub fn fibonacci_with_global_round() {
        use std::collections::BTreeSet;

        let n = 10;
        let instructions = once(instr::mem(MemAccessKind::Write, 1, 0, 0))
            .chain(once(instr::mem(MemAccessKind::Write, 2, 1, 1)))
            .chain((2..=n).map(|i| instr::base_alu(BaseAluOpcode::AddF, 2, i, i - 2, i - 1)))
            .chain(once(instr::mem(MemAccessKind::Read, 1, n - 1, 34)))
            .chain(once(instr::mem(MemAccessKind::Read, 2, n, 55)))
            .collect::<Vec<_>>();
        let mut program = RecursionProgram::new(
            crate::RawProgram::from_linear(instructions),
            0,
            Vec::new(),
            None,
        );
        program.total_memory = program.computed_total_memory();
        let program = Arc::new(program);
        let mut runtime = Runtime::<F, EF, Poseidon2InternalLayerKoalaBear<16>>::new(
            program.clone(),
            SC::new().perm,
        );
        runtime.run().unwrap();

        let global: BTreeSet<String> = ["BaseAlu", "MemoryVar"].map(String::from).into();
        let split_machine =
            || A::shrink_machine(SC::default()).with_global_round(Some(global.clone()));
        let unsplit_machine = || A::shrink_machine(SC::default());

        let machine = split_machine();
        let (pk, vk) = machine.setup(&program);
        let split_proof = run_test_machine(vec![runtime.record.clone()], machine, pk, vk.clone())
            .unwrap_or_else(|e| panic!("the split proof must verify: {e:?}"));
        assert!(split_proof
            .shard_proofs
            .iter()
            .all(|p| p.jagged_shard_proof.global_round().is_some()));

        let machine = unsplit_machine();
        let (pk, unsplit_vk) = machine.setup(&program);
        let unsplit_proof = run_test_machine(vec![runtime.record], machine, pk, unsplit_vk.clone())
            .unwrap_or_else(|e| panic!("the unsplit proof must verify: {e:?}"));

        let machine = unsplit_machine();
        let mut challenger = machine.config().challenger();
        assert!(
            machine.verify(&vk, &split_proof, &mut challenger).is_err(),
            "a single-main-round verifier must reject a split proof"
        );
        let machine = split_machine();
        let mut challenger = machine.config().challenger();
        assert!(
            machine.verify(&unsplit_vk, &unsplit_proof, &mut challenger).is_err(),
            "a split verifier must reject a single-main-round proof"
        );

        let tampered = |edit: &dyn Fn(&mut zkm_pcs::ShardProof<SC>)| {
            let mut proof = split_proof.clone();
            edit(&mut proof.shard_proofs[0]);
            let machine = split_machine();
            let mut challenger = machine.config().challenger();
            machine.verify(&vk, &proof, &mut challenger)
        };
        assert!(
            tampered(&|p| {
                p.jagged_shard_proof.preceding_rounds[0].commitment[0] += F::ONE;
            })
            .is_err(),
            "a global commitment the opening does not re-derive must be rejected"
        );
        assert!(
            tampered(&|p| {
                p.jagged_shard_proof.preceding_rounds[0].original_commitment[0] += F::ONE;
            })
            .is_err(),
            "a raw global root other than the opening's must be rejected"
        );
        assert!(
            tampered(&|p| {
                let jp = &mut p.jagged_shard_proof;
                core::mem::swap(&mut jp.preceding_rounds[0].commitment, &mut jp.main_commitment);
            })
            .is_err(),
            "swapped global and main commitments must be rejected"
        );
    }

    #[test]
    #[should_panic]
    pub fn div_nonzero_by_zero() {
        let instructions = vec![
            instr::mem(MemAccessKind::Write, 1, 0, 0),
            instr::mem(MemAccessKind::Write, 1, 1, 1),
            instr::base_alu(BaseAluOpcode::DivF, 1, 2, 1, 0),
            instr::mem(MemAccessKind::Read, 1, 2, 1),
        ];

        test_instructions(instructions);
    }

    #[test]
    pub fn div_zero_by_zero() {
        let instructions = vec![
            instr::mem(MemAccessKind::Write, 1, 0, 0),
            instr::mem(MemAccessKind::Write, 1, 1, 0),
            instr::base_alu(BaseAluOpcode::DivF, 1, 2, 1, 0),
            instr::mem(MemAccessKind::Read, 1, 2, 1),
        ];

        test_instructions(instructions);
    }

    #[test]
    pub fn field_norm() {
        let mut instructions = Vec::new();

        let mut rng = StdRng::seed_from_u64(0xDEADBEEF);
        let mut addr = 0;
        for _ in 0..100 {
            let inner: [F; D] =
                std::iter::repeat_with(|| core::array::from_fn(|_| F::from_u64(rng.gen::<u64>())))
                    .find(|xs| !xs.iter().all(F::is_zero))
                    .unwrap();
            let x =
                QuinticTrinomialExtensionField::<F>::from_basis_coefficients_slice(&inner).unwrap();
            let gal = x.galois_orbit();

            let mut acc = QuinticTrinomialExtensionField::ONE;

            instructions.push(instr::mem_ext(MemAccessKind::Write, 1, addr, acc));
            for conj in gal {
                instructions.push(instr::mem_ext(MemAccessKind::Write, 1, addr + 1, conj));
                instructions.push(instr::ext_alu(ExtAluOpcode::MulE, 1, addr + 2, addr, addr + 1));

                addr += 2;
                acc *= conj;
            }
            let base_cmp: F = acc.as_basis_coefficients_slice()[0];
            instructions.push(instr::mem_single(MemAccessKind::Read, 1, addr, base_cmp));
            addr += 1;
        }

        test_instructions(instructions);
    }

    /// The main and preprocessed width of every chip of the compress
    /// machine, for sizing the recursion shape classes.
    #[test]
    fn chip_width_census() {
        use p3_air::BaseAir;
        use zkm_pcs::air::MachineAir;
        let machine = A::compress_machine(KoalaBearPoseidon2::default());
        for chip in machine.chips() {
            println!(
                "[WIDTHS] {} main={} prep={}",
                MachineAir::<F>::name(chip),
                BaseAir::<F>::width(chip.air.as_ref()),
                BaseAir::<F>::preprocessed_width(chip)
            );
        }
    }
}

#[cfg(test)]
mod preprocessed_width_tests {
    use super::*;
    use p3_koala_bear::KoalaBear;
    use zkm_pcs::air::assert_preprocessed_widths_match;

    #[test]
    fn preprocessed_widths_match_generated_traces() {
        let airs: Vec<RecursionAir<KoalaBear, 3>> = vec![
            RecursionAir::MemoryConst(MemoryConstChip::default()),
            RecursionAir::MemoryVar(MemoryVarChip::default()),
            RecursionAir::BaseAlu(BaseAluChip),
            RecursionAir::ExtAlu(ExtAluChip),
            RecursionAir::Poseidon2Wide(Poseidon2WideChip::<3>),
            RecursionAir::Select(SelectChip),
            RecursionAir::Ext2Felt(Ext2FeltChip::default()),
            RecursionAir::PrefixSumChecks(PrefixSumChecksChip),
            RecursionAir::PublicValues(PublicValuesChip),
        ];
        assert_preprocessed_widths_match(airs, &crate::RecursionProgram::<KoalaBear>::default());
    }
}
