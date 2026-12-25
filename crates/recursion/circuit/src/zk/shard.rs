//! The verifier of a zk shard in the circuit: the zk branches of
//! `zkm_pcs::shard_level::verifier`, composed in the native transcript
//! order.
//!
//! The child is one program under one key, so its shape is fixed: the real
//! height of every chip, the area of every round and the layout of the mask
//! region are constants of the program ([`ZkShardShape`]).  A proof of
//! another shape does not verify.

use p3_air::{Air, BaseAir};
use p3_field::{Algebra, PrimeCharacteristicRing};
use zkm_pcs::air::MachineAir;
use zkm_pcs::zk_mask::ZkCellLayout;
use zkm_pcs::{InnerChallenge, InnerVal, MachineChip};
use zkm_recursion_compiler::ir::{Builder, Ext, Felt, SymbolicExt};

use super::cells::{zerocheck_claim_weights, ZkCellClaimVariable};
use super::jagged::verify_zk_evaluations;
use super::logup_gkr::verify_logup_gkr_zk;
use super::whir::RecursiveZkWhirVerifier;
use crate::challenger::{CanObserveVariable, FieldChallengerVariable};
use crate::chip_opened_values::JaggedShardOpenedValuesVariable;
use crate::constraint_folder::ShardConstraintFolder;
use crate::hash::FieldHasherVariable;
use crate::jagged_circuit::{JaggedDimensionMetadata, JaggedSumcheckEvalProof};
use crate::logup_gkr::LogupGkrShardChipMetadata;
use crate::public_values_folder::RecursivePublicValuesConstraintFolder;
use crate::shard::{
    bind_round_commitments, observe_shard_prologue, opening_claims, JaggedShardProofVariable,
};
use crate::whir_circuit::RecursiveStackedWhirProof;
use crate::zerocheck::ShardZerocheckVerifier;
use crate::{CircuitConfig, KoalaBearFriParametersVariable};

/// The shape of the zk shard a program verifies.
#[derive(Clone, Debug)]
pub struct ZkShardShape {
    /// The real height of each chip, in chip order: its committed height
    /// less the zero rows and the random rows
    /// ([`zkm_pcs::shard_level::zk::committed_height`]).
    pub real_heights: Vec<usize>,
    /// The committed area of each opening round, in cells.
    pub round_areas: Vec<usize>,
    /// The layout of the mask region.
    pub layout: ZkCellLayout,
}

impl ZkShardShape {
    /// The shape of `proof`, a zk shard of `machine`: the real heights its
    /// second degree slots state, the areas of its rounds and the mask layout
    /// of its row cube and lookups.  The verifier of the program this shape
    /// builds accepts only proofs of this shape.
    pub fn of_proof<SC, A>(
        machine: &zkm_pcs::StarkMachine<SC, A>,
        proof: &zkm_pcs::shard_level::shard_proof::JaggedShardProof<InnerVal, InnerChallenge>,
    ) -> Self
    where
        SC: zkm_pcs::StarkGenericConfig<Val = InnerVal>,
        A: MachineAir<InnerVal>,
    {
        use zkm_pcs::shard_level::shard_proof::EvaluationProof;
        let mut chips: Vec<&MachineChip<SC, A>> = machine
            .chips()
            .iter()
            .filter(|c| {
                proof.logup_gkr_proof.logup_evaluations.chip_openings.contains_key(&c.name())
            })
            .collect();
        chips.sort_by_key(|c| c.name());
        assert_eq!(chips.len(), proof.opened_values.chips.len(), "one opening a chip");
        let real_heights = proof
            .opened_values
            .chips
            .iter()
            .map(|opening| match opening.quotient.as_slice() {
                [_, bits] => bits
                    .iter()
                    .fold(0usize, |acc, b| (acc << 1) | usize::from(*b == InnerChallenge::ONE)),
                _ => panic!("a zk shard states two sets of degree bits"),
            })
            .collect();
        let EvaluationProof::Bundle(bundle) = &proof.evaluation_proof else {
            panic!("a zk shard proof carries its jagged bundle");
        };
        let lsh = bundle.commit.log_stacking_height as usize;
        let mut round_areas: Vec<usize> = Vec::new();
        if chips.iter().any(|c| c.preprocessed_width() > 0) {
            let cells: usize =
                bundle.packing.round_counts[0].iter().map(|(rows, columns)| rows * columns).sum();
            round_areas.push(cells.div_ceil(1usize << lsh) << lsh);
        }
        round_areas.push(bundle.commit.area);
        let layout = ZkCellLayout::for_shard(
            zkm_recursion_core::D,
            machine.max_log_row_count(),
            zkm_pcs::shard_level::zk::num_interaction_variables(&chips),
        );
        Self { real_heights, round_areas, layout }
    }
}

/// The big-endian bits of a constant height.
fn height_bits(height: usize, bit_len: usize) -> Vec<bool> {
    (0..bit_len).map(|i| (height >> (bit_len - 1 - i)) & 1 == 1).collect()
}

/// The proof of a zk shard.
pub type ZkShardProofVariable<C, HV> = JaggedShardProofVariable<
    C,
    HV,
    RecursiveStackedWhirProof<
        Felt<<C as zkm_recursion_compiler::ir::Config>::F>,
        Ext<
            <C as zkm_recursion_compiler::ir::Config>::F,
            <C as zkm_recursion_compiler::ir::Config>::EF,
        >,
        <HV as FieldHasherVariable<C>>::DigestVariable,
    >,
>;

/// Verifies a zk shard proof of the shape `shape`.
#[allow(clippy::too_many_arguments)]
pub fn verify_zk_shard<C, SC, A, FC, HV, EVPV, JE>(
    builder: &mut Builder<C>,
    whir: &RecursiveZkWhirVerifier<HV>,
    max_log_row_count: usize,
    proof: &ZkShardProofVariable<C, HV>,
    shard_chips: &[&MachineChip<SC, A>],
    chip_metadata: &LogupGkrShardChipMetadata,
    opened_values: &JaggedShardOpenedValuesVariable<C>,
    insertion_points: &[usize],
    challenger: &mut FC,
    eval_public_values_fn: EVPV,
    jagged_evaluator_fn: JE,
    trace_rounds: &zkm_pcs::shard_level::round_layout::TraceRoundLayout,
    shape: &ZkShardShape,
) where
    C: CircuitConfig<F = InnerVal, EF = InnerChallenge>,
    SC: KoalaBearFriParametersVariable<C, Val = InnerVal>,
    A: MachineAir<C::F> + for<'b> Air<ShardConstraintFolder<'b, C>>,
    FC: FieldChallengerVariable<C, C::Bit> + CanObserveVariable<C, HV::DigestVariable>,
    SymbolicExt<C::F, C::EF>: Algebra<C::EF>,
    HV: FieldHasherVariable<C>,
    HV::DigestVariable: Copy,
    EVPV: FnOnce(&mut RecursivePublicValuesConstraintFolder<C>),
    JE: FnOnce(
        &mut Builder<C>,
        &JaggedDimensionMetadata<Felt<C::F>>,
        &[Ext<C::F, C::EF>],
        &[Ext<C::F, C::EF>],
        &[Ext<C::F, C::EF>],
        &JaggedSumcheckEvalProof<Ext<C::F, C::EF>>,
        &mut FC,
    ) -> (Ext<C::F, C::EF>, Vec<Felt<C::F>>),
{
    let JaggedShardProofVariable {
        main_commitment,
        preceding_commitments,
        chip_height_bits,
        public_values,
        logup_gkr_proof,
        zerocheck_proof,
        evaluation_proof,
    } = proof;
    assert_eq!(trace_rounds.membership().len(), shard_chips.len());
    assert_eq!(preceding_commitments.len(), trace_rounds.preceding().len());
    assert_eq!(shape.real_heights.len(), shard_chips.len(), "one real height a chip");
    assert_eq!(chip_height_bits.len(), shard_chips.len(), "one committed height a chip");

    let bit_len = max_log_row_count + 1;
    for ((chip, (name, bits)), &real) in
        shard_chips.iter().zip(chip_height_bits.iter()).zip(&shape.real_heights)
    {
        assert_eq!(*name, chip.name(), "the committed heights follow the chips");
        assert_eq!(bits.len(), bit_len, "a committed height's bits");
        let committed = zkm_pcs::shard_level::zk::committed_height(real, chip.width());
        for (bit, expected) in bits.iter().zip(height_bits(committed, bit_len)) {
            builder.assert_felt_eq(*bit, if expected { C::F::ONE } else { C::F::ZERO });
        }
    }

    observe_shard_prologue::<C, FC>(
        builder,
        challenger,
        max_log_row_count,
        public_values,
        preceding_commitments,
        main_commitment,
        chip_height_bits,
        Some(&shape.real_heights),
    );

    let real_degrees: Vec<Vec<SymbolicExt<C::F, C::EF>>> = shape
        .real_heights
        .iter()
        .map(|&real| {
            height_bits(real, bit_len)
                .into_iter()
                .map(|bit| if bit { SymbolicExt::ONE } else { SymbolicExt::ZERO })
                .collect()
        })
        .collect();
    let mut claims: Vec<ZkCellClaimVariable<C>> = verify_logup_gkr_zk::<C, SC, A, FC, EVPV>(
        builder,
        chip_metadata,
        logup_gkr_proof,
        shard_chips,
        opened_values,
        &real_degrees,
        public_values,
        max_log_row_count,
        challenger,
        eval_public_values_fn,
        &shape.layout,
    );

    assert!(
        !shard_chips.iter().any(|chip| zkm_pcs::keccak_layers::is_layered_chip(&chip.name())),
        "a zero-knowledge shard cannot hold the Keccak worker chip"
    );
    let (rho, residue) = ShardZerocheckVerifier::<C, SC, A>::verify_zerocheck_masked::<FC>(
        builder,
        shard_chips,
        opened_values,
        &logup_gkr_proof.logup_evaluations,
        zerocheck_proof,
        max_log_row_count,
        public_values,
        challenger,
        Some(&shape.real_heights),
        None,
    )
    .expect("a masked zerocheck leaves its residue");
    claims.push(ZkCellClaimVariable {
        value: residue,
        weights: zerocheck_claim_weights(
            builder,
            shape.layout.zerocheck,
            &zerocheck_proof.point_and_eval.0,
            rho,
        ),
    });

    let evaluation_claims =
        opening_claims::<C, SC, A>(shard_chips, opened_values, insertion_points, trace_rounds);
    bind_round_commitments::<C, HV, _>(builder, evaluation_proof);
    verify_zk_evaluations::<C, FC, HV, JE>(
        builder,
        whir,
        max_log_row_count,
        &zerocheck_proof.point_and_eval.0,
        &evaluation_claims,
        evaluation_proof,
        insertion_points,
        &shape.round_areas,
        &claims,
        challenger,
        jagged_evaluator_fn,
    );
}
