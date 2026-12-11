//! The masked jagged opening of a zk shard in the circuit: the zk branches
//! of `zkm_pcs::jagged_pcs::verify_jagged_inner_generic_result`.
//!
//! The reduction's sumcheck is masked, so the proof sends no `q(z*)` and the
//! closing identity is not checked here: the sumcheck's final claim goes to
//! the hiding WHIR opening ([`super::whir`]), which proves it equal to
//! `q(z*)·w(z*) + ρ·h(z*)` together with the shard's claims on the mask
//! region.

use p3_field::PrimeCharacteristicRing;
use zkm_pcs::{InnerChallenge, InnerVal};
use zkm_recursion_compiler::ir::{Builder, Ext, Felt, SymbolicExt};

use super::cells::{JaggedMaskClaimVariable, ZkCellClaimVariable};
use super::whir::RecursiveZkWhirVerifier;
use crate::challenger::{CanObserveVariable, FieldChallengerVariable};
use crate::hash::FieldHasherVariable;
use crate::jagged_circuit::{
    JaggedDimensionMetadata, JaggedPcsProofVariable, JaggedSumcheckEvalProof,
};
use crate::recursive_jagged_pcs::RecursiveJaggedPcsVerifier;
use crate::recursive_stacked_pcs::RecursiveStackedPcsVerifier;
use crate::whir_circuit::{RecursiveStackedWhirProof, RecursiveStackedWhirVerifier};
use crate::CircuitConfig;

/// The proof of a zk shard's jagged opening.
pub type ZkJaggedProofVariable<C, HV> = JaggedPcsProofVariable<
    RecursiveStackedWhirProof<
        Felt<<C as zkm_recursion_compiler::ir::Config>::F>,
        Ext<
            <C as zkm_recursion_compiler::ir::Config>::F,
            <C as zkm_recursion_compiler::ir::Config>::EF,
        >,
        <HV as FieldHasherVariable<C>>::DigestVariable,
    >,
    <HV as FieldHasherVariable<C>>::DigestVariable,
    <C as zkm_recursion_compiler::ir::Config>::F,
    <C as zkm_recursion_compiler::ir::Config>::EF,
>;

/// Verifies the jagged opening of a zk shard at the zerocheck's `point`:
/// the reduction with its mask challenge, then the hiding WHIR opening of
/// the reduction's final claim with `claims`, the shard's claims on the mask
/// region.  `round_areas`, the committed area of each round, are constants of
/// the program.
#[allow(clippy::too_many_arguments)]
pub fn verify_zk_evaluations<C, FC, HV, JE>(
    builder: &mut Builder<C>,
    whir: &RecursiveZkWhirVerifier<HV>,
    max_log_row_count: usize,
    point: &[Ext<C::F, C::EF>],
    evaluation_claims: &[Vec<Ext<C::F, C::EF>>],
    proof: &ZkJaggedProofVariable<C, HV>,
    insertion_points: &[usize],
    round_areas: &[usize],
    claims: &[ZkCellClaimVariable<C>],
    challenger: &mut FC,
    jagged_evaluator_fn: JE,
) where
    C: CircuitConfig<F = InnerVal, EF = InnerChallenge>,
    FC: FieldChallengerVariable<C, C::Bit> + CanObserveVariable<C, HV::DigestVariable>,
    HV: FieldHasherVariable<C>,
    HV::DigestVariable: Copy,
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
    let lsh = whir.log_stacking_height;
    let stripes: Vec<usize> = round_areas.iter().map(|area| area >> lsh).collect();
    for (area, count) in round_areas.iter().zip(&stripes) {
        assert_eq!(count << lsh, *area, "a round's area is a whole number of stripes");
    }
    let jagged = RecursiveJaggedPcsVerifier::<RecursiveStackedWhirVerifier<HV>> {
        stacked_pcs_verifier: RecursiveStackedPcsVerifier::new(
            RecursiveStackedWhirVerifier::<HV> {
                config: whir.config.clone(),
                log_stacking_height: lsh as u32,
                _hasher: core::marker::PhantomData,
            },
            lsh as u32,
        ),
        max_log_row_count,
    };
    let (weight, _, rho) = jagged.reduce_evaluations::<C, FC, JE>(
        builder,
        &proof.original_commitments,
        point,
        evaluation_claims,
        proof,
        insertion_points,
        challenger,
        jagged_evaluator_fn,
        true,
        Some(&stripes),
    );
    let rho = rho.expect("a masked reduction samples its mask challenge");
    builder.assert_ext_eq(proof.expected_eval, SymbolicExt::<C::F, C::EF>::ZERO);

    let (z_star, final_claim) =
        (&proof.sumcheck_proof.point_and_eval.0, proof.sumcheck_proof.point_and_eval.1);
    let total_stripes: usize = stripes.iter().sum();
    let target_dim = lsh + total_stripes.max(1).next_power_of_two().trailing_zeros() as usize;
    let mut extended: Vec<Ext<C::F, C::EF>> = z_star.clone();
    while extended.len() < target_dim {
        extended.push(challenger.sample_ext(builder));
    }
    let mut scale: SymbolicExt<C::F, C::EF> = SymbolicExt::ONE;
    if z_star.len() < lsh {
        for r in &extended[z_star.len()..lsh.min(target_dim)] {
            scale *= SymbolicExt::<C::F, C::EF>::ONE - *r;
        }
    }
    let scale: Ext<C::F, C::EF> = builder.eval(scale);
    let claim: Ext<C::F, C::EF> = builder.eval(scale * final_claim);
    whir.verify(
        builder,
        &proof.original_commitments,
        round_areas,
        &extended,
        &proof.pcs_proof.pcs_proof,
        claim,
        Some((claims, JaggedMaskClaimVariable { rho, weight, scale })),
        challenger,
    );
}
