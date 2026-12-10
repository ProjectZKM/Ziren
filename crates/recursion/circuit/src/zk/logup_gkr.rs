//! The masked LogUp-GKR of a zk shard in the circuit: the checks of
//! [`zkm_pcs::shard_level::row_gkr::zk::verify_logup_gkr_zk_host`], in its
//! transcript order.
//!
//! The circuit output is two fractions that carry random cells.  Every
//! round's sumcheck is masked, so it leaves no equality on its final value:
//! the residue is a claim on the mask region's cells, which the hiding WHIR
//! opening binds ([`super::whir`]).  The numerator's padding term reads each
//! chip's real height, the committed height less the random rows.

use p3_air::Air;
use p3_field::{Algebra, PrimeCharacteristicRing};
use zkm_pcs::air::MachineAir;
use zkm_pcs::zk_mask::ZkCellLayout;
use zkm_pcs::{InnerChallenge, InnerVal, MachineChip};
use zkm_recursion_compiler::ir::{Builder, Ext, Felt, SymbolicExt};

use super::cells::{
    layer_offsets, round_claim_function, virtual_leaves, CellAffineVariable, ZkCellClaimVariable,
};
use crate::challenger::FieldChallengerVariable;
use crate::chip_opened_values::JaggedShardOpenedValuesVariable;
use crate::constraint_folder::ShardConstraintFolder;
use crate::logup_gkr::{
    evaluate_mle_ext, gkr_grinding_bits, logup_leaves, observe_ext_element, observe_ext_slice,
    observe_length_prefixed_ext_slice, verify_public_values, LogupGkrShardChipMetadata,
};
use crate::public_values_folder::RecursivePublicValuesConstraintFolder;
use crate::{CircuitConfig, KoalaBearFriParametersVariable};

/// The point the next round is proved at
/// (`zkm_pcs::shard_level::row_gkr::zk::next_point`): the merge rounds append
/// the line, the last merge round re-orders to the real circuit's
/// `(z_c, z_h)`, the layer rounds insert the line at the row position.
fn next_point<T: Clone>(reduced_point: &[T], line: T, round: usize, i_vars: usize) -> Vec<T> {
    let mut point = reduced_point.to_vec();
    if round < i_vars + 1 {
        point.push(line);
        if round == i_vars {
            let z_h = point[0].clone();
            let mut real = point[1..=i_vars].to_vec();
            real.push(z_h);
            return real;
        }
        point
    } else {
        point.insert(i_vars, line);
        point
    }
}

/// Verifies the masked LogUp-GKR of a zk shard and returns its claims on the
/// mask region's cells, in transcript order.  `real_degrees` holds the bits
/// of each chip's real height, most significant first, as the opened
/// values hold the committed height's.
#[allow(clippy::too_many_arguments)]
pub fn verify_logup_gkr_zk<C, SC, A, FC, EVPV>(
    builder: &mut Builder<C>,
    chip_metadata: &LogupGkrShardChipMetadata,
    proof: &crate::logup_proof::LogupGkrProof<Felt<C::F>, Ext<C::F, C::EF>>,
    shard_chips: &[&MachineChip<SC, A>],
    opened_values: &JaggedShardOpenedValuesVariable<C>,
    real_degrees: &[Vec<SymbolicExt<C::F, C::EF>>],
    public_values: &[Felt<C::F>],
    max_log_row_count: usize,
    challenger: &mut FC,
    eval_public_values_fn: EVPV,
    layout: &ZkCellLayout,
) -> Vec<ZkCellClaimVariable<C>>
where
    C: CircuitConfig<F = InnerVal, EF = InnerChallenge>,
    SC: KoalaBearFriParametersVariable<C, Val = InnerVal>,
    A: MachineAir<C::F> + for<'b> Air<ShardConstraintFolder<'b, C>>,
    FC: FieldChallengerVariable<C, C::Bit>,
    EVPV: FnOnce(&mut RecursivePublicValuesConstraintFolder<C>),
    SymbolicExt<C::F, C::EF>: Algebra<C::EF>,
{
    let crate::logup_proof::LogupGkrProof {
        circuit_output,
        round_proofs,
        logup_evaluations,
        witness,
    } = proof;
    let crate::logup_proof::LogUpGkrOutput { numerator, denominator } = circuit_output;
    let i_vars = chip_metadata.log_num_interactions;
    assert!(i_vars > 0, "the zk LogUp-GKR needs an interaction variable");
    assert_eq!(
        layout.gkr.iter().map(|r| r.variables).collect::<Vec<_>>(),
        ZkCellLayout::gkr_round_variables(max_log_row_count, i_vars),
        "the mask layout's rounds are not the shard's"
    );
    assert_eq!(numerator.len(), 2, "a zk circuit output has two fractions");
    assert_eq!(denominator.len(), 2, "a zk circuit output has two fractions");
    assert_eq!(round_proofs.len(), layout.gkr.len(), "zk LogUp-GKR round count");
    assert_eq!(real_degrees.len(), shard_chips.len(), "one real height a chip");

    challenger.gkr_check_witness(builder, gkr_grinding_bits(), *witness);

    let alpha = challenger.sample_ext(builder);
    let beta_seed: Vec<Ext<C::F, C::EF>> =
        (0..chip_metadata.beta_seed_dim).map(|_| challenger.sample_ext(builder)).collect();

    let digest = verify_public_values::<C, _>(
        builder,
        alpha,
        &alpha,
        &beta_seed,
        public_values,
        eval_public_values_fn,
    );
    let mut sum: SymbolicExt<C::F, C::EF> = SymbolicExt::ZERO;
    for (n, d) in numerator.iter().zip(denominator.iter()) {
        builder.assert_ext_ne(*d, SymbolicExt::<C::F, C::EF>::ZERO);
        sum += SymbolicExt::from(*n) / SymbolicExt::from(*d);
    }
    builder.assert_ext_eq(sum, -digest);

    observe_ext_slice::<C, FC>(builder, challenger, numerator);
    observe_ext_slice::<C, FC>(builder, challenger, denominator);

    let z0 = challenger.sample_ext(builder);
    let mut point: Vec<Ext<C::F, C::EF>> = vec![z0];
    let mut masked_n: SymbolicExt<C::F, C::EF> =
        evaluate_mle_ext::<C>(builder, numerator, &point).into();
    let mut masked_d: SymbolicExt<C::F, C::EF> =
        evaluate_mle_ext::<C>(builder, denominator, &point).into();
    let mut offset_n = CellAffineVariable::<C>::zero();
    let mut offset_d = CellAffineVariable::<C>::zero();
    let mut scale: SymbolicExt<C::F, C::EF> = SymbolicExt::ONE;
    let mut claims = Vec::with_capacity(layout.gkr.len() + 2);

    for (k, (round, cells)) in round_proofs.iter().zip(&layout.gkr).enumerate() {
        assert_eq!(point.len(), cells.variables, "round {k}: the point's variables");
        assert_eq!(
            round.sumcheck_proof.univariate_polys.len(),
            cells.variables,
            "round {k}: the sumcheck's variables"
        );
        let lambda = challenger.sample_ext(builder);
        let rho = challenger.sample_ext(builder);
        let lambda_sym: SymbolicExt<C::F, C::EF> = lambda.into();

        builder.assert_ext_eq(
            round.sumcheck_proof.claimed_sum,
            lambda_sym.clone() * masked_n.clone() + masked_d.clone(),
        );
        crate::sumcheck::verify_sumcheck::<C, FC>(builder, challenger, &round.sumcheck_proof);

        let reduced = &round.sumcheck_proof.point_and_eval.0;
        let final_eval = round.sumcheck_proof.point_and_eval.1;
        let reduced_sym: Vec<SymbolicExt<C::F, C::EF>> =
            reduced.iter().map(|e| (*e).into()).collect();
        let point_sym: Vec<SymbolicExt<C::F, C::EF>> = point.iter().map(|e| (*e).into()).collect();
        let eq_val = crate::zerocheck::eq_eval::<C>(&reduced_sym, &point_sym);
        let n0: SymbolicExt<C::F, C::EF> = round.numerator_0.into();
        let n1: SymbolicExt<C::F, C::EF> = round.numerator_1.into();
        let d0: SymbolicExt<C::F, C::EF> = round.denominator_0.into();
        let d1: SymbolicExt<C::F, C::EF> = round.denominator_1.into();
        let combination = lambda_sym.clone() * (n0.clone() * d1.clone() + n1.clone() * d0.clone())
            + d0.clone() * d1.clone();
        let residue = SymbolicExt::from(final_eval) - scale.clone() * eq_val * combination;
        let function =
            round_claim_function(builder, cells, (&offset_n, &offset_d), lambda, rho, reduced);
        claims.push(function.claim(builder, residue));

        observe_ext_element::<C, FC>(builder, challenger, round.numerator_0);
        observe_ext_element::<C, FC>(builder, challenger, round.numerator_1);
        observe_ext_element::<C, FC>(builder, challenger, round.denominator_0);
        observe_ext_element::<C, FC>(builder, challenger, round.denominator_1);

        let line = challenger.sample_ext(builder);
        let line_sym: SymbolicExt<C::F, C::EF> = line.into();
        let one = SymbolicExt::<C::F, C::EF>::ONE;
        let z = reduced_sym[0].clone() * (one.clone() - reduced_sym[0].clone());
        (offset_n, offset_d) = layer_offsets::<C>(cells, z, line_sym.clone());
        masked_n = n0.clone() + (n1 - n0) * line_sym.clone();
        masked_d = d0.clone() + (d1 - d0) * line_sym.clone();
        scale = one.clone();
        point = next_point(reduced, line, k, i_vars);
        if k == i_vars {
            let (virt_n, virt_d) =
                virtual_leaves::<C>(layout, reduced_sym[0].clone(), &reduced_sym[1..]);
            offset_n.add(&virt_n.scaled(line_sym.clone()));
            offset_d.add(&virt_d.scaled(line_sym.clone()));
            scale = one - line_sym;
        }
    }

    let (leaf_n, leaf_d) = logup_leaves::<C, SC, A>(
        builder,
        shard_chips,
        opened_values,
        logup_evaluations,
        &point,
        i_vars,
        max_log_row_count,
        alpha,
        &beta_seed,
        None,
        Some(real_degrees),
    );
    claims.push(offset_n.claim(builder, masked_n - leaf_n));
    claims.push(offset_d.claim(builder, masked_d - leaf_d));

    let num_chips: Felt<C::F> = builder.constant(C::F::from_canonical_usize(shard_chips.len()));
    challenger.observe(builder, num_chips);
    for chip_evaluation in logup_evaluations.chip_openings.values() {
        observe_length_prefixed_ext_slice::<C, FC>(
            builder,
            challenger,
            chip_evaluation.preprocessed_trace_evaluations_full.as_deref().unwrap_or(&[]),
        );
        observe_length_prefixed_ext_slice::<C, FC>(
            builder,
            challenger,
            chip_evaluation.main_trace_evaluations_full.as_deref().unwrap_or(&[]),
        );
    }
    claims
}
