//! In-circuit verifier of the Keccak layer sumchecks ([`zkm_pcs::keccak_layers`]).
//!
//! Mirrors [`zkm_pcs::keccak_layers::verify`] on the circuit transcript.  The claims it
//! returns are bound by the zerocheck ([`KeccakClaimsVariable::binding_terms`]).

use p3_field::PrimeCharacteristicRing;
use zkm_pcs::keccak_layers::{
    layer_outputs, KeccakLayersProof, BOUND_COLUMNS, NUM_FLAGS, NUM_VARS, OUT_LIMBS, STATE_BITS,
};
use zkm_pcs::shard_level::univariate_skip::SKIP_BITS;
use zkm_recursion_compiler::ir::{Builder, Config, Ext, SymbolicExt};

use crate::challenger::FieldChallengerVariable;
use crate::zerocheck::eq_eval;
use crate::CircuitConfig;

type Element<C> = Ext<<C as Config>::F, <C as Config>::EF>;
type Expression<C> = SymbolicExt<<C as Config>::F, <C as Config>::EF>;

/// What the layers leave for the zerocheck to bind: [`zkm_pcs::keccak_layers::KeccakClaims`].
pub struct KeccakClaimsVariable<C: Config> {
    point: Vec<Element<C>>,
    values: Vec<Element<C>>,
}

fn expressions<C: Config>(values: &[Element<C>]) -> Vec<Expression<C>> {
    values.iter().map(|&v| v.into()).collect()
}

fn observe<C: CircuitConfig, FC: FieldChallengerVariable<C, C::Bit>>(
    builder: &mut Builder<C>,
    challenger: &mut FC,
    values: &[Element<C>],
) {
    let felts: Vec<_> = values.iter().flat_map(|x| C::ext2felt(builder, *x)).collect();
    challenger.observe_slice(builder, felts);
}

/// `[1, base, base^2, …]`, `n` long.
fn powers<C: CircuitConfig>(
    builder: &mut Builder<C>,
    base: Element<C>,
    n: usize,
) -> Vec<Expression<C>> {
    let mut power: Element<C> = builder.eval(Expression::<C>::ONE);
    (0..n)
        .map(|_| {
            let this = power;
            power = builder.eval(this * base);
            this.into()
        })
        .collect()
}

fn dot<C: CircuitConfig>(
    builder: &mut Builder<C>,
    a: &[Expression<C>],
    b: &[Expression<C>],
) -> Element<C> {
    let zero: Element<C> = builder.eval(Expression::<C>::ZERO);
    a.iter().zip(b).fold(zero, |sum, (&a, &b)| builder.eval(a * b + sum))
}

/// Assert that a chip's height is below `2^NUM_VARS`, from its big-endian height bits,
/// which the caller has checked to be bits.
pub fn assert_height_in_layers<C: CircuitConfig>(
    builder: &mut Builder<C>,
    height_bits: &[Element<C>],
) {
    for bit in &height_bits[..height_bits.len() - NUM_VARS] {
        builder.assert_ext_eq(*bit, Expression::<C>::ZERO);
    }
}

/// Verify the layers from the LogUp point `zeta` and the output limbs there.
pub fn verify_keccak_layers<C, FC>(
    builder: &mut Builder<C>,
    challenger: &mut FC,
    proof: &KeccakLayersProof<Element<C>>,
    zeta: &[Element<C>],
    out_at_zeta: &[Element<C>],
) -> KeccakClaimsVariable<C>
where
    C: CircuitConfig,
    FC: FieldChallengerVariable<C, C::Bit>,
{
    assert_eq!(out_at_zeta.len(), OUT_LIMBS);
    let one = Expression::<C>::ONE;
    let (zeta, zeta_high) = zeta.split_at(NUM_VARS);
    let scale: Element<C> = builder.eval(zeta_high.iter().fold(one, |scale, &z| scale * (one - z)));
    builder.assert_ext_ne(scale, Expression::<C>::ZERO);

    let gamma = challenger.sample_ext(builder);
    let limb_weights = powers::<C>(builder, gamma, OUT_LIMBS);
    let mut weights: Vec<Expression<C>> = limb_weights
        .iter()
        .flat_map(|&w| {
            (0..STATE_BITS / OUT_LIMBS).map(move |b| w * Expression::<C>::from_u64(1 << b))
        })
        .collect();
    weights.resize(STATE_BITS + NUM_FLAGS, Expression::<C>::ZERO);
    let mut claim = dot::<C>(builder, &limb_weights, &expressions::<C>(out_at_zeta));
    let mut scale: Expression<C> = scale.into();
    let mut claims = KeccakClaimsVariable { point: zeta.to_vec(), values: Vec::new() };

    for (layer, messages, values) in proof.split() {
        let mut alphas = Vec::with_capacity(NUM_VARS);
        for message in messages.chunks(layer.message_len()) {
            let coefficients = expressions::<C>(message);
            let sum = coefficients.iter().fold(coefficients[0], |sum, &c| sum + c);
            builder.assert_ext_eq(sum, claim);
            observe::<C, FC>(builder, challenger, message);
            let alpha = challenger.sample_ext(builder);
            claim = builder.eval(
                coefficients.iter().rev().fold(Expression::<C>::ZERO, |acc, &c| acc * alpha + c),
            );
            alphas.push(alpha);
        }
        let inputs = expressions::<C>(values);
        let output = dot::<C>(builder, &weights, &layer_outputs(layer, &inputs));
        let eq = eq_eval::<C>(&expressions::<C>(&claims.point), &expressions::<C>(&alphas));
        builder.assert_ext_eq(scale * eq * output, claim);

        observe::<C, FC>(builder, challenger, values);
        let gamma = challenger.sample_ext(builder);
        weights = powers::<C>(builder, gamma, values.len());
        claim = dot::<C>(builder, &weights, &inputs);
        scale = one;
        claims = KeccakClaimsVariable { point: alphas, values: values.to_vec() };
    }
    claims
}

impl<C: CircuitConfig> KeccakClaimsVariable<C> {
    /// Draw the binding challenge and return the slot's claim and its value at the
    /// zerocheck point, as [`zkm_pcs::keccak_layers::ZerocheckBinding`] does.
    ///
    /// `skip_weights` are the Lagrange weights at the skip challenge, `z_hi` the row-block
    /// coordinates of the zerocheck point (MSB first) and `opened_main` the chip's
    /// openings there.
    pub fn binding_terms<FC: FieldChallengerVariable<C, C::Bit>>(
        &self,
        builder: &mut Builder<C>,
        challenger: &mut FC,
        skip_weights: &[Expression<C>],
        z_hi: &[Expression<C>],
        opened_main: &[Element<C>],
    ) -> (Element<C>, Element<C>) {
        let gamma = challenger.sample_ext(builder);
        let weights = powers::<C>(builder, gamma, BOUND_COLUMNS);
        let claim = dot::<C>(builder, &weights, &expressions::<C>(&self.values));
        let opened = dot::<C>(builder, &weights, &expressions::<C>(&opened_main[..BOUND_COLUMNS]));
        let point = expressions::<C>(&self.point);
        let (point_lo, point_hi) = point.split_at(SKIP_BITS);
        let mut anchor = vec![Expression::<C>::ZERO; z_hi.len() - point_hi.len()];
        anchor.extend(point_hi.iter().rev());
        let eq = crate::univariate_skip::eq_sharp::<C>(point_lo, skip_weights)
            * eq_eval::<C>(&anchor, z_hi);
        (claim, builder.eval(eq * opened))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::utils::tests::run_test_recursion;
    use crate::witness::{WitnessBlock, Witnessable};
    use zkm_pcs::{InnerChallenge, InnerVal};
    use zkm_recursion_compiler::config::InnerConfig;

    fn check_height(height: usize) {
        let bits: Vec<InnerChallenge> =
            (0..23).rev().map(|i| InnerChallenge::from_bool((height >> i) & 1 == 1)).collect();
        let mut builder = Builder::<InnerConfig>::default();
        let read = Witnessable::<InnerConfig>::read(&bits, &mut builder);
        assert_height_in_layers::<InnerConfig>(&mut builder, &read);
        let mut witness: Vec<WitnessBlock<InnerConfig>> = Vec::new();
        Witnessable::<InnerConfig>::write(&bits, &mut witness);
        run_test_recursion(builder.into_operations(), witness);
    }

    #[test]
    fn the_tallest_layered_chip_passes_the_height_check() {
        check_height((1 << NUM_VARS) - 32);
    }

    #[test]
    #[should_panic]
    fn a_chip_of_as_many_rows_as_the_layers_cover_is_rejected() {
        check_height(1 << NUM_VARS);
    }

    #[test]
    #[should_panic]
    fn a_chip_of_the_whole_cube_is_rejected() {
        check_height(1 << 22);
    }

    /// A LogUp point at which the chip's rows have weight zero makes the first claim
    /// empty, so the circuit rejects it before the layers.
    #[test]
    #[should_panic]
    fn a_point_that_gives_the_rows_no_weight_is_rejected() {
        let mut zeta = vec![InnerChallenge::from(InnerVal::TWO); 22];
        zeta[NUM_VARS + 2] = InnerChallenge::ONE;
        run_zero_proof(&zeta);
    }

    /// The all-zero sub-proof of zero limbs is honest (it is the proof of a chip of zero
    /// rows), so only the weight is wrong above.
    #[test]
    fn the_zero_sub_proof_verifies() {
        run_zero_proof(&[InnerChallenge::from(InnerVal::TWO); 22]);
    }

    fn run_zero_proof(zeta: &[InnerChallenge]) {
        let mut builder = Builder::<InnerConfig>::default();
        let mut challenger = crate::challenger::DuplexChallengerVariable::new(&mut builder);
        let constants = |builder: &mut Builder<InnerConfig>, values: &[InnerChallenge]| {
            values.iter().map(|&v| builder.constant(v)).collect::<Vec<_>>()
        };
        let dummy = KeccakLayersProof::<InnerChallenge>::dummy();
        let proof = KeccakLayersProof {
            messages: constants(&mut builder, &dummy.messages),
            values: constants(&mut builder, &dummy.values),
        };
        let zeta = constants(&mut builder, zeta);
        let limbs = constants(&mut builder, &[InnerChallenge::ZERO; OUT_LIMBS]);
        verify_keccak_layers::<InnerConfig, _>(
            &mut builder,
            &mut challenger,
            &proof,
            &zeta,
            &limbs,
        );
        run_test_recursion(builder.into_operations(), Vec::new());
    }
}
