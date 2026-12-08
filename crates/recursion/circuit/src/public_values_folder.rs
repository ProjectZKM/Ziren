//! In-circuit public-values constraint folder.
//!
//! Specialised constraint-folding builder used by the recursion-
//! circuit shard verifier's "verify_public_values" phase.  Unlike
//! the per-chip [`crate::constraints::RecursiveVerifierConstraintFolder`]
//! this folder is invoked at the record level and consumes only:
//!
//!   - the shard's public values
//!   - the LogUp permutation challenges (alpha + beta seed
//!     coefficients)
//!   - a folding challenge `alpha`
//!   - an accumulator that the record's constraint-emit method
//!     RLC-accumulates into
//!   - a running `local_interaction_digest` symbolic value the
//!     record's send/receive interactions accumulate into
//!
//! Per-chip matrix access (preprocessed, main, permutation) is
//! intentionally `unimplemented!` — invoking it from a public-
//! values constraint indicates the record is mis-using the folder
//! API.
//!
//! # Reference
//!
//! Mirrors `GenericVerifierPublicValuesConstraintFolder`
//! (crates/hypercube/src/folder.rs)
//! from the upstream SP1 Hypercube verifier reference, specialised to
//! Ziren's recursion-compiler [`SymbolicExt`] / [`Ext`] / [`Felt`]
//! types in place of upstream's generic `(F, EF, PubVar, Var, Expr)`.

use std::marker::PhantomData;

use p3_air::{AirBuilder, ExtensionBuilder};
use p3_field::{Algebra, ExtensionField, Field, PrimeCharacteristicRing};
use zkm_pcs::air::{AirLookup, LookupScope, MessageBuilder};
use zkm_pcs::folder::PairWindow;
use zkm_recursion_compiler::ir::{Config, Ext, Felt, SymbolicExt};

/// In-circuit folder for record-level public-values constraints.
pub struct RecursivePublicValuesConstraintFolder<'a, C: Config> {
    /// LogUp permutation challenges: `(alpha, beta_powers)`.
    /// The folder holds references to the per-shard challenges
    /// sampled from the transcript before constraint evaluation.
    pub perm_challenges: (&'a Ext<C::F, C::EF>, &'a [SymbolicExt<C::F, C::EF>]),
    /// Constraint-folding random scalar.
    pub alpha: Ext<C::F, C::EF>,
    /// Accumulator for the constraint folding — the record's
    /// `eval_public_values` method calls `assert_zero` repeatedly,
    /// each call multiplies the accumulator by `alpha` and adds
    /// the constraint expression.  The verifier later asserts the
    /// final accumulator equals zero.
    pub accumulator: SymbolicExt<C::F, C::EF>,
    /// Public values for the shard.
    pub public_values: &'a [Felt<C::F>],
    /// Symbolic accumulator for the local-scope interaction
    /// digest.  The record's send/receive interaction handlers
    /// accumulate into this; the verifier later compares it
    /// against the LogUp-GKR-derived value.
    pub local_interaction_digest: SymbolicExt<C::F, C::EF>,
    /// The denominator of every fraction in the digest. The verifier asserts
    /// each non-zero: the recursion machine accepts any quotient of zero by
    /// zero, so a zero denominator under a zero multiplicity would leave
    /// the digest free.
    pub denominators: Vec<SymbolicExt<C::F, C::EF>>,
    /// The chip instance whose public values these are; its lookups carry
    /// the instance in their argument index.
    pub instance: u32,
    /// Phantom for the circuit-config parameter.
    pub _marker: PhantomData<C>,
}

impl<'a, C: Config> AirBuilder for RecursivePublicValuesConstraintFolder<'a, C>
where
    C::F: Field,
    C::EF: ExtensionField<C::F>,
    SymbolicExt<C::F, C::EF>: Algebra<C::EF>,
{
    type F = C::F;
    type Expr = SymbolicExt<C::F, C::EF>;
    type Var = Ext<C::F, C::EF>;
    type PreprocessedWindow = PairWindow<'a, Ext<C::F, C::EF>>;
    type MainWindow = PairWindow<'a, Ext<C::F, C::EF>>;
    type PublicVar = Felt<C::F>;
    type PeriodicVar = Felt<C::F>;

    fn main(&self) -> Self::MainWindow {
        unimplemented!("public-values folder has no main matrix")
    }

    fn preprocessed(&self) -> &Self::PreprocessedWindow {
        unimplemented!("public-values folder has no preprocessed matrix")
    }

    fn is_first_row(&self) -> Self::Expr {
        unimplemented!("public-values folder has no row selectors")
    }

    fn is_last_row(&self) -> Self::Expr {
        unimplemented!("public-values folder has no row selectors")
    }

    fn is_transition(&self) -> Self::Expr {
        unimplemented!("public-values folder has no transition window")
    }

    fn assert_zero<I: Into<Self::Expr>>(&mut self, x: I) {
        let x: SymbolicExt<C::F, C::EF> = x.into();
        self.accumulator *= self.alpha;
        self.accumulator += x;
    }

    fn public_values(&self) -> &[Self::PublicVar] {
        self.public_values
    }
}

impl<C: Config> ExtensionBuilder for RecursivePublicValuesConstraintFolder<'_, C>
where
    C::F: Field,
    C::EF: ExtensionField<C::F>,
    SymbolicExt<C::F, C::EF>: Algebra<C::EF>,
{
    type EF = C::EF;
    type ExprEF = SymbolicExt<C::F, C::EF>;
    type VarEF = Ext<C::F, C::EF>;

    fn assert_zero_ext<I>(&mut self, x: I)
    where
        I: Into<Self::ExprEF>,
    {
        self.assert_zero(x);
    }
}

impl<C: Config> RecursivePublicValuesConstraintFolder<'_, C>
where
    C::F: Field,
    C::EF: ExtensionField<C::F>,
    SymbolicExt<C::F, C::EF>: Algebra<C::EF>,
{
    /// In-circuit LogUp fraction `multiplicity / (alpha + beta_0*kind +
    /// sum beta_i*value_i)` — mirrors the host
    /// [`zkm_pcs::air::PublicValuesConstraintFolder`].
    fn interaction_fraction(
        &mut self,
        message: AirLookup<SymbolicExt<C::F, C::EF>>,
    ) -> SymbolicExt<C::F, C::EF> {
        let mut denominator: SymbolicExt<C::F, C::EF> = (*self.perm_challenges.0).into();
        let mut betas = self.perm_challenges.1.iter();
        let argument_index =
            message.kind as usize + zkm_pcs::INSTANCE_STRIDE * self.instance as usize;
        denominator +=
            *betas.next().expect("beta_0 (kind term)") * C::F::from_usize(argument_index);
        for value in message.values {
            denominator += value * *betas.next().expect("beta_i (value term)");
        }
        self.denominators.push(denominator);
        message.multiplicity / denominator
    }
}

impl<C: Config> MessageBuilder<AirLookup<SymbolicExt<C::F, C::EF>>>
    for RecursivePublicValuesConstraintFolder<'_, C>
where
    C::F: Field,
    C::EF: ExtensionField<C::F>,
    SymbolicExt<C::F, C::EF>: Algebra<C::EF>,
{
    fn send(&mut self, message: AirLookup<SymbolicExt<C::F, C::EF>>, _scope: LookupScope) {
        let digest = self.interaction_fraction(message);
        self.local_interaction_digest += digest;
    }

    fn receive(&mut self, message: AirLookup<SymbolicExt<C::F, C::EF>>, _scope: LookupScope) {
        let digest = self.interaction_fraction(message);
        self.local_interaction_digest -= digest;
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use p3_field::PrimeCharacteristicRing;
    use zkm_pcs::{InnerChallenge, InnerVal};
    use zkm_recursion_compiler::circuit::AsmBuilder;
    use zkm_recursion_compiler::config::InnerConfig;
    use zkm_recursion_compiler::ir::Felt;

    type C = InnerConfig;
    type F = InnerVal;
    type EF = InnerChallenge;

    /// Construction smoke test: folder constructs and assert_zero
    /// updates the accumulator without panicking.
    #[test]
    fn folder_constructs_and_assert_zero_works() {
        let mut builder = AsmBuilder::<F, EF>::default();
        let alpha = builder.constant(EF::ONE);
        let perm_alpha = builder.constant(EF::ONE);
        let beta_powers: Vec<SymbolicExt<F, EF>> = vec![SymbolicExt::ONE];
        let public_values: Vec<Felt<F>> = (0..4).map(|_| builder.constant(F::ZERO)).collect();

        let mut folder = RecursivePublicValuesConstraintFolder::<C> {
            perm_challenges: (&perm_alpha, &beta_powers),
            alpha,
            accumulator: SymbolicExt::ZERO,
            public_values: &public_values,
            local_interaction_digest: SymbolicExt::ZERO,
            denominators: Vec::new(),
            instance: 0,
            _marker: PhantomData,
        };

        folder.assert_zero(SymbolicExt::<F, EF>::ZERO);
        let _ = folder.public_values();
    }
}
