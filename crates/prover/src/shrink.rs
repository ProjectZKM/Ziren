//! Select a shrink strategy for a compressed proof.
//!
//! [`NativeShrink`] preserves the existing frozen shape and BN254 wrap path.
//! Optional compact strategies prove the same child-verification computation
//! with a different output PCS/transcript; they are not implicitly wrappable.

use crate::ShrinkAir;
use crate::{
    components::ZKMProverComponents, CompressedConfig, CompressedSC, ShrinkSC, ZKMProver,
    ZKMRecursionProverError,
};
use p3_koala_bear::KoalaBear;
use zkm_core_executor::ZKMReduceProof;
use zkm_pcs::{MachineProver, StarkGenericConfig, ZKMProverOpts};

pub mod adapter;
mod compact;
pub use compact::{compact_shrink_log_row_count, compact_shrink_prover, CompactShrinkVkCache};
#[cfg(feature = "zk")]
pub(crate) use compact::{prove_compact_run, run_shrink_program};

/// A shrink that has run and is not yet proved: the shrink program and the
/// record of its run ([`ShrinkStrategy::run`]). The run does not depend on
/// the prover that proves it ([`ShrinkStrategy::prove_run`]).
pub struct ShrinkRun {
    pub program: std::sync::Arc<zkm_recursion_core::RecursionProgram<KoalaBear>>,
    pub record: zkm_recursion_core::ExecutionRecord<KoalaBear>,
}

/// Selects an output proof configuration and its proving implementation.
///
/// Implementations must prove verification of the compressed input of configuration
/// `In` (the compress root by default), preserving its key admission and
/// application/public-value statement. Merely converting proof elements or
/// relabeling a proof is not a shrink strategy.
///
/// A shrink is two steps, so that a prover of another backend takes the
/// second: [`Self::run`] builds the shrink program and runs it on the host,
/// and [`Self::prove_run`] proves the run with the machine prover it is given.
/// [`Self::shrink`] is both on this prover.
pub trait ShrinkStrategy<In: CompressedConfig = CompressedSC> {
    type Config: StarkGenericConfig<Val = KoalaBear>;

    /// The id of the strategy's configuration, which a proof kept outside
    /// the prover records so that its verifier is chosen by it.
    const ID: &'static str;

    /// Builds the shrink program that verifies `reduced_proof` and runs it.
    fn run<C: ZKMProverComponents>(
        prover: &ZKMProver<C>,
        reduced_proof: ZKMReduceProof<In>,
    ) -> Result<ShrinkRun, ZKMRecursionProverError>;

    /// Proves a run under [`Self::Config`] with the machine prover `P`. The
    /// proof does not depend on `P`; its serialization may differ in the
    /// key's `chip_ordering` alone, a hash map with no fixed order.
    fn prove_run<P: MachineProver<Self::Config, ShrinkAir<KoalaBear>>>(
        run: ShrinkRun,
        opts: ZKMProverOpts,
    ) -> Result<ZKMReduceProof<Self::Config>, ZKMRecursionProverError>;

    fn shrink<C: ZKMProverComponents>(
        prover: &ZKMProver<C>,
        reduced_proof: ZKMReduceProof<In>,
        opts: ZKMProverOpts,
    ) -> Result<ZKMReduceProof<Self::Config>, ZKMRecursionProverError>;
}

/// The existing Poseidon2 shrinker with its frozen, wrap-compatible shape.
///
/// ```no_run
/// use zkm_core_executor::ZKMReduceProof;
/// use zkm_pcs::ZKMProverOpts;
/// use zkm_prover::{
///     components::ZKMProverComponents, CompressedSC, NativeShrink, OuterSC,
///     ZKMProver, ZKMRecursionProverError,
/// };
///
/// fn shrink_then_wrap<C: ZKMProverComponents>(
///     prover: &ZKMProver<C>,
///     compressed: ZKMReduceProof<CompressedSC>,
///     opts: ZKMProverOpts,
/// ) -> Result<ZKMReduceProof<OuterSC>, ZKMRecursionProverError> {
///     let shrunk = prover.shrink_with::<NativeShrink>(compressed, opts)?;
///     prover.wrap_bn254(shrunk, opts)
/// }
/// ```
#[derive(Clone, Copy, Debug, Default)]
pub struct NativeShrink;

impl ShrinkStrategy for NativeShrink {
    type Config = ShrinkSC;

    const ID: &'static str = "native";

    fn run<C: ZKMProverComponents>(
        prover: &ZKMProver<C>,
        reduced_proof: ZKMReduceProof<CompressedSC>,
    ) -> Result<ShrinkRun, ZKMRecursionProverError> {
        prover.shrink_run(reduced_proof)
    }

    fn prove_run<P: MachineProver<ShrinkSC, ShrinkAir<KoalaBear>>>(
        run: ShrinkRun,
        opts: ZKMProverOpts,
    ) -> Result<ZKMReduceProof<ShrinkSC>, ZKMRecursionProverError> {
        let ShrinkRun { program, record } = run;
        let prover = P::new(ShrinkAir::shrink_machine(ShrinkSC::compressed()));
        let (pk, vk) = prover.setup(&program);
        let mut challenger = prover.machine().config().challenger();
        let mut proof = prover
            .prove(&pk, vec![record], &mut challenger, opts.recursion_opts)
            .map_err(|e| ZKMRecursionProverError::RuntimeError(e.to_string()))?;
        Ok(ZKMReduceProof { vk, proof: proof.shard_proofs.pop().expect("one shrink shard") })
    }

    /// With the prover's own shrink component ([`ZKMProver::shrink`]).
    fn shrink<C: ZKMProverComponents>(
        prover: &ZKMProver<C>,
        reduced_proof: ZKMReduceProof<CompressedSC>,
        opts: ZKMProverOpts,
    ) -> Result<ZKMReduceProof<Self::Config>, ZKMRecursionProverError> {
        prover.shrink(reduced_proof, opts)
    }
}

/// A byte-hash compact strategy supported by the compact verifier and adapter.
/// Native shrink proofs use the existing `verify_shrink` and BN254 wrap APIs.
/// A compact output cannot be passed to the existing native wrapper:
///
/// ```compile_fail,E0308
/// use zkm_core_executor::ZKMReduceProof;
/// use zkm_pcs::ZKMProverOpts;
/// use zkm_prover::{
///     components::ZKMProverComponents, CompactShrink, Keccak256Suite, ZKMProver,
/// };
///
/// fn unsupported_wrap<C: ZKMProverComponents>(
///     prover: &ZKMProver<C>,
///     compact: ZKMReduceProof<CompactShrink<Keccak256Suite>>,
///     opts: ZKMProverOpts,
/// ) {
///     prover.wrap_bn254(compact, opts).unwrap();
/// }
/// ```
pub trait CompactShrinkStrategy:
    ShrinkStrategy<Config = crate::CompactShrink<Self::Suite>>
{
    type Suite: zkm_pcs::shrink::HashSuite;
}

impl<C: ZKMProverComponents> ZKMProver<C> {
    /// Prove verification of a native compressed proof using the selected strategy.
    /// The output type determines which verification and wrap APIs accept it.
    pub fn shrink_with<T: ShrinkStrategy>(
        &self,
        reduced_proof: ZKMReduceProof<CompressedSC>,
        opts: ZKMProverOpts,
    ) -> Result<ZKMReduceProof<T::Config>, ZKMRecursionProverError> {
        self.shrink_compressed_with::<T, CompressedSC>(reduced_proof, opts)
    }

    /// Prove verification of a compressed proof of any ring `In` that the
    /// strategy `T` takes.
    pub fn shrink_compressed_with<T: ShrinkStrategy<In>, In: CompressedConfig>(
        &self,
        proof: ZKMReduceProof<In>,
        opts: ZKMProverOpts,
    ) -> Result<ZKMReduceProof<T::Config>, ZKMRecursionProverError> {
        T::shrink(self, proof, opts)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{components::DefaultProverComponents, HashableKey};
    use zkm_core_executor::ZKMContext;
    use zkm_core_machine::io::ZKMStdin;
    use zkm_pcs::CpuProver;

    /// The two steps of the native shrink, with a machine prover built for
    /// the run, give a proof that verifies as a shrink proof under the key
    /// of [`ZKMProver::shrink`].
    #[test]
    fn native_shrink_run_then_prove_run_is_shrink() {
        let prover = ZKMProver::<DefaultProverComponents>::new();
        let opts = ZKMProverOpts::default();
        let (_, pk_d, program, vk) = prover.setup(test_artifacts::HELLO_WORLD_ELF);
        let core = prover
            .prove_core(&pk_d, program, &ZKMStdin::new(), opts, ZKMContext::default())
            .unwrap();
        let root = prover.compress(&vk, core, Vec::new(), opts).unwrap();

        let run = NativeShrink::run(&prover, root.clone()).unwrap();
        let stepped =
            NativeShrink::prove_run::<CpuProver<ShrinkSC, ShrinkAir<KoalaBear>>>(run, opts)
                .unwrap();
        prover.verify_shrink(&stepped, &vk).unwrap();

        let whole = prover.shrink(root, opts).unwrap();
        assert_eq!(stepped.vk.hash_koalabear(), whole.vk.hash_koalabear());
        assert_eq!(stepped.proof.public_values, whole.proof.public_values);
    }
}
