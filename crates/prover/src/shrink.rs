//! Select a shrink strategy for a compressed proof.
//!
//! [`NativeShrink`] preserves the existing frozen shape and BN254 wrap path.
//! Optional compact strategies prove the same child-verification computation
//! with a different output PCS/transcript; they are not implicitly wrappable.

use crate::{
    components::ZKMProverComponents, CompressedConfig, CompressedSC, ShrinkSC, ZKMProver,
    ZKMRecursionProverError,
};
use zkm_core_executor::ZKMReduceProof;
use zkm_pcs::{StarkGenericConfig, ZKMProverOpts};

pub mod adapter;
mod compact;
#[cfg(feature = "zk")]
pub(crate) use compact::prove_compact_shrink;
pub use compact::{
    check_compact_shrink_cube, compact_shrink_log_row_count, compact_shrink_prover,
    prove_compact_shrink_run, CompactShrinkRun, CompactShrinkVkCache,
};

/// Selects an output proof configuration and its proving implementation.
///
/// Implementations must prove verification of the compressed input of configuration
/// `In` (the compress root by default), preserving its key admission and
/// application/public-value statement. Merely converting proof elements or
/// relabeling a proof is not a shrink strategy.
pub trait ShrinkStrategy<In: CompressedConfig = CompressedSC> {
    type Config: StarkGenericConfig;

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
