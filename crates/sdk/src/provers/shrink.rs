//! The shrink proof mode: a shrink strategy named by its type, for a prover
//! behind `dyn Prover`.

use anyhow::Result;
use hashbrown::HashMap;

use p3_field::PrimeCharacteristicRing;
use p3_koala_bear::KoalaBear;
use zkm_core_executor::ZKMReduceProof;
use zkm_cuda::{CudaShrinkStrategy, ZKMCudaProver};
use zkm_pcs::{
    shard_level::shard_proof::JaggedShardProof, shrink::DIGEST_BYTES, ShardProof,
    StarkVerifyingKey, ZKMProverOpts,
};
use zkm_prover::{
    components::{DefaultProverComponents, ZKMProverComponents},
    Blake3Suite, CompactShrink, CompressedSC, HashSuite, Keccak256Suite, Sha256Suite,
    ShrinkStrategy, ZKMProver,
};

use crate::ShrinkProof;

/// A shrink strategy the SDK proves as a proof mode:
/// `.shrink_with::<T>()` on [`crate::action::Prove`], and
/// [`crate::Prover::shrink_with`] for a caller that holds the compressed
/// proof.
///
/// Implemented for `CompactShrink<S>`, the compact shrink under a byte hash
/// `S`, for a verifier without Poseidon2 or a pairing, such as a contract.
pub trait ShrinkMode: ShrinkStrategy + CudaShrinkStrategy + 'static {
    /// The bytes of a proof under the strategy's configuration.
    fn encode(proof: &ZKMReduceProof<Self::Config>) -> Vec<u8>;

    /// The proof under the strategy's configuration of [`Self::encode`]'s bytes.
    fn decode(bytes: &[u8]) -> Result<ZKMReduceProof<Self::Config>>;

    /// A proof with an empty key and an empty shard proof. It proves nothing:
    /// the mock prover answers with it, and only that prover's `verify`
    /// accepts it.
    fn mock() -> ZKMReduceProof<Self::Config>;
}

impl<S: HashSuite> ShrinkMode for CompactShrink<S> {
    fn encode(proof: &ZKMReduceProof<Self::Config>) -> Vec<u8> {
        bincode::serialize(proof).expect("a proof in memory serializes")
    }

    fn decode(bytes: &[u8]) -> Result<ZKMReduceProof<Self::Config>> {
        Ok(bincode::deserialize(bytes)?)
    }

    fn mock() -> ZKMReduceProof<Self::Config> {
        ZKMReduceProof {
            vk: StarkVerifyingKey {
                commit: vec![[0u8; DIGEST_BYTES]].into(),
                pc_start: KoalaBear::ZERO,
                chip_information: vec![],
                chip_ordering: HashMap::new(),
            },
            proof: ShardProof {
                public_values: vec![],
                jagged_shard_proof: Box::new(JaggedShardProof::empty([KoalaBear::ZERO; 8], 0)),
                global_chain_lane: 0,
            },
        }
    }
}

/// A [`ShrinkMode`] without its type, so that [`crate::Prover`] stays a
/// trait of objects: what each kind of prover does for the strategy `T` of
/// [`Self::of`].
pub struct ErasedShrinkMode<C: ZKMProverComponents = DefaultProverComponents> {
    id: &'static str,
    on_host: fn(&ZKMProver<C>, ZKMReduceProof<CompressedSC>, ZKMProverOpts) -> Result<ShrinkProof>,
    on_server: fn(&ZKMCudaProver, ZKMReduceProof<CompressedSC>) -> Result<ShrinkProof>,
    mock: fn() -> ShrinkProof,
}

impl<C: ZKMProverComponents> Clone for ErasedShrinkMode<C> {
    fn clone(&self) -> Self {
        *self
    }
}
impl<C: ZKMProverComponents> Copy for ErasedShrinkMode<C> {}

impl<C: ZKMProverComponents> ErasedShrinkMode<C> {
    pub fn of<T: ShrinkMode>() -> Self {
        Self {
            id: <T as ShrinkStrategy>::ID,
            on_host: |prover, reduced_proof, opts| {
                Ok(ShrinkProof::new::<T>(&prover.shrink_with::<T>(reduced_proof, opts)?))
            },
            on_server: |server, reduced_proof| {
                Ok(ShrinkProof::new::<T>(&server.shrink_with::<T>(reduced_proof)?))
            },
            mock: || ShrinkProof::new::<T>(&T::mock()),
        }
    }

    /// The compact shrink under the suite whose strategy id is `id`
    /// (`keccak256-v1`, `sha256-v1` or `blake3-v1`), for a caller that names
    /// the strategy by its id, such as a proof request; `None` for any other
    /// id.
    pub fn from_id(id: &str) -> Option<Self> {
        [
            Self::of::<CompactShrink<Keccak256Suite>>(),
            Self::of::<CompactShrink<Sha256Suite>>(),
            Self::of::<CompactShrink<Blake3Suite>>(),
        ]
        .into_iter()
        .find(|mode| mode.id == id)
    }

    /// The id of the strategy (`ShrinkStrategy::ID`), which its proofs
    /// record.
    pub fn id(&self) -> &'static str {
        self.id
    }

    /// The shrink on the host, by `prover`.
    pub fn on_host(
        &self,
        prover: &ZKMProver<C>,
        reduced_proof: ZKMReduceProof<CompressedSC>,
        opts: ZKMProverOpts,
    ) -> Result<ShrinkProof> {
        (self.on_host)(prover, reduced_proof, opts)
    }

    /// The shrink on a GPU server, which proves under its own options.
    pub fn on_server(
        &self,
        server: &ZKMCudaProver,
        reduced_proof: ZKMReduceProof<CompressedSC>,
    ) -> Result<ShrinkProof> {
        (self.on_server)(server, reduced_proof)
    }

    /// The strategy's proof that proves nothing ([`ShrinkMode::mock`]).
    pub fn mock(&self) -> ShrinkProof {
        (self.mock)()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// `from_id` finds each compact shrink suite by its id, and the mode it
    /// finds is that suite's: its proofs record the same id.
    #[test]
    fn from_id_finds_every_compact_shrink_suite() {
        fn check<S: HashSuite>() {
            let mode = ErasedShrinkMode::<DefaultProverComponents>::from_id(S::ID)
                .unwrap_or_else(|| panic!("no mode for {}", S::ID));
            assert_eq!(mode.id(), S::ID);
            assert_eq!(mode.mock().strategy(), S::ID);
        }
        check::<Keccak256Suite>();
        check::<Sha256Suite>();
        check::<Blake3Suite>();
    }

    #[test]
    fn from_id_refuses_an_unknown_id() {
        for id in ["", "native", "keccak256", "KECCAK256-V1", "poseidon2-v1"] {
            assert!(ErasedShrinkMode::<DefaultProverComponents>::from_id(id).is_none(), "{id}");
        }
    }

    #[test]
    fn of_records_the_strategy_id() {
        let mode = ErasedShrinkMode::<DefaultProverComponents>::of::<CompactShrink<Sha256Suite>>();
        assert_eq!(mode.id(), "sha256-v1");
    }
}
