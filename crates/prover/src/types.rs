use std::{borrow::Borrow, fs::File, path::Path};

use anyhow::Result;
use clap::ValueEnum;
use p3_bn254_fr::Bn254;
use p3_commit::Pcs;
use p3_field::{PrimeField, PrimeField32};
use p3_koala_bear::KoalaBear;
use serde::{de::DeserializeOwned, Deserialize, Serialize};
use zkm_core_machine::{io::ZKMStdin, reduce::ZKMReduceProof};
use zkm_primitives::{io::ZKMPublicValues, poseidon2_hash};

use zkm_recursion_circuit::machine::compress_jagged::ZKMCompressWitnessValues;
use zkm_recursion_circuit::machine::core_jagged::ZKMCoreWitnessValues;
use zkm_recursion_circuit::machine::deferred_jagged::ZKMDeferredWitnessValues;

use zkm_recursion_gnark_ffi::proof::{Groth16Bn254Proof, PlonkBn254Proof};

use thiserror::Error;
use zkm_pcs::{ShardProof, StarkGenericConfig, StarkProvingKey, StarkVerifyingKey, DIGEST_SIZE};

use crate::{
    utils::{koalabears_to_bn254, words_to_bytes_be},
    CompressedSC, CoreSC, InnerSC,
};

/// The information necessary to generate a proof for a given MIPS program.
#[derive(Clone, Serialize, Deserialize)]
pub struct ZKMProvingKey {
    pub pk: StarkProvingKey<CoreSC>,
    pub elf: Vec<u8>,
    /// Verifying key is also included as we need it for recursion
    pub vk: ZKMVerifyingKey,
}

/// The information necessary to verify a proof for a given MIPS program.
#[derive(Clone, Serialize, Deserialize)]
pub struct ZKMVerifyingKey {
    pub vk: StarkVerifyingKey<CoreSC>,
}

/// A trait for keys that can be hashed into a digest.
pub trait HashableKey {
    /// Hash the key into a digest of KoalaBear elements.
    fn hash_koalabear(&self) -> [KoalaBear; DIGEST_SIZE];

    /// Hash the key into a digest of  u32 elements.
    fn hash_u32(&self) -> [u32; DIGEST_SIZE];

    fn hash_bn254(&self) -> Bn254 {
        koalabears_to_bn254(&self.hash_koalabear())
    }

    fn bytes32(&self) -> String {
        let vkey_digest_bn254 = self.hash_bn254();
        format!("0x{:0>64}", vkey_digest_bn254.as_canonical_biguint().to_str_radix(16))
    }

    /// Hash the key into a digest of bytes elements.
    fn hash_bytes(&self) -> [u8; DIGEST_SIZE * 4] {
        words_to_bytes_be(&self.hash_u32())
    }
}

impl HashableKey for ZKMVerifyingKey {
    fn hash_koalabear(&self) -> [KoalaBear; DIGEST_SIZE] {
        self.vk.hash_koalabear()
    }

    fn hash_u32(&self) -> [u32; DIGEST_SIZE] {
        self.vk.hash_u32()
    }
}

impl<SC: StarkGenericConfig<Val = KoalaBear>> HashableKey for StarkVerifyingKey<SC>
where
    <SC::Pcs as Pcs<SC::Challenge, SC::Challenger>>::Commitment:
        std::borrow::Borrow<[[KoalaBear; DIGEST_SIZE]]>,
{
    fn hash_koalabear(&self) -> [KoalaBear; DIGEST_SIZE] {
        let mut inputs: Vec<KoalaBear> = Vec::with_capacity(DIGEST_SIZE + 1);
        let cap: &[[KoalaBear; DIGEST_SIZE]] = self.commit.borrow();
        inputs.extend(&cap[0]);
        inputs.push(self.pc_start);

        poseidon2_hash(inputs)
    }

    fn hash_u32(&self) -> [u32; 8] {
        self.hash_koalabear()
            .into_iter()
            .map(|n| n.as_canonical_u32())
            .collect::<Vec<_>>()
            .try_into()
            .unwrap()
    }
}

/// A proof of a MIPS ELF execution with given inputs and outputs.
#[derive(Serialize, Deserialize, Clone)]
#[serde(bound(serialize = "P: Serialize"))]
#[serde(bound(deserialize = "P: DeserializeOwned"))]
pub struct ZKMProofWithMetadata<P: Clone> {
    pub proof: P,
    pub stdin: ZKMStdin,
    pub public_values: ZKMPublicValues,
    pub cycles: u64,
}

impl<P: Serialize + DeserializeOwned + Clone> ZKMProofWithMetadata<P> {
    pub fn save(&self, path: impl AsRef<Path>) -> Result<()> {
        bincode::serialize_into(File::create(path).expect("failed to open file"), self)
            .map_err(Into::into)
    }

    pub fn load(path: impl AsRef<Path>) -> Result<Self> {
        bincode::deserialize_from(File::open(path).expect("failed to open file"))
            .map_err(Into::into)
    }
}

impl<P: std::fmt::Debug + Clone> std::fmt::Debug for ZKMProofWithMetadata<P> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ZKMProofWithMetadata").field("proof", &self.proof).finish()
    }
}

/// A proof of a Ziren program without any wrapping.
pub type ZKMCoreProof = ZKMProofWithMetadata<ZKMCoreProofData>;

/// A Ziren proof that has been recursively reduced into a single proof. This proof can be verified
/// within Ziren programs.
pub type ZKMReducedProof = ZKMProofWithMetadata<ZKMReducedProofData>;

/// A Ziren proof that has been wrapped into a single PLONK proof and can be verified onchain.
pub type ZKMPlonkBn254Proof = ZKMProofWithMetadata<ZKMPlonkBn254ProofData>;

/// A Ziren proof that has been wrapped into a single Groth16 proof and can be verified onchain.
pub type ZKMGroth16Bn254Proof = ZKMProofWithMetadata<ZKMGroth16Bn254ProofData>;

/// A Ziren proof that has been wrapped into a single proof and can be verified onchain.
pub type ZKMProof = ZKMProofWithMetadata<ZKMBn254ProofData>;

/// A core proof: the shard proofs, then the global proofs, which prove the
/// lookups that cross shards and each open the global rounds of one or
/// several shards.
#[derive(Serialize, Deserialize, Clone)]
pub struct ZKMCoreProofData(
    pub Vec<ShardProof<CoreSC>>,
    #[serde(default)] pub Vec<ShardProof<CoreSC>>,
);

impl ZKMCoreProofData {
    /// The proof as one list, the shard proofs followed by the global proofs.
    pub fn into_proof_list(self) -> Vec<ShardProof<CoreSC>> {
        let Self(mut proofs, global_proofs) = self;
        proofs.extend(global_proofs);
        proofs
    }

    /// The proof [`Self::into_proof_list`] listed: a global proof is told
    /// from a shard proof by its empty public values.
    pub fn from_proof_list(mut proofs: Vec<ShardProof<CoreSC>>) -> Self {
        let shards =
            proofs.iter().position(|proof| proof.public_values.is_empty()).unwrap_or(proofs.len());
        let global_proofs = proofs.split_off(shards);
        Self(proofs, global_proofs)
    }
}

#[derive(Serialize, Deserialize, Clone)]
pub struct ZKMReducedProofData(pub ShardProof<InnerSC>);

#[derive(Serialize, Deserialize, Clone)]
pub struct ZKMPlonkBn254ProofData(pub PlonkBn254Proof);

#[derive(Serialize, Deserialize, Clone)]
pub struct ZKMGroth16Bn254ProofData(pub Groth16Bn254Proof);

#[derive(Serialize, Deserialize, Clone)]
pub enum ZKMBn254ProofData {
    Plonk(PlonkBn254Proof),
    Groth16(Groth16Bn254Proof),
}

impl ZKMBn254ProofData {
    pub fn get_proof_system(&self) -> ProofSystem {
        match self {
            ZKMBn254ProofData::Plonk(_) => ProofSystem::Plonk,
            ZKMBn254ProofData::Groth16(_) => ProofSystem::Groth16,
        }
    }

    pub fn get_raw_proof(&self) -> &str {
        match self {
            ZKMBn254ProofData::Plonk(proof) => &proof.raw_proof,
            ZKMBn254ProofData::Groth16(proof) => &proof.raw_proof,
        }
    }
}

#[derive(Debug, Default, Clone, ValueEnum, PartialEq, Eq)]
pub enum ProverMode {
    #[default]
    Cpu,
    Cuda,
    Network,
    #[value(skip)]
    Mock,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ProofSystem {
    Plonk,
    Groth16,
}

impl ProofSystem {
    pub fn as_str(&self) -> &'static str {
        match self {
            ProofSystem::Plonk => "Plonk",
            ProofSystem::Groth16 => "Groth16",
        }
    }
}

/// A proof that can be reduced along with other proofs into one proof.
#[derive(Serialize, Deserialize, Clone)]
pub enum ZKMReduceProofWrapper {
    Core(ZKMReduceProof<CoreSC>),
    Recursive(ZKMReduceProof<InnerSC>),
}

#[derive(Error, Debug)]
pub enum ZKMRecursionProverError {
    #[error("Runtime error: {0}")]
    RuntimeError(String),
    #[error("Generate traces error")]
    TracesGenerationError,
    #[error("Generate dependencies error")]
    DependenciesGenerationError,
    #[cfg(feature = "binary")]
    #[error("Binary stage error: {0}")]
    BinaryStage(String),
    /// The wrap keys of this prover were built for another wrap program.
    #[error("wrap program mismatch: the wrap keys are of program {cached}, not {requested}")]
    WrapProgramMismatch { cached: String, requested: String },
}

/// A recursion vk whose KoalaBear digest `digest` is not one of the
/// `map_size` keys of the vk allowlist.
#[derive(Error, Debug, Clone, PartialEq, Eq)]
#[error("vk not allowed: {digest:?} (map_size={map_size})")]
pub struct VkNotAllowed {
    pub digest: [u32; 8],
    pub map_size: usize,
}

impl From<VkNotAllowed> for ZKMRecursionProverError {
    fn from(e: VkNotAllowed) -> Self {
        Self::RuntimeError(e.to_string())
    }
}

#[allow(clippy::large_enum_variant)]
pub enum ZKMCircuitWitness {
    /// jagged-shape normalize input — consumes `JaggedShardProof`s from
    /// the core prover (carried on `ShardProof.jagged_shard_proof`).
    /// Dispatches to `build_normalize_program` during compress.
    CoreJagged(ZKMCoreWitnessValues<CoreSC>),
    /// A global proof of the core prover. Dispatches to
    /// `build_global_round_program`.
    GlobalJagged(zkm_recursion_circuit::machine::ZKMGlobalRoundWitnessValues<CoreSC>),
    /// jagged-shape compose input — tree-reduction layer.
    /// Dispatches to `build_compose_program`.
    ComposeJagged(ZKMCompressWitnessValues<InnerSC>),
    /// jagged-shape deferred input — verifies already-recursed deferred
    /// branches. Dispatches to `build_deferred_program`.
    DeferredJagged(ZKMDeferredWitnessValues<CompressedSC>),
}
