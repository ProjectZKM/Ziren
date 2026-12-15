use p3_field::PrimeField32;
use p3_koala_bear::KoalaBear;
use serde::{Deserialize, Serialize};
use zkm_pcs::{ShardProof, StarkGenericConfig, StarkProvingKey, StarkVerifyingKey, DIGEST_SIZE};

use super::CoreSC;
pub use crate::types::{
    HashableKey, ProofSystem, ProverMode, ZKMBn254ProofData, ZKMGroth16Bn254Proof,
    ZKMGroth16Bn254ProofData, ZKMPlonkBn254Proof, ZKMPlonkBn254ProofData, ZKMProof,
    ZKMProofWithMetadata, ZKMRecursionProverError,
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

impl HashableKey for ZKMVerifyingKey {
    fn hash_koalabear(&self) -> [KoalaBear; DIGEST_SIZE] {
        <CoreSC as RingDigests>::vk_public_digest(&self.vk)
    }

    fn hash_u32(&self) -> [u32; DIGEST_SIZE] {
        self.hash_koalabear().map(|n| n.as_canonical_u32())
    }
}

/// A proof of a Ziren program without any wrapping.
pub type ZKMCoreProof = ZKMProofWithMetadata<ZKMCoreProofData>;

/// A core proof: the shard proofs, then the global proofs, which prove the
/// lookups that cross shards and each open the global rounds of one or
/// several shards.
#[derive(Serialize, Deserialize, Clone)]
pub struct ZKMCoreProofData(
    pub Vec<ShardProof<CoreSC>>,
    #[serde(default)] pub Vec<ShardProof<CoreSC>>,
);

impl ZKMCoreProofData {
    /// Write both shard and global proofs to a JSON file.
    pub fn save(&self, path: &str) -> std::io::Result<()> {
        std::fs::write(path, serde_json::to_vec(self)?)
    }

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

/// A first-layer leaf witness of the binary or word compress tree: either a
/// global-round proof (unwinding the global hash chain before the shards) or
/// a core shard batch (winding the global hash chain forward).
#[allow(clippy::large_enum_variant)]
#[derive(Clone)]
pub enum ZKMLeafWitness {
    Global(zkm_recursion_circuit::machine::ZKMGlobalRoundWitnessValues<CoreSC>),
    Core(zkm_recursion_circuit::machine::ZKMCoreWitnessValues<CoreSC>),
}

impl ZKMLeafWitness {
    /// The verifier shape key, separated by leaf kind.
    pub fn shape_key(&self) -> u64 {
        match self {
            Self::Global(input) => input.shape_key() ^ 0x676c_6f62_616c_5f72,
            Self::Core(input) => input.shape_key(),
        }
    }

    /// Set the verifying-key root shared by all leaves of the compression tree.
    pub fn set_vk_root(&mut self, vk_root: [KoalaBear; DIGEST_SIZE]) {
        match self {
            Self::Global(input) => input.vk_root = vk_root,
            Self::Core(input) => input.vk_root = vk_root,
        }
    }
}

/// A binary leaf: the normalize program it executes, the digest it commits
/// to, and the proof of the recursion machine over bits.
pub struct BinaryLeafProof {
    /// The normalize program, which fixes the machine and its keys.
    pub program: std::sync::Arc<zkm_recursion_core::RecursionProgram<p3_koala_bear::KoalaBear>>,
    /// The digest the program commits to: the stage's public values.
    pub digest: [u32; zkm_recursion_core::DIGEST_SIZE],
    /// The public values the digest is of, as canonical elements.
    pub public_values: Vec<u32>,
    /// The proof.
    pub proof: zkm_binary_stark::config::MachineProof,
}

/// What a ring hashes on the host as its circuit hashes it in-ring: the
/// digests of verifying keys and of public values.
pub trait RingDigests:
    StarkGenericConfig<Val = KoalaBear> + zkm_recursion_circuit::hash::FieldHasher<KoalaBear>
{
    /// The key's digest, which keys the recursion key map and its tree.
    fn vk_map_digest(
        vk: &StarkVerifyingKey<Self>,
    ) -> <Self as zkm_recursion_circuit::hash::FieldHasher<KoalaBear>>::Digest;

    /// A digest as the eight elements the public values carry: the digest
    /// itself for an eight-element digest, its root felts for a Blake3 one.
    fn public_felts(
        digest: <Self as zkm_recursion_circuit::hash::FieldHasher<KoalaBear>>::Digest,
    ) -> [KoalaBear; DIGEST_SIZE];

    /// The key's digest as the eight elements the public values carry.
    fn vk_public_digest(vk: &StarkVerifyingKey<Self>) -> [KoalaBear; DIGEST_SIZE] {
        Self::public_felts(Self::vk_map_digest(vk))
    }

    /// The hash of `values` as the eight elements of a public values digest.
    fn hash_public_felts(&self, values: &[KoalaBear]) -> [KoalaBear; DIGEST_SIZE];
}

impl<const P: u8> RingDigests for zkm_pcs::koala_bear_poseidon2::KoalaBearPoseidon2Ring<P> {
    fn vk_map_digest(vk: &StarkVerifyingKey<Self>) -> [KoalaBear; DIGEST_SIZE] {
        vk.hash_koalabear()
    }

    fn public_felts(digest: [KoalaBear; DIGEST_SIZE]) -> [KoalaBear; DIGEST_SIZE] {
        digest
    }

    fn hash_public_felts(&self, values: &[KoalaBear]) -> [KoalaBear; DIGEST_SIZE] {
        use p3_symmetric::CryptographicHasher;
        zkm_pcs::InnerHash::new(self.perm.clone()).hash_slice(values)
    }
}

impl RingDigests for zkm_pcs::KoalaBearBlake3 {
    fn vk_map_digest(
        vk: &StarkVerifyingKey<Self>,
    ) -> [KoalaBear; zkm_recursion_circuit::blake3_circuit::DIGEST_LIMBS] {
        zkm_recursion_circuit::blake3_circuit::vk_digest(vk)
    }

    fn public_felts(
        digest: [KoalaBear; zkm_recursion_circuit::blake3_circuit::DIGEST_LIMBS],
    ) -> [KoalaBear; DIGEST_SIZE] {
        zkm_pcs::kb31_blake3::root_felts(&zkm_recursion_circuit::blake3_circuit::limbs_digest(
            &digest,
        ))
    }

    fn hash_public_felts(&self, values: &[KoalaBear]) -> [KoalaBear; DIGEST_SIZE] {
        use p3_symmetric::CryptographicHasher;
        let bytes = values.iter().flat_map(|v| v.as_canonical_u32().to_le_bytes());
        let digest: [u8; 32] = p3_blake3::Blake3.hash_iter(bytes);
        zkm_pcs::kb31_blake3::root_felts(&digest)
    }
}

/// A verifying key's digest under its ring, as the recursion key map knows it.
pub trait RingVkDigest {
    /// The ring's digest of the key.
    type Digest;

    fn ring_digest(&self) -> Self::Digest;
}

impl<SC: RingDigests> RingVkDigest for StarkVerifyingKey<SC> {
    type Digest = <SC as zkm_recursion_circuit::hash::FieldHasher<KoalaBear>>::Digest;

    fn ring_digest(&self) -> Self::Digest {
        SC::vk_map_digest(self)
    }
}

impl RingVkDigest for ZKMVerifyingKey {
    type Digest = <CoreSC as zkm_recursion_circuit::hash::FieldHasher<KoalaBear>>::Digest;

    fn ring_digest(&self) -> Self::Digest {
        CoreSC::vk_map_digest(&self.vk)
    }
}
