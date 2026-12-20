extern crate alloc;

use alloc::collections::BTreeMap;
use alloc::fmt::Debug;
use alloc::vec;
use alloc::vec::Vec;
use core::borrow::Borrow;
use core::iter::repeat;
use itertools::Itertools;

use once_cell::sync::Lazy;
use p3_field::{Field, PrimeCharacteristicRing};
use p3_koala_bear::KoalaBear;
use p3_symmetric::{CryptographicHasher, Permutation};
use p3_util::{log2_strict_usize, reverse_slice_index_bits};
#[cfg(feature = "parallel")]
use rayon::iter::IndexedParallelIterator;
#[cfg(feature = "parallel")]
use rayon::iter::ParallelIterator;
#[cfg(feature = "parallel")]
use rayon::slice::ParallelSlice;
use serde::{Deserialize, Serialize};
use zkm_pcs::{
    inner_perm, koala_bear_poseidon2::MyHash as InnerHash, MachineProof, MachineVerificationError,
    StarkGenericConfig, DIGEST_SIZE,
};
use zkm_recursion_core::air::{RecursionPublicValues, NUM_PV_ELMS_TO_HASH};
use zkm_recursion_core::machine::RecursionAir;

use super::{CompressedSC, HashableKey, ZKMReduceProof, ZKMVerifyingKey};

const COMPRESS_DEGREE: usize = 3;
pub type CompressAir<F> = RecursionAir<F, COMPRESS_DEGREE>;

/// The allowlist tree height the recursion programs bake in; one definition,
/// shared with the prover, so the root recomputed here is the root the proof
/// carries.
pub use zkm_recursion_core::VK_MERKLE_TREE_HEIGHT;

pub static VK_MAP: Lazy<&'static [u8]> = Lazy::new(|| {
    #[cfg(feature = "dummy-vk-map")]
    {
        include_bytes!(concat!(env!("CARGO_MANIFEST_DIR"), "/../prover/dummy_vk_map.bin"))
    }

    #[cfg(not(feature = "dummy-vk-map"))]
    {
        include_bytes!(concat!(env!("CARGO_MANIFEST_DIR"), "/../prover/vk_map.bin"))
    }
});

struct NativeVkState {
    #[cfg(not(feature = "dummy-vk-map"))]
    allowed_vk_map: BTreeMap<[KoalaBear; DIGEST_SIZE], usize>,
    recursion_vk_root: [KoalaBear; DIGEST_SIZE],
}

static NATIVE_VK_STATE: Lazy<NativeVkState> = Lazy::new(|| {
    let allowed_vk_map: BTreeMap<[KoalaBear; DIGEST_SIZE], usize> =
        bincode::deserialize(&VK_MAP).unwrap();
    let mut leaves: Vec<[KoalaBear; DIGEST_SIZE]> = allowed_vk_map.keys().copied().collect();
    assert!(
        leaves.len() <= (1 << VK_MERKLE_TREE_HEIGHT),
        "vk_map exceeds the fixed merkle capacity"
    );
    leaves.resize(1 << VK_MERKLE_TREE_HEIGHT, [KoalaBear::ZERO; DIGEST_SIZE]);
    let (recursion_vk_root, _merkle_tree) = MerkleTree::<KoalaBear, CompressedSC>::commit(leaves);
    NativeVkState {
        #[cfg(not(feature = "dummy-vk-map"))]
        allowed_vk_map,
        recursion_vk_root,
    }
});

/// Lightweight compressed STARK verification reusing Ziren's native compress machine,
/// recursion public-value digest, completion flag, and application VK digest checks,
/// without loading `vk_map.bin` or rebuilding the recursion VK Merkle tree.
pub(crate) fn verify_stark_compressed_proof_lightweight(
    expected_vkey_hash: [KoalaBear; DIGEST_SIZE],
    proof: &ZKMReduceProof<CompressedSC>,
) -> Result<(), MachineVerificationError<CompressedSC>> {
    let compress_machine = CompressAir::compress_machine(CompressedSC::default());
    let ZKMReduceProof { vk: compress_vk, proof } = proof;

    if proof.public_values.len() != zkm_recursion_core::air::RECURSIVE_PROOF_NUM_PV_ELTS {
        return Err(MachineVerificationError::InvalidPublicValues(
            "recursion public values have the wrong length",
        ));
    }
    let public_values: &RecursionPublicValues<_> = proof.public_values.as_slice().borrow();
    if !is_recursion_public_values_valid(compress_machine.config(), public_values) {
        return Err(MachineVerificationError::InvalidPublicValues(
            "recursion public values are invalid",
        ));
    }

    if public_values.is_complete != KoalaBear::ONE {
        return Err(MachineVerificationError::InvalidPublicValues("is_complete is not 1"));
    }

    if public_values.zkm_vk_digest != expected_vkey_hash {
        return Err(MachineVerificationError::InvalidPublicValues("Ziren vk hash mismatch"));
    }

    let mut challenger = compress_machine.config().challenger();
    let machine_proof = MachineProof::from_shards(vec![proof.clone()]);
    compress_machine.verify(compress_vk, &machine_proof, &mut challenger)?;

    Ok(())
}

pub(crate) fn verify_stark_compressed_proof(
    vk: &ZKMVerifyingKey,
    proof: &ZKMReduceProof<CompressedSC>,
) -> Result<(), MachineVerificationError<CompressedSC>> {
    let state = &*NATIVE_VK_STATE;

    #[cfg(not(feature = "dummy-vk-map"))]
    if !state.allowed_vk_map.contains_key(&proof.vk.hash_koalabear()) {
        return Err(MachineVerificationError::InvalidVerificationKey);
    }

    if proof.proof.public_values.len() != zkm_recursion_core::air::RECURSIVE_PROOF_NUM_PV_ELTS {
        return Err(MachineVerificationError::InvalidPublicValues(
            "recursion public values have the wrong length",
        ));
    }
    let public_values: &RecursionPublicValues<_> = proof.proof.public_values.as_slice().borrow();
    if public_values.vk_root != state.recursion_vk_root {
        return Err(MachineVerificationError::InvalidPublicValues("vk_root mismatch"));
    }

    verify_stark_compressed_proof_lightweight(vk.vk.hash_koalabear(), proof)
}

/// Check if the digest of the public values is correct.
fn is_recursion_public_values_valid(
    config: &CompressedSC,
    public_values: &RecursionPublicValues<KoalaBear>,
) -> bool {
    let expected_digest = recursion_public_values_digest(config, public_values);
    for (value, expected) in public_values.digest.iter().copied().zip_eq(expected_digest) {
        if value != expected {
            return false;
        }
    }
    true
}

/// Compute the digest of the public values.
pub(crate) fn recursion_public_values_digest(
    config: &CompressedSC,
    public_values: &RecursionPublicValues<KoalaBear>,
) -> [KoalaBear; 8] {
    let hash = InnerHash::new(config.perm.clone());
    let pv_array = public_values.as_array();
    hash.hash_slice(&pv_array[0..NUM_PV_ELMS_TO_HASH])
}

pub(crate) trait FieldHasher<F: Field> {
    type Digest: Copy + Default + Eq + Ord + Copy + Debug + Send + Sync;

    fn constant_compress(input: [Self::Digest; 2]) -> Self::Digest;
}

impl FieldHasher<KoalaBear> for CompressedSC {
    type Digest = [KoalaBear; DIGEST_SIZE];

    fn constant_compress(input: [Self::Digest; 2]) -> Self::Digest {
        let mut pre_iter = input.into_iter().flatten().chain(repeat(KoalaBear::ZERO));
        let mut pre = core::array::from_fn(move |_| pre_iter.next().unwrap());
        (inner_perm()).permute_mut(&mut pre);
        pre[..DIGEST_SIZE].try_into().unwrap()
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(bound(serialize = "HV::Digest: Serialize"))]
#[serde(bound(deserialize = "HV::Digest: Deserialize<'de>"))]
pub(crate) struct MerkleTree<F: Field, HV: FieldHasher<F>> {
    /// The height of the tree, not counting the root layer. This is the same as the logarithm of the
    /// number of leaves.
    pub height: usize,

    /// All the layers but the root. If there are `n` leaves where `n` is a power of 2, there are
    /// `2n - 2` elements in this vector. The leaves are at the beginning of the vector.
    pub digest_layers: Vec<HV::Digest>,
}

impl<F: Field, HV: FieldHasher<F>> MerkleTree<F, HV> {
    pub fn commit(leaves: Vec<HV::Digest>) -> (HV::Digest, Self) {
        assert!(!leaves.is_empty());
        let new_len = leaves.len().next_power_of_two();
        let height = log2_strict_usize(new_len);

        let mut digest_layers = Vec::with_capacity(2 * new_len - 2);

        let mut last_layer = leaves;
        let old_len = last_layer.len();
        for _ in old_len..new_len {
            last_layer.push(HV::Digest::default());
        }

        reverse_slice_index_bits(&mut last_layer);

        digest_layers.extend(last_layer.iter());

        for _ in 0..height - 1 {
            #[cfg(feature = "parallel")]
            let next_layer = {
                let mut next = Vec::with_capacity(last_layer.len() / 2);
                last_layer
                    .par_chunks_exact(2)
                    .map(|chunk| {
                        let [left, right] = chunk.try_into().unwrap();
                        HV::constant_compress([left, right])
                    })
                    .collect_into_vec(&mut next);
                next
            };
            #[cfg(not(feature = "parallel"))]
            let next_layer: Vec<HV::Digest> = last_layer
                .chunks_exact(2)
                .map(|chunk| {
                    let [left, right] = chunk.try_into().unwrap();
                    HV::constant_compress([left, right])
                })
                .collect();
            digest_layers.extend(next_layer.iter());

            last_layer = next_layer;
        }

        debug_assert_eq!(digest_layers.len(), 2 * new_len - 2);

        let root = HV::constant_compress([last_layer[0], last_layer[1]]);
        (root, Self { height, digest_layers })
    }
}
