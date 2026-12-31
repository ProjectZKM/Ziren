use std::fmt::Debug;

use rayon::prelude::*;

use p3_field::Field;
use p3_util::{reverse_bits_len, reverse_slice_index_bits};
use serde::{Deserialize, Serialize};
use zkm_core_machine::utils::log2_strict_usize;
use zkm_recursion_compiler::ir::Builder;

use crate::{
    hash::{FieldHasher, FieldHasherVariable},
    stark::MerkleProofVariable,
    CircuitConfig,
};

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(bound(serialize = "HV::Digest: Serialize"))]
#[serde(bound(deserialize = "HV::Digest: Deserialize<'de>"))]
pub struct MerkleTree<F: Field, HV: FieldHasher<F>> {
    /// The height of the tree, not counting the root layer. This is the same as the logarithm of the
    /// number of leaves.
    pub height: usize,

    /// All the layers but the root. If there are `n` leaves where `n` is a power of 2, there are
    /// `2n - 2` elements in this vector. The leaves are at the beginning of the vector.
    pub digest_layers: Vec<HV::Digest>,
}
pub struct VcsError;

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(bound(serialize = "HV::Digest: Serialize"))]
#[serde(bound(deserialize = "HV::Digest: Deserialize<'de>"))]
pub struct MerkleProof<F: Field, HV: FieldHasher<F>> {
    pub index: usize,
    pub path: Vec<HV::Digest>,
}

impl Debug for VcsError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "VcsError")
    }
}

impl<F: Field, HV: FieldHasher<F>> MerkleTree<F, HV> {
    pub fn commit(leaves: Vec<HV::Digest>) -> (HV::Digest, Self) {
        assert!(!leaves.is_empty());
        let new_len = leaves.len().next_power_of_two();
        let height = log2_strict_usize(new_len);

        let (new_len, height) = if new_len < 2 { (2, 1) } else { (new_len, height) };

        let mut digest_layers = Vec::with_capacity(2 * new_len - 2);

        let mut last_layer = leaves;
        let old_len = last_layer.len();
        for _ in old_len..new_len {
            last_layer.push(HV::Digest::default());
        }

        reverse_slice_index_bits(&mut last_layer);

        digest_layers.extend(last_layer.iter());

        for _ in 0..height - 1 {
            let mut next_layer = Vec::with_capacity(last_layer.len() / 2);
            last_layer
                .par_chunks_exact(2)
                .map(|chunk| {
                    let [left, right] = chunk.try_into().unwrap();
                    HV::constant_compress([left, right])
                })
                .collect_into_vec(&mut next_layer);
            digest_layers.extend(next_layer.iter());

            last_layer = next_layer;
        }

        debug_assert_eq!(digest_layers.len(), 2 * new_len - 2);

        let root = HV::constant_compress([last_layer[0], last_layer[1]]);
        (root, Self { height, digest_layers })
    }

    pub fn open(&self, index: usize) -> (HV::Digest, MerkleProof<F, HV>) {
        let mut path = Vec::with_capacity(self.height);
        let mut bit_rev_index = reverse_bits_len(index, self.height);
        let value = self.digest_layers[bit_rev_index];

        let mut offset = 0;
        for i in 0..self.height {
            let sibling = if bit_rev_index.is_multiple_of(2) {
                self.digest_layers[offset + bit_rev_index + 1]
            } else {
                self.digest_layers[offset + bit_rev_index - 1]
            };
            path.push(sibling);
            bit_rev_index >>= 1;

            offset += 1 << (self.height - i);
        }
        debug_assert_eq!(path.len(), self.height);
        (value, MerkleProof { index, path })
    }

    pub fn verify(
        proof: MerkleProof<F, HV>,
        value: HV::Digest,
        commitment: HV::Digest,
    ) -> Result<(), VcsError> {
        let MerkleProof { index, path } = proof;

        let mut value = value;

        let mut index = reverse_bits_len(index, path.len());

        for sibling in path {
            let new_pair =
                if index.is_multiple_of(2) { [value, sibling] } else { [sibling, value] };
            value = HV::constant_compress(new_pair);
            index >>= 1;
        }
        if value == commitment {
            Ok(())
        } else {
            Err(VcsError)
        }
    }
}

pub fn verify<C: CircuitConfig, HV: FieldHasherVariable<C>>(
    builder: &mut Builder<C>,
    proof: MerkleProofVariable<C, HV>,
    value: HV::DigestVariable,
    commitment: HV::DigestVariable,
) {
    let mut value = value;
    for (sibling, bit) in proof.path.iter().zip(proof.index.iter().rev()) {
        let sibling = *sibling;

        let new_pair = HV::select_chain_digest(builder, *bit, [value, sibling]);
        value = HV::compress(builder, new_pair);
    }
    HV::assert_digest_eq(builder, value, commitment);
}

#[cfg(test)]
mod tests {
    use itertools::Itertools;
    use p3_field::PrimeCharacteristicRing;
    use p3_koala_bear::KoalaBear;
    use p3_util::log2_ceil_usize;
    use rand::{rngs::StdRng, Rng, SeedableRng};

    use zkm_pcs::koala_bear_poseidon2::KoalaBearPoseidon2;
    use zkm_recursion_compiler::{
        config::InnerConfig,
        ir::{Builder, Felt},
    };
    use zkm_recursion_core::DIGEST_SIZE;

    use crate::{
        merkle_tree::{verify, MerkleTree},
        stark::MerkleProofVariable,
        utils::tests::run_test_recursion,
        CircuitConfig,
    };
    type C = InnerConfig;
    type F = KoalaBear;
    type HV = KoalaBearPoseidon2;

    #[test]
    fn test_merkle_tree_inner() {
        let mut rng = StdRng::seed_from_u64(0xDEAD_BEEF);
        let mut builder = Builder::<InnerConfig>::default();
        for _ in 0..5 {
            for j in 2..20 {
                let leaves: Vec<[F; DIGEST_SIZE]> = (0..j)
                    .map(|_| std::array::from_fn(|_| F::from_u64(rng.gen::<u64>())))
                    .collect();
                let (root, tree) = MerkleTree::<KoalaBear, HV>::commit(leaves.to_vec());
                for (i, leaf) in leaves.iter().enumerate() {
                    let (_, proof) = MerkleTree::<KoalaBear, HV>::open(&tree, i);
                    MerkleTree::<KoalaBear, HV>::verify(proof.clone(), *leaf, root).unwrap();
                    let (value_variable, path_variable): ([Felt<_>; 8], Vec<[Felt<_>; 8]>) = (
                        std::array::from_fn(|i| builder.constant(leaf[i])),
                        proof
                            .path
                            .iter()
                            .map(|x| std::array::from_fn(|i| builder.constant(x[i])))
                            .collect_vec(),
                    );

                    let index_var = builder.constant(KoalaBear::from_usize(i));
                    let index_bits = C::num2bits(&mut builder, index_var, log2_ceil_usize(j));
                    let root_variable: [Felt<_>; 8] =
                        root.iter().map(|x| builder.constant(*x)).collect_vec().try_into().unwrap();

                    let proof_variable = MerkleProofVariable::<InnerConfig, KoalaBearPoseidon2> {
                        index: index_bits,
                        path: path_variable,
                    };

                    verify::<InnerConfig, KoalaBearPoseidon2>(
                        &mut builder,
                        proof_variable,
                        value_variable,
                        root_variable,
                    );
                }
            }
        }

        run_test_recursion(builder.into_operations(), std::iter::empty());
    }

    /// Whether the membership check of `value` under `root` runs, with the
    /// index bits and the path read from the witness.
    fn membership_runs(
        bits: Vec<F>,
        path: Vec<[F; DIGEST_SIZE]>,
        value: [F; DIGEST_SIZE],
        root: [F; DIGEST_SIZE],
    ) -> bool {
        let mut builder = Builder::<InnerConfig>::default();
        let mut stream: Vec<crate::witness::WitnessBlock<InnerConfig>> = vec![];
        let index = bits
            .iter()
            .map(|bit| {
                stream.push((*bit).into());
                C::read_bit(&mut builder)
            })
            .collect_vec();
        let path = path
            .iter()
            .map(|digest| {
                std::array::from_fn(|i| {
                    stream.push(digest[i].into());
                    C::read_felt(&mut builder)
                })
            })
            .collect_vec();
        let value: [Felt<_>; DIGEST_SIZE] = std::array::from_fn(|i| builder.constant(value[i]));
        let root: [Felt<_>; DIGEST_SIZE] = std::array::from_fn(|i| builder.constant(root[i]));
        verify::<InnerConfig, KoalaBearPoseidon2>(
            &mut builder,
            MerkleProofVariable { index, path },
            value,
            root,
        );

        let mut compiler = zkm_recursion_compiler::circuit::AsmCompiler::<InnerConfig>::default();
        let program = std::sync::Arc::new(compiler.compile(builder.into_operations()));
        let mut runtime = zkm_recursion_core::Runtime::<F, zkm_pcs::InnerChallenge, _>::new(
            program,
            KoalaBearPoseidon2::default().perm.clone(),
        );
        runtime.witness_stream.extend(stream);
        runtime.run().is_ok()
    }

    /// A tree padded with zero leaves has two of them side by side. With an
    /// index bit of one half and the sibling `-leaf`, both inputs of the first
    /// hash are zero for any `leaf`, and the rest of an honest path of a zero
    /// leaf leads to the root. The bit is rejected.
    #[test]
    fn an_index_bit_of_one_half_is_rejected() {
        use p3_field::Field;

        let mut leaves: Vec<[F; DIGEST_SIZE]> =
            (1..=2).map(|k| std::array::from_fn(|i| F::from_usize(100 * k + i))).collect();
        leaves.resize(8, [F::ZERO; DIGEST_SIZE]);
        let (root, tree) = MerkleTree::<KoalaBear, HV>::commit(leaves);
        let bits = |index: usize| -> Vec<F> {
            (0..tree.height).map(|i| F::from_usize((index >> i) & 1)).collect()
        };

        let (leaf, proof) = MerkleTree::<KoalaBear, HV>::open(&tree, 1);
        assert!(membership_runs(bits(1), proof.path, leaf, root));

        let (zero, proof) = MerkleTree::<KoalaBear, HV>::open(&tree, 2);
        assert_eq!((zero, proof.path[0]), ([F::ZERO; DIGEST_SIZE], [F::ZERO; DIGEST_SIZE]));
        let forged: [F; DIGEST_SIZE] = std::array::from_fn(|i| F::from_usize(1000 + i));
        let mut index = bits(2);
        *index.last_mut().unwrap() = F::TWO.inverse();
        let mut path = proof.path;
        path[0] = forged.map(|x| -x);
        assert!(!membership_runs(index, path, forged, root));
    }
}
