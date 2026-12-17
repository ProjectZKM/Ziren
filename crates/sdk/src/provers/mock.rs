#![allow(unused_variables)]
use hashbrown::HashMap;
use zkm_core_executor::{ZKMContext, ZKMReduceProof};
use zkm_core_machine::io::ZKMStdin;
use zkm_pcs::{shard_level::shard_proof::JaggedShardProof, ShardProof, StarkVerifyingKey};

use crate::{
    Prover, ShrinkProof, ShrinkSuite, ZKMProof, ZKMProofKind, ZKMProofWithPublicValues,
    ZKMProvingKey, ZKMVerificationError, ZKMVerifyingKey,
};
use anyhow::Result;
use p3_field::{PrimeCharacteristicRing, PrimeField};
use p3_koala_bear::KoalaBear;
use zkm_prover::{
    components::DefaultProverComponents,
    verify::{verify_groth16_bn254_public_inputs, verify_plonk_bn254_public_inputs},
    CompactShrink, DvSnarkBn254Proof, Groth16Bn254Proof, HashSuite, HashableKey, PlonkBn254Proof,
    ZKMProver,
};

use super::{ProofOpts, ProverType};

/// An implementation of [crate::ProverClient] that can generate mock proofs.
pub struct MockProver {
    pub(crate) prover: ZKMProver,
}

impl MockProver {
    /// Creates a new [MockProver].
    pub fn new() -> Self {
        let prover = ZKMProver::new();
        Self { prover }
    }
}

impl Prover<DefaultProverComponents> for MockProver {
    fn id(&self) -> ProverType {
        ProverType::Mock
    }

    fn setup(&self, elf: &[u8]) -> (ZKMProvingKey, ZKMVerifyingKey) {
        let (pk, _, _, vk) = self.prover.setup(elf);
        (pk, vk)
    }

    fn zkm_prover(&self) -> &ZKMProver {
        &self.prover
    }

    /// The mock shrink proof under `suite`, whatever the compressed proof:
    /// nothing is proven.
    fn shrink_compressed(
        &self,
        _reduced_proof: ZKMReduceProof<zkm_prover::CompressedSC>,
        suite: ShrinkSuite,
        _opts: zkm_pcs::ZKMProverOpts,
    ) -> Result<ShrinkProof> {
        Ok(mock_shrink_proof(suite))
    }

    fn prove_impl<'a>(
        &'a self,
        pk: &ZKMProvingKey,
        stdin: ZKMStdin,
        opts: ProofOpts,
        context: ZKMContext<'a>,
        kind: ZKMProofKind,
        _elf_id: Option<String>,
    ) -> Result<(ZKMProofWithPublicValues, u64)> {
        match kind {
            ZKMProofKind::Core => {
                let (public_values, _) = self.prover.execute(&pk.elf, &stdin, context)?;
                Ok((
                    ZKMProofWithPublicValues {
                        proof: ZKMProof::Core(vec![]),
                        public_values,
                        zkm_version: self.version().to_string(),
                    },
                    0,
                ))
            }
            ZKMProofKind::Compressed => {
                let (public_values, _) = self.prover.execute(&pk.elf, &stdin, context)?;

                let shard_proof = ShardProof {
                    public_values: vec![],
                    jagged_shard_proof: Box::new(JaggedShardProof::empty([KoalaBear::ZERO; 8], 0)),
                    global_chain_lane: 0,
                };

                let reduce_vk = StarkVerifyingKey {
                    commit: vec![[KoalaBear::ZERO; 8]].into(),
                    pc_start: KoalaBear::ZERO,
                    chip_information: vec![],
                    chip_ordering: HashMap::new(),
                };

                let proof = ZKMProof::Compressed(Box::new(ZKMReduceProof {
                    vk: reduce_vk,
                    proof: shard_proof,
                }));

                Ok((
                    ZKMProofWithPublicValues {
                        proof,
                        public_values,
                        zkm_version: self.version().to_string(),
                    },
                    0,
                ))
            }
            ZKMProofKind::Plonk => {
                let (public_values, _) = self.prover.execute(&pk.elf, &stdin, context)?;
                Ok((
                    ZKMProofWithPublicValues {
                        proof: ZKMProof::Plonk(PlonkBn254Proof {
                            public_inputs: [
                                pk.vk.hash_bn254().as_canonical_biguint().to_string(),
                                public_values.hash_bn254().to_string(),
                                "0".to_string(),
                            ],
                            encoded_proof: "".to_string(),
                            raw_proof: "".to_string(),
                            plonk_vkey_hash: [0; 32],
                        }),
                        public_values,
                        zkm_version: self.version().to_string(),
                    },
                    0,
                ))
            }
            ZKMProofKind::Groth16 => {
                let (public_values, _) = self.prover.execute(&pk.elf, &stdin, context)?;
                Ok((
                    ZKMProofWithPublicValues {
                        proof: ZKMProof::Groth16(Groth16Bn254Proof {
                            public_inputs: [
                                pk.vk.hash_bn254().as_canonical_biguint().to_string(),
                                public_values.hash_bn254().to_string(),
                                "0".to_string(),
                            ],
                            encoded_proof: "".to_string(),
                            raw_proof: "".to_string(),
                            groth16_vkey_hash: [0; 32],
                        }),
                        public_values,
                        zkm_version: self.version().to_string(),
                    },
                    0,
                ))
            }
            ZKMProofKind::DvSnark => {
                let (public_values, _) = self.prover.execute(&pk.elf, &stdin, context)?;
                Ok((
                    ZKMProofWithPublicValues {
                        proof: ZKMProof::DvSnark(DvSnarkBn254Proof {}),
                        public_values,
                        zkm_version: self.version().to_string(),
                    },
                    0,
                ))
            }
            ZKMProofKind::CompressToGroth16 => unreachable!(),
            ZKMProofKind::Shrink => {
                let (public_values, _) = self.prover.execute(&pk.elf, &stdin, context)?;
                Ok((
                    ZKMProofWithPublicValues {
                        proof: ZKMProof::Shrink(mock_shrink_proof(opts.shrink_suite)),
                        public_values,
                        zkm_version: self.version().to_string(),
                    },
                    0,
                ))
            }
        }
    }

    fn verify(
        &self,
        bundle: &ZKMProofWithPublicValues,
        vkey: &ZKMVerifyingKey,
    ) -> Result<(), ZKMVerificationError> {
        match &bundle.proof {
            ZKMProof::Plonk(PlonkBn254Proof { public_inputs, .. }) => {
                verify_plonk_bn254_public_inputs(vkey, &bundle.public_values, public_inputs)
                    .map_err(ZKMVerificationError::Plonk)
            }
            ZKMProof::Groth16(Groth16Bn254Proof { public_inputs, .. }) => {
                verify_groth16_bn254_public_inputs(vkey, &bundle.public_values, public_inputs)
                    .map_err(ZKMVerificationError::Groth16)
            }
            _ => Ok(()),
        }
    }
}

/// A shrink proof under `suite` with an empty key and an empty shard proof.
/// It proves nothing, and only the mock prover's `verify` accepts it.
fn mock_shrink_proof(suite: ShrinkSuite) -> ShrinkProof {
    fn empty<S: HashSuite>() -> Box<ZKMReduceProof<CompactShrink<S>>> {
        Box::new(ZKMReduceProof {
            vk: StarkVerifyingKey {
                commit: vec![[0u8; 32]].into(),
                pc_start: KoalaBear::ZERO,
                chip_information: vec![],
                chip_ordering: HashMap::new(),
            },
            proof: ShardProof {
                public_values: vec![],
                jagged_shard_proof: Box::new(JaggedShardProof::empty([KoalaBear::ZERO; 8], 0)),
                global_chain_lane: 0,
            },
        })
    }
    match suite {
        ShrinkSuite::Keccak256 => ShrinkProof::Keccak256(empty()),
        ShrinkSuite::Sha256 => ShrinkProof::Sha256(empty()),
        ShrinkSuite::Blake3 => ShrinkProof::Blake3(empty()),
    }
}

impl Default for MockProver {
    fn default() -> Self {
        Self::new()
    }
}
