#![allow(unused_variables)]
use hashbrown::HashMap;
use zkm_core_executor::{ZKMContext, ZKMReduceProof};
use zkm_core_machine::io::ZKMStdin;
use zkm_pcs::{shard_level::shard_proof::JaggedShardProof, ShardProof, StarkVerifyingKey};

use crate::{
    provers::ErasedShrinkMode, Prover, ShrinkProof, ZKMProof, ZKMProofKind,
    ZKMProofWithPublicValues, ZKMProvingKey, ZKMVerificationError, ZKMVerifyingKey,
};
use anyhow::Result;
use p3_field::{PrimeCharacteristicRing, PrimeField};
use p3_koala_bear::KoalaBear;
use zkm_prover::{
    components::DefaultProverComponents,
    verify::{verify_groth16_bn254_public_inputs, verify_plonk_bn254_public_inputs},
    DvSnarkBn254Proof, Groth16Bn254Proof, HashableKey, PlonkBn254Proof, ZKMProver,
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

    /// The strategy's proof that proves nothing, whatever the compressed
    /// proof.
    fn shrink_erased(
        &self,
        _reduced_proof: ZKMReduceProof<zkm_prover::CompressedSC>,
        strategy: &ErasedShrinkMode,
        _opts: zkm_pcs::ZKMProverOpts,
    ) -> Result<ShrinkProof> {
        Ok(strategy.mock())
    }

    /// Executes the program and returns a placeholder proof. The proofs the
    /// guest verifies are not checked, since a mock compressed proof is itself
    /// a placeholder.
    fn prove_impl<'a>(
        &'a self,
        pk: &ZKMProvingKey,
        stdin: ZKMStdin,
        opts: ProofOpts,
        mut context: ZKMContext<'a>,
        kind: ZKMProofKind,
        _elf_id: Option<String>,
    ) -> Result<(ZKMProofWithPublicValues, u64)> {
        context.skip_deferred_proof_verification = true;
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
                anyhow::bail!("the shrink mode names its strategy: `.shrink_with::<T>()`")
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

impl Default for MockProver {
    fn default() -> Self {
        Self::new()
    }
}

#[cfg(test)]
mod tests {
    use crate::{HashableKey, ProverClient, ZKMProof, ZKMStdin};

    #[test]
    fn mock_proof_of_a_guest_that_verifies_a_mock_proof() {
        let client = ProverClient::mock();
        let (inner_pk, inner_vk) = client.setup(test_artifacts::FIBONACCI_ELF);
        let mut inner_stdin = ZKMStdin::new();
        inner_stdin.write(&10u32);
        let inner = client.prove(&inner_pk, inner_stdin).compressed().run().unwrap();

        let (outer_pk, _) = client.setup(test_artifacts::VERIFY_PROOF_ELF);
        let mut stdin = ZKMStdin::new();
        stdin.write(&inner_vk.hash_u32());
        stdin.write(&vec![inner.public_values.to_vec()]);
        let ZKMProof::Compressed(proof) = inner.proof else { panic!("not a compressed proof") };
        stdin.write_proof(*proof, inner_vk.vk);

        client.prove(&outer_pk, stdin).run().unwrap();
    }
}
