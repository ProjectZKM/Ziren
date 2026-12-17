use anyhow::Result;
use p3_field::PrimeField;
use std::fs;
use std::path::PathBuf;
use tonic::async_trait;
use zkm_core_executor::ZKMContext;
use zkm_core_machine::io::ZKMStdin;
use zkm_cuda::{ZKMCudaProver, ZKMGpuServer};
use zkm_pcs::MachineProver;
use zkm_prover::ZKM_CIRCUIT_VERSION;
use zkm_prover::{components::DefaultProverComponents, ZKMProver};

use crate::install::{try_install_circuit_artifacts, CircuitArtifacts};
use crate::{
    provers::ProofOpts, Prover, ZKMProof, ZKMProofKind, ZKMProofWithPublicValues, ZKMProvingKey,
    ZKMVerifyingKey,
};

use super::ProverType;

/// An implementation of [crate::ProverClient] that can generate end-to-end proofs locally.
pub struct CudaProver {
    pub(crate) cpu_prover: ZKMProver<DefaultProverComponents>,
    pub(crate) cuda_prover: ZKMCudaProver,
}

impl CudaProver {
    /// Creates a new [`CudaProver`].
    pub fn new(prover: ZKMProver, gpu_server: ZKMGpuServer) -> Self {
        let cuda_prover = ZKMCudaProver::new(gpu_server);
        Self {
            cpu_prover: prover,
            cuda_prover: cuda_prover.expect("Failed to initialize CUDA prover"),
        }
    }

    /// Proves the given program on the given input in the given proof mode,
    /// together with its cycle count.
    pub fn prove_with_cycles(
        &self,
        pk: &ZKMProvingKey,
        stdin: &ZKMStdin,
        kind: ZKMProofKind,
    ) -> Result<(ZKMProofWithPublicValues, u64)> {
        self.prove_with_cycles_under(pk, stdin, kind, Default::default())
    }

    /// [Self::prove_with_cycles], with the hash of a proof of the compact shrink proof
    /// mode. Other modes ignore it.
    pub fn prove_with_cycles_under(
        &self,
        pk: &ZKMProvingKey,
        stdin: &ZKMStdin,
        kind: ZKMProofKind,
        compact_shrink_suite: crate::CompactShrinkSuite,
    ) -> Result<(ZKMProofWithPublicValues, u64)> {
        if kind == ZKMProofKind::CompressToGroth16 {
            return Ok((self.compress_to_groth16(stdin.clone())?, 0));
        }

        let proof = self.cuda_prover.prove_core_stateless_retaining(
            pk,
            stdin,
            kind != ZKMProofKind::Core,
        )?;
        let cycles = proof.cycles;
        if kind == ZKMProofKind::Core {
            let proof_with_pv = ZKMProofWithPublicValues {
                proof: ZKMProof::Core(proof.proof.into_proof_list()),
                public_values: proof.public_values,
                zkm_version: self.version().to_string(),
            };
            return Ok((proof_with_pv, cycles));
        }

        let deferred_proofs =
            stdin.proofs.iter().map(|(reduce_proof, _)| reduce_proof.clone()).collect();
        let public_values = proof.public_values.clone();
        let reduce_proof = self.cuda_prover.compress(&pk.vk, proof, deferred_proofs)?;
        if kind == ZKMProofKind::Compressed {
            let proof_with_pv = ZKMProofWithPublicValues {
                proof: ZKMProof::Compressed(Box::new(reduce_proof)),
                public_values,
                zkm_version: self.version().to_string(),
            };
            return Ok((proof_with_pv, cycles));
        }

        if kind == ZKMProofKind::CompactShrink {
            let proof = self.compact_shrink_compressed(
                reduce_proof,
                compact_shrink_suite,
                Default::default(),
            )?;
            let proof_with_pv = ZKMProofWithPublicValues {
                proof: ZKMProof::CompactShrink(proof),
                public_values,
                zkm_version: self.version().to_string(),
            };
            return Ok((proof_with_pv, cycles));
        }

        let compress_proof = self.cuda_prover.shrink(reduce_proof)?;

        let outer_proof = self.cuda_prover.wrap_bn254(compress_proof)?;

        let actual_digest = zkm_prover::utils::zkm_committed_values_digest_bn254(&outer_proof)
            .as_canonical_biguint();
        let expected_digest = public_values.hash_bn254();
        if actual_digest != expected_digest {
            anyhow::bail!(
                "guest committed-values digest doesn't match the hash algorithm this prover \
                 currently expects (ZKM_IMM_WRAP_VK={}); the guest ELF may have been built in a \
                 different mode",
                zkm_prover::build::zkm_imm_wrap_vk_mode()
            );
        }

        if kind == ZKMProofKind::Plonk {
            let plonk_bn254_artifacts = if zkm_prover::build::zkm_dev_mode() {
                zkm_prover::build::try_build_plonk_bn254_artifacts_dev(
                    &outer_proof.vk,
                    &outer_proof.proof,
                )
            } else {
                try_install_circuit_artifacts(CircuitArtifacts::Plonk, ZKM_CIRCUIT_VERSION)
            };
            let proof = self.cpu_prover.wrap_plonk_bn254(outer_proof, &plonk_bn254_artifacts);
            let proof_with_pv = ZKMProofWithPublicValues {
                proof: ZKMProof::Plonk(proof),
                public_values,
                zkm_version: self.version().to_string(),
            };
            return Ok((proof_with_pv, cycles));
        } else if kind == ZKMProofKind::Groth16 {
            let groth16_bn254_artifacts = if zkm_prover::build::zkm_dev_mode() {
                zkm_prover::build::try_build_groth16_bn254_artifacts_dev(
                    &outer_proof.vk,
                    &outer_proof.proof,
                )
            } else {
                try_install_circuit_artifacts(CircuitArtifacts::Groth16, ZKM_CIRCUIT_VERSION)
            };

            let proof = self.cpu_prover.wrap_groth16_bn254(outer_proof, &groth16_bn254_artifacts);
            let proof_with_pv = ZKMProofWithPublicValues {
                proof: ZKMProof::Groth16(proof),
                public_values,
                zkm_version: self.version().to_string(),
            };
            return Ok((proof_with_pv, cycles));
        } else if kind == ZKMProofKind::DvSnark {
            let store_dir: PathBuf = std::env::var("DVSNARK_DIR")
                .map(PathBuf::from)
                .unwrap_or_else(|_| PathBuf::new())
                .join(format!("dvsnark_artifacts_{}", env!("CARGO_PKG_VERSION")));
            fs::create_dir_all(&store_dir)
                .expect("failed to create dvsnark artifacts store directory");
            let dv_snark_artifacts = zkm_prover::build::try_build_dvsnark_bn254_artifacts_dev(
                &outer_proof.vk,
                &outer_proof.proof,
                &store_dir,
            );
            let proof =
                self.cpu_prover.wrap_dvsnark_bn254(outer_proof, &dv_snark_artifacts, &store_dir);
            return Ok((
                ZKMProofWithPublicValues {
                    proof: ZKMProof::DvSnark(proof),
                    public_values,
                    zkm_version: self.version().to_string(),
                },
                cycles,
            ));
        }

        unreachable!()
    }

    fn compress_to_groth16(&self, mut stdin: ZKMStdin) -> Result<ZKMProofWithPublicValues> {
        assert_eq!(stdin.buffer.len(), 1);
        let public_values: crate::ZKMPublicValues =
            bincode::deserialize(stdin.buffer.last().unwrap())?;

        assert_eq!(stdin.proofs.len(), 1);
        let (proof, _) = stdin.proofs.pop().unwrap();

        let shrink_proof = self.cuda_prover.shrink(proof)?;

        let outer_proof = self.cuda_prover.wrap_bn254(shrink_proof)?;

        let actual_digest = zkm_prover::utils::zkm_committed_values_digest_bn254(&outer_proof)
            .as_canonical_biguint();
        let expected_digest = public_values.hash_bn254();
        if actual_digest != expected_digest {
            anyhow::bail!(
                "guest committed-values digest doesn't match the hash algorithm this prover \
                 currently expects (ZKM_IMM_WRAP_VK={}); the guest ELF may have been built in a \
                 different mode",
                zkm_prover::build::zkm_imm_wrap_vk_mode()
            );
        }

        let groth16_bn254_artifacts = if zkm_prover::build::zkm_dev_mode() {
            zkm_prover::build::try_build_groth16_bn254_artifacts_dev(
                &outer_proof.vk,
                &outer_proof.proof,
            )
        } else {
            try_install_circuit_artifacts(CircuitArtifacts::Groth16, ZKM_CIRCUIT_VERSION)
        };

        let proof = self.cpu_prover.wrap_groth16_bn254(outer_proof, &groth16_bn254_artifacts);
        Ok(ZKMProofWithPublicValues {
            proof: ZKMProof::Groth16(proof),
            public_values,
            zkm_version: self.version().to_string(),
        })
    }
}

/// Whether two verifying keys are the same key in every field.
fn same_verifying_key(a: &ZKMVerifyingKey, b: &ZKMVerifyingKey) -> bool {
    let fixed = |vk: &ZKMVerifyingKey| {
        bincode::serialize(&(&vk.vk.commit, &vk.vk.pc_start, &vk.vk.chip_information)).ok()
    };
    let (a_fixed, b_fixed) = (fixed(a), fixed(b));
    a_fixed.is_some() && a_fixed == b_fixed && a.vk.chip_ordering == b.vk.chip_ordering
}

/// Checks the keys a GPU server returned from `setup` against `vk`, the verifying key
/// derived locally from `elf`.
///
/// The server is another process, possibly on another host. Its verifying key decides
/// which program a proof is accepted for, so it is not taken on the server's word: the
/// served key, and the copy inside the served proving key, must equal the local one, and
/// the proving key must carry the ELF that was sent.
fn check_served_keys(
    elf: &[u8],
    vk: &ZKMVerifyingKey,
    served_pk: &ZKMProvingKey,
    served_vk: &ZKMVerifyingKey,
) -> std::result::Result<(), &'static str> {
    if !same_verifying_key(served_vk, vk) {
        return Err("its verifying key is not the key of this ELF");
    }
    if !same_verifying_key(&served_pk.vk, vk) {
        return Err("the verifying key inside its proving key is not the key of this ELF");
    }
    if served_pk.elf != elf {
        return Err("its proving key carries a different ELF");
    }
    Ok(())
}

#[async_trait]
impl Prover<DefaultProverComponents> for CudaProver {
    fn id(&self) -> ProverType {
        ProverType::Cuda
    }

    /// The server prepares its proving key; the verifying key returned is derived here
    /// from the ELF, and the server's reply is refused unless it carries that same key
    /// ([`check_served_keys`]).
    fn setup(&self, elf: &[u8]) -> (ZKMProvingKey, ZKMVerifyingKey) {
        let (pk, served_vk) = self.cuda_prover.setup(elf).unwrap();
        let program = self.cpu_prover.get_program(elf).unwrap();
        let (_, vk) = self.cpu_prover.core_prover.setup(&program);
        let vk = ZKMVerifyingKey { vk };
        if let Err(why) = check_served_keys(elf, &vk, &pk, &served_vk) {
            panic!("CUDA RPC `setup`: refusing the server's keys: {why}");
        }
        (pk, vk)
    }

    fn zkm_prover(&self) -> &ZKMProver<DefaultProverComponents> {
        &self.cpu_prover
    }

    fn take_prove_ms(&self) -> Option<u64> {
        self.cuda_prover.take_server_prove_ms()
    }

    /// On the server: Keccak-256 on its device, the other hashes on its host.
    /// The server proves under its own options, so `_opts` is not used.
    fn compact_shrink_compressed(
        &self,
        reduced_proof: zkm_core_executor::ZKMReduceProof<zkm_prover::CompressedSC>,
        suite: crate::CompactShrinkSuite,
        _opts: zkm_pcs::ZKMProverOpts,
    ) -> Result<crate::CompactShrinkProof> {
        use crate::{CompactShrinkProof, CompactShrinkSuite};
        use zkm_prover::{Blake3Suite, CompactShrink, Keccak256Suite, Sha256Suite};
        let server = &self.cuda_prover;
        Ok(match suite {
            CompactShrinkSuite::Keccak256 => CompactShrinkProof::Keccak256(Box::new(
                server.shrink_with::<CompactShrink<Keccak256Suite>>(reduced_proof)?,
            )),
            CompactShrinkSuite::Sha256 => CompactShrinkProof::Sha256(Box::new(
                server.shrink_with::<CompactShrink<Sha256Suite>>(reduced_proof)?,
            )),
            CompactShrinkSuite::Blake3 => CompactShrinkProof::Blake3(Box::new(
                server.shrink_with::<CompactShrink<Blake3Suite>>(reduced_proof)?,
            )),
        })
    }

    fn prove_impl<'a>(
        &'a self,
        pk: &ZKMProvingKey,
        stdin: ZKMStdin,
        opts: ProofOpts,
        _context: ZKMContext<'a>,
        kind: ZKMProofKind,
        _elf_id: Option<String>,
    ) -> Result<(ZKMProofWithPublicValues, u64)> {
        self.prove_with_cycles_under(pk, &stdin, kind, opts.compact_shrink_suite)
    }
}

impl Default for CudaProver {
    fn default() -> Self {
        Self::new(ZKMProver::uninitialized(), ZKMGpuServer::default())
    }
}

#[cfg(test)]
mod test {
    use super::check_served_keys;
    use crate::{utils, ProverClient};
    use zkm_core_machine::io::ZKMStdin;
    use zkm_prover::{components::DefaultProverComponents, ZKMProver};

    /// The keys of the ELF that was sent pass. A reply is refused when its verifying key,
    /// the copy inside its proving key or its ELF belongs to another program, and when a
    /// key has the right commitment and start pc but another chip domain or chip order.
    #[test]
    fn served_keys_must_be_the_keys_of_the_elf() {
        let prover = ZKMProver::<DefaultProverComponents>::uninitialized_with(Some(false));
        let fib = test_artifacts::FIBONACCI_ELF;
        let (pk, _, _, vk) = prover.setup(fib);
        let (other_pk, _, _, other_vk) = prover.setup(test_artifacts::KECCAK_SPONGE_ELF);

        check_served_keys(fib, &vk, &pk, &vk).unwrap();

        check_served_keys(fib, &vk, &pk, &other_vk).unwrap_err();
        check_served_keys(fib, &vk, &other_pk, &vk).unwrap_err();

        let mut pk_for_another_elf = pk.clone();
        pk_for_another_elf.elf = other_pk.elf.clone();
        check_served_keys(fib, &vk, &pk_for_another_elf, &vk).unwrap_err();

        let mut pk_with_another_vk = pk.clone();
        pk_with_another_vk.vk = other_vk.clone();
        check_served_keys(fib, &vk, &pk_with_another_vk, &vk).unwrap_err();

        let mut resized = vk.clone();
        resized.vk.chip_information[0].1.log_size += 1;
        check_served_keys(fib, &vk, &pk, &resized).unwrap_err();

        let mut reordered = vk.clone();
        let name = reordered.vk.chip_information[0].0.clone();
        *reordered.vk.chip_ordering.get_mut(&name).unwrap() += 1;
        check_served_keys(fib, &vk, &pk, &reordered).unwrap_err();
    }

    #[ignore]
    #[test]
    fn test_proof_cuda_fib() {
        utils::setup_logger();

        let elf = test_artifacts::FIBONACCI_ELF;
        let client = ProverClient::cuda();
        let (pk, vk) = client.setup(elf);
        let mut stdin = ZKMStdin::new();
        stdin.write(&10u32);

        let proof = client.prove(&pk, stdin).run().unwrap();
        client.verify(&proof, &vk).unwrap();
    }

    /// Deferred proofs through the GPU server: two compressed keccak proofs
    /// are absorbed by the verify program, whose reduce tree takes them as
    /// first-layer inputs after its core leaves.
    #[ignore]
    #[test]
    fn test_deferred_proofs_cuda() {
        use crate::{ZKMProof, ZKMProofWithPublicValues};
        use zkm_prover::types::HashableKey;
        utils::setup_logger();

        let client = ProverClient::cuda();
        let (keccak_pk, keccak_vk) = client.setup(test_artifacts::KECCAK_SPONGE_ELF);
        let (verify_pk, verify_vk) = client.setup(test_artifacts::VERIFY_PROOF_ELF);

        let mut stdin = ZKMStdin::new();
        stdin.write(&1usize);
        stdin.write(&vec![0u8, 0, 0]);
        let proof_1 = client.prove(&keccak_pk, stdin).compressed().run().unwrap();
        client.verify(&proof_1, &keccak_vk).unwrap();

        let mut stdin = ZKMStdin::new();
        stdin.write(&3usize);
        stdin.write(&vec![0u8, 1, 2]);
        stdin.write(&vec![2, 3, 4]);
        stdin.write(&vec![5, 6, 7]);
        let proof_2 = client.prove(&keccak_pk, stdin).compressed().run().unwrap();
        client.verify(&proof_2, &keccak_vk).unwrap();

        let reduced = |p: &ZKMProofWithPublicValues| match &p.proof {
            ZKMProof::Compressed(r) => (**r).clone(),
            _ => panic!("a compressed proof"),
        };
        let mut stdin = ZKMStdin::new();
        stdin.write(&keccak_vk.hash_u32());
        stdin.write(&vec![
            proof_1.public_values.as_slice().to_vec(),
            proof_2.public_values.as_slice().to_vec(),
            proof_2.public_values.as_slice().to_vec(),
        ]);
        stdin.write_proof(reduced(&proof_1), keccak_vk.vk.clone());
        stdin.write_proof(reduced(&proof_2), keccak_vk.vk.clone());
        stdin.write_proof(reduced(&proof_2), keccak_vk.vk.clone());

        let proof = client.prove(&verify_pk, stdin).compressed().run().unwrap();
        client.verify(&proof, &verify_vk).unwrap();
    }
}
