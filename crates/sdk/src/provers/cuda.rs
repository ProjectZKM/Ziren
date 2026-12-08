use anyhow::Result;
use tonic::async_trait;
use zkm_core_executor::ZKMContext;
use zkm_core_machine::io::ZKMStdin;
use zkm_cuda::{ZKMCudaProver, ZKMGpuServer};
use zkm_pcs::MachineProver;
use zkm_prover::{components::DefaultProverComponents, ZKMProver};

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
        if !matches!(kind, ZKMProofKind::Core | ZKMProofKind::Compressed) {
            anyhow::bail!(super::wrap_unsupported(kind));
        }

        let proof = self.cuda_prover.prove_core_stateless_retaining(pk, stdin, false)?;
        let cycles = proof.cycles;
        if kind == ZKMProofKind::Core {
            let proof_with_pv = ZKMProofWithPublicValues {
                proof: ZKMProof::Core(proof.proof.into_proof_list()),
                public_values: proof.public_values,
                zkm_version: self.version().to_string(),
            };
            return Ok((proof_with_pv, cycles));
        }

        let compressed = if std::env::var_os("ZIREN_BINARY_ON_HOST").is_some() {
            self.cpu_prover.compress_binary(
                &pk.vk,
                &proof,
                &zkm_prover::binary_tree::BinaryKeyStore::from_env(),
            )?
        } else {
            self.cuda_prover.compress_binary(&pk.vk, proof.clone())?
        };
        Ok((
            ZKMProofWithPublicValues {
                proof: ZKMProof::Compressed(Box::new(compressed)),
                public_values: proof.public_values,
                zkm_version: self.version().to_string(),
            },
            cycles,
        ))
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

    fn prove_impl<'a>(
        &'a self,
        pk: &ZKMProvingKey,
        stdin: ZKMStdin,
        _opts: ProofOpts,
        _context: ZKMContext<'a>,
        kind: ZKMProofKind,
        _elf_id: Option<String>,
    ) -> Result<(ZKMProofWithPublicValues, u64)> {
        self.prove_with_cycles(pk, &stdin, kind)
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
}
