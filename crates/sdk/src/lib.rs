//! # Ziren SDK
//!
//! A library for interacting with the Ziren zkVM.

pub mod action;
// pub mod artifacts;
pub mod install;

#[cfg(feature = "network")]
pub use crate::network::prover::NetworkProver;
use cfg_if::cfg_if;
use std::env;
use zkm_cuda::ZKMGpuServer;

#[cfg(feature = "network")]
pub mod network;
pub mod poseidon2;
pub mod proof;
pub mod provers;
pub mod utils;

pub use proof::*;
pub use provers::ZKMVerificationError;
use zkm_prover::binary::components::DefaultProverComponents;

//#[cfg(feature = "network")]
pub use provers::{CpuProver, MockProver, Prover};

pub use zkm_build::include_elf;
pub use zkm_core_executor::{ExecutionReport, HookEnv, ZKMContext, ZKMContextBuilder};
pub use zkm_core_machine::{io::ZKMStdin, ZKM_CIRCUIT_VERSION};
pub use zkm_primitives::io::ZKMPublicValues;
pub use zkm_prover::binary::{
    CompressedSC, CoreSC, HashableKey, InnerSC, OuterSC, PlonkBn254Proof, ProverMode, ZKMProver,
    ZKMProvingKey, ZKMVerifyingKey,
};

// Re-export the utilities.
#[cfg(feature = "network")]
use crate::utils::block_on;

use crate::provers::CudaProver;

pub use utils::setup_logger;

/// A client for interacting with Ziren.
pub struct ProverClient {
    /// The underlying prover implementation.
    pub prover: Box<dyn Prover<DefaultProverComponents>>,
}

impl ProverClient {
    /// Creates a new [ProverClient].
    ///
    /// Setting the `ZKM_PROVER` environment variable can change the prover used under the hood.
    /// - `local` (default): Uses [CpuProver] or [CudaProver] if the `cuda` feature is enabled.
    ///   Recommended for proving end-to-end locally.
    /// - `mock`: Uses [MockProver]. Recommended for testing and development.
    /// - `network`: Uses [NetworkProver]. Recommended for outsourcing proof generation to an RPC.
    ///
    /// ### Examples
    ///
    /// ```no_run
    /// use zkm_sdk::ProverClient;
    ///
    /// std::env::set_var("ZKM_PROVER", "local");
    /// let client = ProverClient::new();
    /// ```
    pub fn new() -> Self {
        #[allow(unreachable_code)]
        match env::var("ZKM_PROVER").unwrap_or("local".to_string()).to_lowercase().as_str() {
            "mock" => Self { prover: Box::new(MockProver::new()) },
            "cpu" | "local" => {
                #[cfg(debug_assertions)]
                tracing::info!("Warning: Local prover in dev mode is not recommended. Proof generation may be slow.");
                Self {
                    prover: Box::new(CpuProver::new()),
                }
            }
            "cuda" => Self {
                prover: Box::new(CudaProver::new(ZKMProver::uninitialized(), ZKMGpuServer::default()))
            },
            "network" => {
                cfg_if! {
                   if #[cfg(feature = "network")] {
                        Self {
                            prover: Box::new(NetworkProver::from_env().unwrap()),
                        }
                    } else {
                        panic!("network feature is not enabled")
                    }
                }
            }
            _ => panic!(
                "invalid value for ZKM_PROVER environment variable: expected 'local', 'mock', or 'network'"
            ),
        }
    }

    /// Returns a [ProverClientBuilder] to easily create a [ProverClient].
    pub fn builder() -> ProverClientBuilder {
        ProverClientBuilder::default()
    }

    /// Creates a new [ProverClient] with the mock prover.
    ///
    /// ### Examples
    ///
    /// ```no_run
    /// use zkm_sdk::ProverClient;
    ///
    /// let client = ProverClient::mock();
    /// ```
    pub fn mock() -> Self {
        Self { prover: Box::new(MockProver::new()) }
    }

    /// Creates a new [ProverClient] with the local prover, using the CPU.
    ///
    /// ### Examples
    ///
    /// ```no_run
    /// use zkm_sdk::ProverClient;
    ///
    /// let client = ProverClient::local();
    /// ```
    #[deprecated(note = "Please use `cpu` instead")]
    pub fn local() -> Self {
        Self { prover: Box::new(CpuProver::new()) }
    }

    /// Creates a new [ProverClient] with the local prover, using the CPU.
    ///
    /// ### Examples
    ///
    /// ```no_run
    /// use zkm_sdk::ProverClient;
    ///
    /// let client = ProverClient::cpu();
    /// ```
    pub fn cpu() -> Self {
        Self { prover: Box::new(CpuProver::new()) }
    }

    /// Creates a new [ProverClient] with the local prover, using the GPU.
    ///
    /// ### Examples
    ///
    /// ```no_run
    /// use zkm_sdk::ProverClient;
    ///
    /// let client = ProverClient::cuda();
    /// ```
    pub fn cuda() -> Self {
        Self {
            prover: Box::new(CudaProver::new(ZKMProver::uninitialized(), ZKMGpuServer::default())),
        }
    }

    /// Creates a new [ProverClient] with the network prover.
    ///
    /// ### Examples
    ///
    /// ```no_run
    /// use std::env;
    /// use zkm_sdk::ProverClient;
    ///
    /// let client = ProverClient::network();
    /// ```
    #[cfg(feature = "network")]
    pub fn network() -> Self {
        cfg_if! {
            if #[cfg(feature = "network")] {
                Self {
                    prover: Box::new(NetworkProver::from_env().unwrap()),
                }
            } else {
                panic!("network feature is not enabled")
            }
        }
    }

    /// Prepare to execute the given program on the given input (without generating a proof).
    /// The returned [action::Execute] may be configured via its methods before running.
    /// For example, calling [action::Execute::with_hook] registers hooks for execution.
    ///
    /// To execute, call [action::Execute::run], which returns
    /// the public values and execution report of the program after it has been executed.
    ///
    /// ### Examples
    /// ```no_run
    /// use zkm_sdk::{ProverClient, ZKMContext, ZKMStdin};
    ///
    /// // Load the program.
    /// let elf = test_artifacts::FIBONACCI_ELF;
    ///
    /// // Initialize the prover client.
    /// let client = ProverClient::new();
    ///
    /// // Setup the inputs.
    /// let mut stdin = ZKMStdin::new();
    /// stdin.write(&10u32);
    ///
    /// // Execute the program on the inputs.
    /// let (public_values, report) = client.execute(elf, &stdin).run().unwrap();
    /// ```
    pub fn execute<'a>(&'a self, elf: &'a [u8], stdin: &'a ZKMStdin) -> action::Execute<'a> {
        action::Execute::new(self.prover.as_ref(), elf, stdin)
    }

    /// Prepare to prove the execution of the given program with the given input in the default
    /// mode. The returned [action::Prove] may be configured via its methods before running.
    /// For example, calling [action::Prove::compressed] sets the mode to compressed mode.
    ///
    /// To prove, call [action::Prove::run], which returns a proof of the program's execution.
    /// By default the proof generated will not be compressed to constant size.
    /// For a constant-size proof, use the [action::Prove::compressed],
    /// [action::Prove::plonk], or [action::Prove::groth16] methods.
    ///
    /// ### Examples
    /// ```no_run
    /// use zkm_sdk::{ProverClient, ZKMContext, ZKMStdin};
    ///
    /// // Load the program.
    /// let elf = test_artifacts::FIBONACCI_ELF;
    ///
    /// // Initialize the prover client.
    /// let client = ProverClient::new();
    ///
    /// // Setup the program.
    /// let (pk, vk) = client.setup(elf);
    ///
    /// // Setup the inputs.
    /// let mut stdin = ZKMStdin::new();
    /// stdin.write(&10u32);
    ///
    /// // Generate the proof.
    /// let proof = client.prove(&pk, stdin).run().unwrap();
    /// ```
    pub fn prove<'a>(&'a self, pk: &'a ZKMProvingKey, stdin: ZKMStdin) -> action::Prove<'a> {
        action::Prove::new(self.prover.as_ref(), pk, stdin)
    }

    /// Verifies that the given proof is valid and matches the given verification key produced by
    /// [Self::setup].
    ///
    /// ### Examples
    /// ```no_run
    /// use zkm_sdk::{ProverClient, ZKMStdin};
    ///
    /// let elf = test_artifacts::FIBONACCI_ELF;
    /// let client = ProverClient::new();
    /// let (pk, vk) = client.setup(elf);
    /// let mut stdin = ZKMStdin::new();
    /// stdin.write(&10u32);
    /// let proof = client.prove(&pk, stdin).run().unwrap();
    /// client.verify(&proof, &vk).unwrap();
    /// ```
    pub fn verify(
        &self,
        proof: &ZKMProofWithPublicValues,
        vk: &ZKMVerifyingKey,
    ) -> Result<(), ZKMVerificationError> {
        self.prover.verify(proof, vk)
    }

    /// Gets the current version of the Ziren zkVM.
    ///
    /// Note: This is not the same as the version of the Ziren SDK.
    pub fn version(&self) -> String {
        ZKM_CIRCUIT_VERSION.to_string()
    }

    /// Setup a program to be proven and verified by the Ziren MIPS zkVM by computing the proving
    /// and verifying keys.
    ///
    /// The proving key and verifying key essentially embed the program, as well as other auxiliary
    /// data (such as lookup tables) that are used to prove the program's correctness.
    ///
    /// ### Examples
    /// ```no_run
    /// use zkm_sdk::{ProverClient, ZKMStdin};
    ///
    /// let elf = test_artifacts::FIBONACCI_ELF;
    /// let client = ProverClient::new();
    /// let mut stdin = ZKMStdin::new();
    /// stdin.write(&10u32);
    /// let (pk, vk) = client.setup(elf);
    /// ```
    pub fn setup(&self, elf: &[u8]) -> (ZKMProvingKey, ZKMVerifyingKey) {
        self.prover.setup(elf)
    }
}

impl Default for ProverClient {
    fn default() -> Self {
        Self::new()
    }
}

/// Builder type for [`ProverClient`].
#[derive(Debug, Default)]
pub struct ProverClientBuilder {
    mode: Option<ProverMode>,
    token_file: Option<String>,
    rpc_url: Option<String>,
}

impl ProverClientBuilder {
    /// Sets the mode of the prover client being created.
    pub fn mode(mut self, mode: ProverMode) -> Self {
        self.mode = Some(mode);
        self
    }

    /// Sets the file holding the proving-network user token.
    pub fn token_file(mut self, token_file: String) -> Self {
        self.token_file = Some(token_file);
        self
    }

    /// Sets the RPC URL.
    pub fn rpc_url(mut self, rpc_url: String) -> Self {
        self.rpc_url = Some(rpc_url);
        self
    }

    /// Builds a [ProverClient] from the configured mode, credentials and
    /// endpoint.
    ///
    /// In network mode the `token_file` and `rpc_url` set on this builder are
    /// used, with the environment as the fallback for whichever is absent.
    pub fn build(self) -> ProverClient {
        match self.mode.expect("The prover mode is required") {
            ProverMode::Cpu => ProverClient::cpu(),
            ProverMode::Cuda => ProverClient::cuda(),
            ProverMode::Network => {
                cfg_if! {
                   if #[cfg(feature = "network")] {
                        ProverClient {
                            prover: Box::new(
                                NetworkProver::with_overrides(self.token_file, self.rpc_url)
                                    .expect("failed to build the network prover"),
                            ),
                        }
                    } else {
                        panic!("network feature is not enabled")
                    }
                }
            }
            ProverMode::Mock => ProverClient::mock(),
        }
    }
}

/// Builder type for network prover.
#[cfg(feature = "network")]
#[derive(Debug, Default)]
pub struct NetworkProverBuilder {
    token_file: Option<String>,
    rpc_url: Option<String>,
}

#[cfg(feature = "network")]
impl NetworkProverBuilder {
    /// Sets the file holding the proving-network user token.
    pub fn token_file(mut self, token_file: String) -> Self {
        self.token_file = Some(token_file);
        self
    }

    /// Sets the RPC URL.
    pub fn rpc_url(mut self, rpc_url: String) -> Self {
        self.rpc_url = Some(rpc_url);
        self
    }

    /// Builds the [`NetworkProver`].
    ///
    /// This builder had no `build` at all, so its setters could not be used for
    /// anything.
    pub fn build(self) -> anyhow::Result<NetworkProver> {
        NetworkProver::with_overrides(self.token_file, self.rpc_url)
    }
}

#[cfg(test)]
mod tests {
    use crate::utils::committed_public_values;
    use crate::ZKMProof::Groth16;
    use crate::{utils, ProverClient, ZKMStdin};
    use p3_field::PrimeField;
    use zkm_primitives::io::ZKMPublicValues;
    use zkm_prover::HashableKey;

    #[test]
    fn test_execute() {
        utils::setup_logger();
        let client = ProverClient::cpu();
        let elf = test_artifacts::FIBONACCI_ELF;
        let mut stdin = ZKMStdin::new();
        stdin.write(&10u32);
        let (_, _report) = client.execute(elf, &stdin).run().unwrap();
    }

    #[test]
    #[should_panic]
    fn test_execute_panic() {
        utils::setup_logger();
        let client = ProverClient::cpu();
        let elf = test_artifacts::PANIC_ELF;
        let mut stdin = ZKMStdin::new();
        stdin.write(&10usize);
        client.execute(elf, &stdin).run().unwrap();
    }

    #[should_panic]
    #[test]
    fn test_cycle_limit_fail() {
        utils::setup_logger();
        let client = ProverClient::cpu();
        let elf = test_artifacts::PANIC_ELF;
        let mut stdin = ZKMStdin::new();
        stdin.write(&10usize);
        client.execute(elf, &stdin).max_cycles(1).run().unwrap();
    }

    #[test]
    fn test_e2e_core() {
        utils::setup_logger();
        let client = ProverClient::cpu();
        let elf = test_artifacts::FIBONACCI_ELF;
        let (pk, vk) = client.setup(elf);
        let mut stdin = ZKMStdin::new();
        stdin.write(&10u32);

        let mut proof = client.prove(&pk, stdin).run().unwrap();
        client.verify(&proof, &vk).unwrap();

        proof.public_values = ZKMPublicValues::from(&[255, 4, 84]);
        if client.verify(&proof, &vk).is_ok() {
            panic!("verified proof with invalid public values")
        }
    }

    #[test]
    fn test_e2e_compressed() {
        utils::setup_logger();
        let client = ProverClient::cpu();
        let elf = test_artifacts::FIBONACCI_ELF;
        let (pk, vk) = client.setup(elf);
        let mut stdin = ZKMStdin::new();
        stdin.write(&10u32);

        let mut proof = client.prove(&pk, stdin).compressed().run().unwrap();
        client.verify(&proof, &vk).unwrap();

        proof.public_values = ZKMPublicValues::from(&[255, 4, 84]);
        if client.verify(&proof, &vk).is_ok() {
            panic!("verified proof with invalid public values")
        }
    }

    #[test]
    #[ignore = "needs the BN254 wrap over the binary compress root"]
    fn test_e2e_prove_plonk() {
        utils::setup_logger();
        let client = ProverClient::cpu();
        let elf = test_artifacts::FIBONACCI_ELF;
        let (pk, vk) = client.setup(elf);
        let mut stdin = ZKMStdin::new();
        stdin.write(&10u32);

        let mut proof = client.prove(&pk, stdin).plonk().run().unwrap();
        client.verify(&proof, &vk).unwrap();

        proof.public_values = ZKMPublicValues::from(&[255, 4, 84]);
        if client.verify(&proof, &vk).is_ok() {
            panic!("verified proof with invalid public values")
        }
    }

    #[test]
    #[ignore = "needs the BN254 wrap over the binary compress root"]
    fn test_e2e_prove_groth16() {
        utils::setup_logger();
        let client = ProverClient::cpu();
        let elf = test_artifacts::HELLO_WORLD_ELF;
        let (pk, vk) = client.setup(elf);
        let stdin = ZKMStdin::new();

        let proof = client.prove(&pk, stdin).groth16().run().unwrap();
        client.verify(&proof, &vk).unwrap();
    }

    #[test]
    #[ignore = "needs the BN254 wrap over the binary compress root"]
    fn test_generate_dvsnark_r1cs_witness() {
        utils::setup_logger();
        let client = ProverClient::cpu();
        let elf = test_artifacts::FIBONACCI_ELF;
        let (pk, _vk) = client.setup(elf);
        let mut stdin = ZKMStdin::new();
        stdin.write(&10u32);

        let proof = client.prove(&pk, stdin).dvsnark().run().unwrap();
        tracing::info!("proof public values {:?}", proof.public_values);
    }

    #[test]
    fn test_e2e_prove_plonk_mock() {
        utils::setup_logger();
        let client = ProverClient::mock();
        let elf = test_artifacts::FIBONACCI_ELF;
        let (pk, vk) = client.setup(elf);
        let mut stdin = ZKMStdin::new();
        stdin.write(&10u32);
        let proof = client.prove(&pk, stdin).plonk().run().unwrap();
        client.verify(&proof, &vk).unwrap();
    }

    #[test]
    #[ignore = "needs the BN254 wrap over the binary compress root"]
    fn test_groth16_public_values() {
        let client = ProverClient::cpu();
        let elf = test_artifacts::HELLO_WORLD_ELF;
        let (pk, vk) = client.setup(elf);
        let stdin = ZKMStdin::new();

        let proof = client.prove(&pk, stdin).groth16().run().unwrap();
        client.verify(&proof, &vk).unwrap();

        let string_input = b"hello world".to_vec();
        let guest_committed_values = bincode::serialize(&string_input).unwrap();
        assert_eq!(proof.public_values.as_ref(), guest_committed_values);

        let inner_proof = match proof.proof.clone() {
            Groth16(proof) => proof,
            _ => panic!("expected a compressed proof"),
        };

        let vk_hash = vk.hash_bn254().as_canonical_biguint().to_string();
        assert_eq!(vk_hash, inner_proof.public_inputs[0], "vk hash does not match");

        let committed_public_values = committed_public_values(proof.public_values.as_ref());
        assert_eq!(
            committed_public_values, inner_proof.public_inputs[1],
            "committed public values does not match"
        );
    }

    /// BLAKE3-mode version of [`test_groth16_public_values`]: the guest is always built with the
    /// `imm-wrap-vk` feature (see `test-artifacts/guests/hello-world-imm-wrap-vk`), and
    /// `ZKM_IMM_WRAP_VK` is set so the host hashes with BLAKE3 to match.
    ///
    /// Mutates the process-wide `ZKM_IMM_WRAP_VK` env var, so this is `#[ignore]`d like other
    /// env-var-dependent e2e tests in this codebase (e.g. `zkm-verifier`'s
    /// `test_e2e_verify_groth16`); run explicitly with `-- --ignored`.
    #[test]
    #[ignore]
    fn test_groth16_public_values_imm_wrap_vk() {
        std::env::set_var("ZKM_IMM_WRAP_VK", "1");

        let client = ProverClient::cpu();
        let elf = test_artifacts::HELLO_WORLD_IMM_WRAP_VK_ELF;
        let (pk, vk) = client.setup(elf);
        let stdin = ZKMStdin::new();

        let proof = client.prove(&pk, stdin).groth16().run().unwrap();
        client.verify(&proof, &vk).unwrap();

        let string_input = b"hello world".to_vec();
        let guest_committed_values = bincode::serialize(&string_input).unwrap();
        assert_eq!(proof.public_values.as_ref(), guest_committed_values);

        let inner_proof = match proof.proof.clone() {
            Groth16(proof) => proof,
            _ => panic!("expected a compressed proof"),
        };

        let vk_hash = zkm_prover::binary::verify::groth16_vk_hash(&vk).unwrap().to_string();
        assert_eq!(vk_hash, inner_proof.public_inputs[0], "vk hash does not match");

        let committed_public_values = committed_public_values(proof.public_values.as_ref());
        assert_eq!(
            committed_public_values, inner_proof.public_inputs[1],
            "committed public values does not match"
        );
    }

    /// Verifies the guest/host mode-mismatch check in `CpuProver`'s `prove_impl`/
    /// `compress_to_groth16`: proving a guest that was built with `imm-wrap-vk` (BLAKE3), while
    /// the host does not believe it's in that mode (`ZKM_IMM_WRAP_VK` unset), should fail fast
    /// with a clear error -- before ever reaching the Go/gnark proving step, so this test is cheap
    /// to run despite exercising the Groth16 path.
    #[test]
    #[ignore]
    fn test_groth16_guest_host_mode_mismatch() {
        std::env::remove_var("ZKM_IMM_WRAP_VK");

        let client = ProverClient::cpu();
        let elf = test_artifacts::HELLO_WORLD_IMM_WRAP_VK_ELF;
        let (pk, _vk) = client.setup(elf);
        let stdin = ZKMStdin::new();

        let err = client.prove(&pk, stdin).groth16().run().unwrap_err();
        assert!(
            err.to_string().contains("guest committed-values digest doesn't match"),
            "unexpected error: {err}"
        );
    }

    /// BLAKE3-mode version of [`test_e2e_core`]: the guest is always built with the
    /// `imm-wrap-vk` feature, and `ZKM_IMM_WRAP_VK` is set so `client.verify()` checks the
    /// committed public-values digest with BLAKE3 to match.
    #[test]
    #[ignore]
    fn test_e2e_core_imm_wrap_vk() {
        std::env::set_var("ZKM_IMM_WRAP_VK", "1");

        utils::setup_logger();
        let client = ProverClient::cpu();
        let elf = test_artifacts::HELLO_WORLD_IMM_WRAP_VK_ELF;
        let (pk, vk) = client.setup(elf);
        let stdin = ZKMStdin::new();

        let mut proof = client.prove(&pk, stdin).run().unwrap();
        client.verify(&proof, &vk).unwrap();

        proof.public_values = ZKMPublicValues::from(&[255, 4, 84]);
        if client.verify(&proof, &vk).is_ok() {
            panic!("verified proof with invalid public values")
        }
    }

    /// BLAKE3-mode version of [`test_e2e_compressed`].
    #[test]
    #[ignore]
    fn test_e2e_compressed_imm_wrap_vk() {
        std::env::set_var("ZKM_IMM_WRAP_VK", "1");

        utils::setup_logger();
        let client = ProverClient::cpu();
        let elf = test_artifacts::HELLO_WORLD_IMM_WRAP_VK_ELF;
        let (pk, vk) = client.setup(elf);
        let stdin = ZKMStdin::new();

        let mut proof = client.prove(&pk, stdin).compressed().run().unwrap();
        client.verify(&proof, &vk).unwrap();

        proof.public_values = ZKMPublicValues::from(&[255, 4, 84]);
        if client.verify(&proof, &vk).is_ok() {
            panic!("verified proof with invalid public values")
        }
    }

    /// A compressed proof of an execution that verifies deferred proofs is
    /// refused before proving: the binary compress does not support them.
    #[test]
    fn test_compressed_rejects_deferred_proofs() {
        use p3_field::PrimeCharacteristicRing;
        use p3_koala_bear::KoalaBear;
        use zkm_pcs::{shard_level::shard_proof::JaggedShardProof, ShardProof, StarkVerifyingKey};

        use zkm_core_executor::subproof::{SubproofCompressedRing, SubproofCoreRing};

        let client = ProverClient::mock();
        let (pk, _) = client.setup(test_artifacts::FIBONACCI_ELF);
        let proof = zkm_core_executor::ZKMReduceProof::<SubproofCompressedRing> {
            vk: StarkVerifyingKey {
                commit: zkm_pcs::ZeroCommitment::<SubproofCompressedRing>::zero_commitment(
                    zkm_pcs::StarkGenericConfig::pcs(&SubproofCompressedRing::default()),
                ),
                pc_start: KoalaBear::ZERO,
                chip_information: vec![],
                chip_ordering: Default::default(),
            },
            proof: ShardProof {
                public_values: vec![],
                jagged_shard_proof: Box::new(JaggedShardProof::empty([KoalaBear::ZERO; 8], 0)),
                global_chain_lane: 0,
            },
        };
        let mut stdin = ZKMStdin::new();
        stdin.write(&10u32);
        let vk = StarkVerifyingKey {
            commit: zkm_pcs::ZeroCommitment::<SubproofCoreRing>::zero_commitment(
                zkm_pcs::StarkGenericConfig::pcs(&SubproofCoreRing::default()),
            ),
            pc_start: KoalaBear::ZERO,
            chip_information: vec![],
            chip_ordering: Default::default(),
        };
        stdin.write_proof(proof, vk);
        let err = client.prove(&pk, stdin).compressed().run().unwrap_err();
        assert!(err.to_string().contains("deferred proofs are not supported"), "{err}");
    }
}

/// Drivers for measuring the stages after compression on a real block.
#[cfg(test)]
mod block_dump {
    use anyhow::Result;

    use crate::{ProverClient, ZKMProof, ZKMStdin};

    /// Prove the guest at `ZIREN_BLOCK_ELF` on the cached client input at
    /// `ZIREN_BLOCK_INPUT` to a compressed proof through the GPU server
    /// (`CUDA_ENDPOINT`), and save the compressed proof at
    /// `ZIREN_BLOCK_PROOF_OUT` for the stages after it.
    #[test]
    #[ignore]
    fn compressed_proof_of_cached_block() -> Result<()> {
        zkm_core_machine::utils::setup_logger();
        let elf = std::fs::read(std::env::var("ZIREN_BLOCK_ELF")?)?;
        let input = std::fs::read(std::env::var("ZIREN_BLOCK_INPUT")?)?;
        let out = std::env::var("ZIREN_BLOCK_PROOF_OUT")?;
        let client = ProverClient::cuda();
        let (pk, _) = client.setup(&elf);
        let mut stdin = ZKMStdin::new();
        stdin.write_vec(input);
        let started = std::time::Instant::now();
        let proof = client.prove(&pk, stdin).compressed().run()?;
        tracing::info!("compressed proof in {:.1} s", started.elapsed().as_secs_f64());
        let ZKMProof::Compressed(compressed) = proof.proof else {
            anyhow::bail!("a compressed proof was asked for");
        };
        std::fs::write(&out, bincode::serialize(&*compressed)?)?;
        tracing::info!("compressed proof saved to {out}");
        Ok(())
    }
}
