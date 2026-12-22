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
pub mod proof;
pub mod provers;
pub mod utils;

pub use proof::*;
pub use provers::ZKMVerificationError;
use zkm_prover::components::DefaultProverComponents;

//#[cfg(feature = "network")]
pub use provers::{CpuProver, MockProver, Prover, ShrinkMode};

pub use zkm_build::include_elf;
pub use zkm_core_executor::{ExecutionReport, HookEnv, ZKMContext, ZKMContextBuilder};
pub use zkm_core_machine::{io::ZKMStdin, ZKM_CIRCUIT_VERSION};
pub use zkm_primitives::io::ZKMPublicValues;
pub use zkm_prover::{
    Blake3Suite, CompactShrink, CompressedSC, CoreSC, HashSuite, HashableKey, InnerSC,
    Keccak256Suite, OuterSC, PlonkBn254Proof, ProverMode, Sha256Suite, ZKMProver, ZKMProvingKey,
    ZKMVerifyingKey,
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
    api_key: Option<String>,
    rpc_url: Option<String>,
}

impl ProverClientBuilder {
    /// Sets the mode of the prover client being created.
    pub fn mode(mut self, mode: ProverMode) -> Self {
        self.mode = Some(mode);
        self
    }

    /// Sets the proving-network API key (instead of `ZIREN_API_KEY`).
    pub fn api_key(mut self, api_key: String) -> Self {
        self.api_key = Some(api_key);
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
    /// In network mode the `api_key` and `rpc_url` set on this builder are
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
                                NetworkProver::with_overrides(self.api_key, self.rpc_url)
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
    api_key: Option<String>,
    rpc_url: Option<String>,
}

#[cfg(feature = "network")]
impl NetworkProverBuilder {
    /// Sets the proving-network API key (instead of `ZIREN_API_KEY`).
    pub fn api_key(mut self, api_key: String) -> Self {
        self.api_key = Some(api_key);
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
        NetworkProver::with_overrides(self.api_key, self.rpc_url)
    }
}

#[cfg(test)]
mod tests {
    use crate::utils::committed_public_values;
    use crate::ZKMProof;
    use crate::ZKMProof::Groth16;
    use crate::{
        utils, Blake3Suite, CompactShrink, HashSuite, Keccak256Suite, Prover, ProverClient,
        Sha256Suite, ZKMProofKind, ZKMProofWithPublicValues, ZKMStdin, ZKMVerificationError,
    };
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

        let vk_hash = zkm_prover::verify::groth16_vk_hash(&vk).unwrap().to_string();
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

    /// The shrink proof mode as the compact shrink under Keccak-256, checked
    /// against the program's key and its public values. The other hashes
    /// differ only in the suite of the same strategy; `zkm-pcs` tests the
    /// suites (`shrink/tests.rs`).
    #[test]
    fn test_e2e_shrink_with() {
        utils::setup_logger();
        let client = ProverClient::new();
        let elf = test_artifacts::HELLO_WORLD_ELF;
        let (pk, vk) = client.setup(elf);

        let mut proof = client
            .prove(&pk, ZKMStdin::new())
            .shrink_with::<CompactShrink<Keccak256Suite>>()
            .run()
            .unwrap();
        let ZKMProof::Shrink(shrink) = &proof.proof else { panic!() };
        assert_eq!(shrink.strategy(), Keccak256Suite::ID);
        client.verify(&proof, &vk).unwrap();

        // The strategy a proof records is the one it is verified under.
        let relabelled = |strategy: &str| ZKMProofWithPublicValues {
            proof: ZKMProof::Shrink(shrink.relabelled(strategy)),
            ..proof.clone()
        };
        client
            .verify(&relabelled(Sha256Suite::ID), &vk)
            .expect_err("verified a Keccak-256 shrink proof as a SHA-256 one");
        let refused = client
            .verify(&relabelled("unknown"), &vk)
            .expect_err("verified a shrink proof of an unknown strategy");
        assert!(matches!(refused, ZKMVerificationError::Shrink(_)), "{refused}");

        proof.public_values = ZKMPublicValues::from(&[255, 4, 84]);
        if client.verify(&proof, &vk).is_ok() {
            panic!("verified a shrink proof with invalid public values")
        }
    }

    /// The shrink mode has no proof without a strategy: the provers refuse
    /// the bare kind, before proving anything.
    #[test]
    fn test_shrink_kind_without_strategy_is_refused() {
        for client in [ProverClient::cpu(), ProverClient::mock()] {
            let (pk, _) = client.setup(test_artifacts::HELLO_WORLD_ELF);
            let refused = client
                .prover
                .prove(&pk, ZKMStdin::new(), ZKMProofKind::Shrink)
                .expect_err("proved the shrink mode without a strategy");
            assert!(refused.to_string().contains("shrink_with"), "{refused}");
        }
    }

    /// The mock prover answers the shrink mode and `shrink_with` with the
    /// strategy's empty proof, without proving.
    #[test]
    fn test_mock_shrink_with() {
        fn mode<S: HashSuite>(client: &ProverClient) {
            let (pk, vk) = client.setup(test_artifacts::HELLO_WORLD_ELF);
            let proof =
                client.prove(&pk, ZKMStdin::new()).shrink_with::<CompactShrink<S>>().run().unwrap();
            let ZKMProof::Shrink(shrink) = &proof.proof else { panic!() };
            assert_eq!(shrink.strategy(), S::ID);
            shrink.decode::<CompactShrink<S>>().unwrap();
            client.verify(&proof, &vk).unwrap();
        }
        let client = ProverClient::mock();
        mode::<Keccak256Suite>(&client);
        mode::<Sha256Suite>(&client);
        mode::<Blake3Suite>(&client);

        let (pk, _) = client.setup(test_artifacts::HELLO_WORLD_ELF);
        let compressed = client.prove(&pk, ZKMStdin::new()).compressed().run().unwrap();
        let ZKMProof::Compressed(reduced) = compressed.proof else { panic!() };
        // On the client itself, which hands the call to its prover. A proof
        // of one strategy does not decode as another's.
        client.shrink_with::<CompactShrink<Blake3Suite>>(*reduced, Default::default()).unwrap();
        let ZKMProof::Shrink(shrink) = client
            .prove(&pk, ZKMStdin::new())
            .shrink_with::<CompactShrink<Blake3Suite>>()
            .run()
            .unwrap()
            .proof
        else {
            panic!()
        };
        assert!(shrink.decode::<CompactShrink<Keccak256Suite>>().is_err());
    }

    /// By default the shrink mode is the compressed proof, then its shrink
    /// where the prover proves, under the mode's strategy and with the
    /// compressed proof's public values.
    #[test]
    fn test_default_prove_shrink_impl() {
        let mut stdin = ZKMStdin::new();
        stdin.write(&10u32);
        let prover = crate::MockProver::new();
        let (pk, _) = prover.setup(test_artifacts::FIBONACCI_ELF);
        let compressed = prover.prove(&pk, stdin.clone(), ZKMProofKind::Compressed).unwrap();

        let mode = crate::provers::ErasedShrinkMode::from_id(Sha256Suite::ID).unwrap();
        let proof = prover
            .prove_shrink_impl(&pk, stdin, Default::default(), Default::default(), &mode)
            .unwrap();
        let ZKMProof::Shrink(shrink) = &proof.proof else { panic!("{:?}", proof.proof) };
        assert_eq!(shrink.strategy(), Sha256Suite::ID);
        assert_eq!(proof.public_values.as_slice(), compressed.public_values.as_slice());
        assert_eq!(proof.zkm_version, compressed.zkm_version);
    }

    use crate::provers::{ErasedShrinkMode, ProofOpts, ProverType};
    use crate::{MockProver, ZKMProvingKey, ZKMVerifyingKey};
    use zkm_core_executor::ZKMContext;
    use zkm_prover::{components::DefaultProverComponents, ZKMProver};

    /// The mock prover, but with its own shrink mode, which answers
    /// with a mark.
    struct OwnShrink(MockProver);
    impl Prover<DefaultProverComponents> for OwnShrink {
        fn id(&self) -> ProverType {
            ProverType::Mock
        }
        fn zkm_prover(&self) -> &ZKMProver<DefaultProverComponents> {
            self.0.zkm_prover()
        }
        fn setup(&self, elf: &[u8]) -> (ZKMProvingKey, ZKMVerifyingKey) {
            self.0.setup(elf)
        }
        fn prove_impl<'a>(
            &'a self,
            pk: &ZKMProvingKey,
            stdin: ZKMStdin,
            opts: ProofOpts,
            context: ZKMContext<'a>,
            kind: ZKMProofKind,
            elf_id: Option<String>,
        ) -> anyhow::Result<(ZKMProofWithPublicValues, u64)> {
            self.0.prove_impl(pk, stdin, opts, context, kind, elf_id)
        }
        fn prove_shrink_impl<'a>(
            &'a self,
            _pk: &ZKMProvingKey,
            _stdin: ZKMStdin,
            _opts: ProofOpts,
            _context: ZKMContext<'a>,
            mode: &ErasedShrinkMode,
        ) -> anyhow::Result<ZKMProofWithPublicValues> {
            anyhow::bail!("the prover's own shrink mode under {}", mode.id())
        }
    }

    /// A client on [`OwnShrink`], with the hello-world program's key.
    fn own_shrink_client() -> (ProverClient, ZKMProvingKey) {
        let client = ProverClient { prover: Box::new(OwnShrink(MockProver::new())) };
        let (pk, _) = client.setup(test_artifacts::HELLO_WORLD_ELF);
        (client, pk)
    }

    /// `ProverClient` hands the shrink mode to its prover, so a prover that
    /// proves it its own way (the network prover) is the one asked.
    #[test]
    fn test_prover_client_hands_prove_shrink_impl_to_its_prover() {
        let (client, pk) = own_shrink_client();
        let mode = ErasedShrinkMode::from_id(Keccak256Suite::ID).unwrap();
        let answer = client
            .prove_shrink_impl(&pk, ZKMStdin::new(), Default::default(), Default::default(), &mode)
            .expect_err("ProverClient proved the shrink mode itself");
        assert_eq!(answer.to_string(), "the prover's own shrink mode under keccak256-v1");
    }

    /// `.shrink_with::<T>().run()` asks the prover for the shrink mode under
    /// `T`, rather than proving the compressed proof and shrinking it itself.
    #[test]
    fn test_run_asks_the_prover_for_the_shrink_mode() {
        let (client, pk) = own_shrink_client();
        let answer = client
            .prove(&pk, ZKMStdin::new())
            .shrink_with::<CompactShrink<Blake3Suite>>()
            .run()
            .expect_err("run proved the shrink mode itself");
        assert_eq!(answer.to_string(), "the prover's own shrink mode under blake3-v1");
    }

    #[test]
    fn test_compress_to_groth16() {
        utils::setup_logger();
        let client = ProverClient::new();
        let elf = test_artifacts::HELLO_WORLD_ELF;
        let (pk, vk) = client.setup(elf);
        let stdin = ZKMStdin::new();

        let proof = client.prove(&pk, stdin.clone()).compressed().run().unwrap();
        client.verify(&proof, &vk).unwrap();

        let client = ProverClient::new();

        let mut stdin = ZKMStdin::new();
        stdin.write::<ZKMPublicValues>(&proof.public_values);

        let ZKMProof::Compressed(proof) = proof.proof else { panic!() };
        stdin.write_proof(*proof, vk.vk.clone());

        let proof = client.prove(&pk, stdin).compress_to_groth16().run().unwrap();
        client.verify(&proof, &vk).unwrap();
    }
}
