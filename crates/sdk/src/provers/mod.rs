mod cpu;
mod cuda;
mod mock;

pub use cpu::CpuProver;
pub use cuda::CudaProver;
pub use mock::MockProver;

use itertools::Itertools;
use p3_field::PrimeField32;
use std::borrow::Borrow;
use std::time::Duration;

use anyhow::Result;
use strum_macros::EnumString;
use thiserror::Error;
use zkm_core_executor::ExecutionReport;
use zkm_core_executor::ZKMContext;
use zkm_core_machine::{io::ZKMStdin, ZKM_CIRCUIT_VERSION};
use zkm_pcs::{air::PublicValues, MachineVerificationError, Word, ZKMProverOpts};
use zkm_primitives::io::ZKMPublicValues;
use zkm_prover::binary::{
    components::{DefaultProverComponents, ZKMProverComponents},
    CompressedSC, CoreSC, ZKMCoreProofData, ZKMProver, ZKMProvingKey, ZKMVerifyingKey,
};

use crate::install::{try_install_circuit_artifacts, CircuitArtifacts};
use crate::ProverClient;
use crate::{ZKMProof, ZKMProofKind, ZKMProofWithPublicValues};

/// The type of prover.
#[derive(Debug, PartialEq, EnumString)]
pub enum ProverType {
    Cpu,
    Cuda,
    Mock,
    Network,
}

/// Options to configure proof generation.
#[derive(Clone, Default)]
pub struct ProofOpts {
    /// Options to configure the Ziren prover.
    pub zkm_prover_opts: ZKMProverOpts,
    /// Optional timeout duration for proof generation.
    pub timeout: Option<Duration>,
}

#[derive(Error, Debug)]
pub enum ZKMVerificationError {
    #[error("Invalid public values")]
    InvalidPublicValues,
    #[error("Version mismatch")]
    VersionMismatch(String),
    #[error("Core machine verification error: {0}")]
    Core(MachineVerificationError<CoreSC>),
    #[error("Recursion verification error: {0}")]
    Recursion(MachineVerificationError<CompressedSC>),
    #[error("Plonk verification error: {0}")]
    Plonk(anyhow::Error),
    #[error("Groth16 verification error: {0}")]
    Groth16(anyhow::Error),
    #[error("Binary verification error: {0}")]
    Binary(zkm_prover::ZKMRecursionProverError),
    /// `ZKMProof` is public and deserializable, so a structurally impossible
    /// value (an empty `Core` shard vector) is reachable input, not a bug.
    #[error("Malformed proof")]
    MalformedProof,
    /// A representable variant this verifier does not handle, e.g. `DvSnark` or
    /// `CompressToGroth16`. Previously `unreachable!()`.
    #[error("Unsupported proof kind")]
    UnsupportedProofKind,
}

/// The error of a proof mode that needs the BN254 wrap, which is not yet
/// built over the binary compress root.
pub(crate) fn wrap_unsupported(kind: ZKMProofKind) -> String {
    format!(
        "{kind:?} proofs need the BN254 wrap over the binary compress root, which is not built yet"
    )
}

/// An implementation of [crate::ProverClient].
pub trait Prover<C: ZKMProverComponents>: Send + Sync {
    fn id(&self) -> ProverType;

    fn zkm_prover(&self) -> &ZKMProver<C>;

    fn version(&self) -> &str {
        ZKM_CIRCUIT_VERSION
    }

    /// Executes the program on the given input.
    fn execute(&self, elf: &[u8], stdin: &ZKMStdin) -> Result<(ZKMPublicValues, ExecutionReport)> {
        Ok(self.zkm_prover().execute(elf, stdin, ZKMContext::default())?)
    }

    /// Generate the proving and verifying keys for the given program.
    fn setup(&self, elf: &[u8]) -> (ZKMProvingKey, ZKMVerifyingKey);

    /// Prove the execution of a MIPS ELF with the given inputs, according to the given proof mode.
    fn prove(
        &self,
        pk: &ZKMProvingKey,
        stdin: ZKMStdin,
        kind: ZKMProofKind,
    ) -> Result<ZKMProofWithPublicValues> {
        let proof =
            self.prove_impl(pk, stdin, ProofOpts::default(), ZKMContext::default(), kind, None)?;
        Ok(proof.0)
    }

    /// Prove the execution of a MIPS ELF with the given inputs, according to the given proof mode.
    /// elf_id:
    ///    The SHA-256 hash of the ELF, without the 0x prefix.
    ///    If this field is not none, the network prover will use it to index the cached ELF.
    /// How long this prover spent on the last proof, in milliseconds, when it
    /// knows better than the caller's stopwatch.
    ///
    /// A remote prover times only its own work: a caller that times the RPC
    /// also times the request waiting in the server's queue, which is not
    /// proving time.  `None` means the caller should use its own measurement.
    /// Reading it clears the value.
    fn take_prove_ms(&self) -> Option<u64> {
        None
    }

    fn prove_with_cycles(
        &self,
        pk: &ZKMProvingKey,
        stdin: &ZKMStdin,
        kind: ZKMProofKind,
        elf_id: Option<String>,
    ) -> Result<(ZKMProofWithPublicValues, u64)> {
        self.prove_impl(
            pk,
            stdin.clone(),
            ProofOpts::default(),
            ZKMContext::default(),
            kind,
            elf_id,
        )
    }

    /// Prove the execution of a MIPS ELF with the given inputs, according to the given proof mode.
    fn prove_impl<'a>(
        &'a self,
        pk: &ZKMProvingKey,
        stdin: ZKMStdin,
        opts: ProofOpts,
        context: ZKMContext<'a>,
        kind: ZKMProofKind,
        elf_id: Option<String>,
    ) -> Result<(ZKMProofWithPublicValues, u64)>;

    /// Verify that a Ziren proof is valid given its vkey and metadata.
    /// For Plonk proofs, verifies that the public inputs of the PlonkBn254 proof match
    /// the hash of the VK and the committed public values of the ZKMProofWithPublicValues.
    fn verify(
        &self,
        bundle: &ZKMProofWithPublicValues,
        vkey: &ZKMVerifyingKey,
    ) -> Result<(), ZKMVerificationError> {
        if bundle.zkm_version != self.version() {
            return Err(ZKMVerificationError::VersionMismatch(bundle.zkm_version.clone()));
        }
        match &bundle.proof {
            ZKMProof::Core(proof) => {
                let core = ZKMCoreProofData::from_proof_list(proof.clone());
                let last = core.0.last().ok_or(ZKMVerificationError::MalformedProof)?;
                if last.public_values.len() < zkm_pcs::PROOF_MAX_NUM_PVS {
                    return Err(ZKMVerificationError::MalformedProof);
                }
                let public_values: &PublicValues<Word<_>, _> =
                    last.public_values.as_slice().borrow();

                let committed_value_digest_bytes = public_values
                    .committed_value_digest
                    .iter()
                    .flat_map(|w| w.0.iter().map(|x| x.as_canonical_u32() as u8))
                    .collect_vec();

                for (a, b) in
                    committed_value_digest_bytes.iter().zip_eq(bundle.public_values.hash())
                {
                    if *a != b {
                        return Err(ZKMVerificationError::InvalidPublicValues);
                    }
                }

                self.zkm_prover().verify(&core, vkey).map_err(ZKMVerificationError::Core)
            }
            ZKMProof::Compressed(proof) => {
                let values = proof.root_public_values();
                if values.len() < zkm_recursion_core::air::RECURSIVE_PROOF_NUM_PV_ELTS {
                    return Err(ZKMVerificationError::MalformedProof);
                }
                let public_values: &zkm_recursion_core::air::RecursionPublicValues<u32> =
                    values.borrow();
                let committed_value_digest_bytes = public_values
                    .committed_value_digest
                    .iter()
                    .flat_map(|w| w.0.iter().map(|&x| x as u8))
                    .collect_vec();
                for (a, b) in
                    committed_value_digest_bytes.iter().zip_eq(bundle.public_values.hash())
                {
                    if *a != b {
                        return Err(ZKMVerificationError::InvalidPublicValues);
                    }
                }
                match &**proof {
                    crate::CompressedProof::Binary(proof) => self
                        .zkm_prover()
                        .verify_binary_compressed(proof, vkey, None)
                        .map_err(ZKMVerificationError::Binary),
                    crate::CompressedProof::Word(proof) => {
                        if !proof.keys_checked {
                            tracing::warn!(
                                "word-compressed proof: the nodes did not check their leaves' \
                                 keys and the claims need those keys; only the root, its claims \
                                 chain and the program are verified here"
                            );
                        }
                        ZKMProver::<C>::verify_word_program(proof, vkey)
                            .map_err(ZKMVerificationError::Binary)
                    }
                }
            }
            ZKMProof::Plonk(proof) => self
                .zkm_prover()
                .verify_plonk_bn254(
                    proof,
                    vkey,
                    &bundle.public_values,
                    &if zkm_prover::build::zkm_dev_mode() {
                        zkm_prover::build::plonk_bn254_artifacts_dev_dir()
                    } else {
                        try_install_circuit_artifacts(CircuitArtifacts::Plonk, ZKM_CIRCUIT_VERSION)
                    },
                )
                .map_err(ZKMVerificationError::Plonk),
            ZKMProof::Groth16(proof) => self
                .zkm_prover()
                .verify_groth16_bn254(
                    proof,
                    vkey,
                    &bundle.public_values,
                    &if zkm_prover::build::zkm_dev_mode() {
                        zkm_prover::build::groth16_bn254_artifacts_dev_dir()
                    } else {
                        try_install_circuit_artifacts(
                            CircuitArtifacts::Groth16,
                            ZKM_CIRCUIT_VERSION,
                        )
                    },
                )
                .map_err(ZKMVerificationError::Groth16),
            _ => Err(ZKMVerificationError::UnsupportedProofKind),
        }
    }
}

impl Prover<DefaultProverComponents> for ProverClient {
    fn id(&self) -> ProverType {
        self.prover.id()
    }

    fn take_prove_ms(&self) -> Option<u64> {
        self.prover.take_prove_ms()
    }

    fn zkm_prover(&self) -> &ZKMProver<DefaultProverComponents> {
        self.prover.zkm_prover()
    }

    fn setup(&self, elf: &[u8]) -> (ZKMProvingKey, ZKMVerifyingKey) {
        self.prover.setup(elf)
    }

    fn prove_impl<'a>(
        &'a self,
        pk: &ZKMProvingKey,
        stdin: ZKMStdin,
        opts: ProofOpts,
        context: ZKMContext<'a>,
        kind: ZKMProofKind,
        elf_id: Option<String>,
    ) -> Result<(ZKMProofWithPublicValues, u64)> {
        self.prover.prove_impl(pk, stdin, opts, context, kind, elf_id)
    }

    fn verify(
        &self,
        bundle: &ZKMProofWithPublicValues,
        vkey: &ZKMVerifyingKey,
    ) -> Result<(), ZKMVerificationError> {
        self.prover.verify(bundle, vkey)
    }
}
