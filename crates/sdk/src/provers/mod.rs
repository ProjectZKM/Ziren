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
use zkm_prover::{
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
    /// The hash of a proof of the compact shrink proof mode. Other modes ignore it.
    pub compact_shrink_suite: crate::CompactShrinkSuite,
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
    #[error("Compact shrink verification error: {0}")]
    CompactShrink(anyhow::Error),
    /// `ZKMProof` is public and deserializable, so a structurally impossible
    /// value (an empty `Core` shard vector) is reachable input, not a bug.
    #[error("Malformed proof")]
    MalformedProof,
    /// A representable variant this verifier does not handle, e.g. `DvSnark` or
    /// `CompressToGroth16`. Previously `unreachable!()`.
    #[error("Unsupported proof kind")]
    UnsupportedProofKind,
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

    /// Shrinks a compressed proof to a proof of the compact shrink proof mode under
    /// the given hash, for a caller that already holds the compressed proof.
    ///
    /// The proof is made where this prover proves: a GPU prover asks its
    /// server, every other prover proves on the host.
    fn compact_shrink_compressed(
        &self,
        reduced_proof: zkm_core_executor::ZKMReduceProof<CompressedSC>,
        suite: crate::CompactShrinkSuite,
        opts: ZKMProverOpts,
    ) -> Result<crate::CompactShrinkProof> {
        use crate::{CompactShrinkProof, CompactShrinkSuite};
        use zkm_prover::{Blake3Suite, CompactShrink, Keccak256Suite, Sha256Suite};
        let prover = self.zkm_prover();
        Ok(match suite {
            CompactShrinkSuite::Keccak256 => CompactShrinkProof::Keccak256(Box::new(
                prover.shrink_with::<CompactShrink<Keccak256Suite>>(reduced_proof, opts)?,
            )),
            CompactShrinkSuite::Sha256 => CompactShrinkProof::Sha256(Box::new(
                prover.shrink_with::<CompactShrink<Sha256Suite>>(reduced_proof, opts)?,
            )),
            CompactShrinkSuite::Blake3 => CompactShrinkProof::Blake3(Box::new(
                prover.shrink_with::<CompactShrink<Blake3Suite>>(reduced_proof, opts)?,
            )),
        })
    }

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
                if proof.proof.public_values.len() < zkm_pcs::PROOF_MAX_NUM_PVS {
                    return Err(ZKMVerificationError::MalformedProof);
                }
                let public_values: &PublicValues<Word<_>, _> =
                    proof.proof.public_values.as_slice().borrow();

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

                self.zkm_prover()
                    .verify_compressed(proof, vkey)
                    .map_err(ZKMVerificationError::Recursion)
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
            // Against the compact shrink key this prover derives from setup
            // (`ZKMProver::compact_shrink_vk`), never the proof's own: a
            // proof under another key is one of another program.
            ZKMProof::CompactShrink(proof) => {
                macro_rules! verify {
                    ($proof:expr, $suite:ty) => {{
                        let prover = self.zkm_prover();
                        let trusted = prover
                            .compact_shrink_vk::<$suite>()
                            .map_err(|e| ZKMVerificationError::CompactShrink(e.into()))?;
                        prover
                            .verify_shrink_with::<zkm_prover::CompactShrink<$suite>>(
                                $proof,
                                vkey,
                                &zkm_pcs::shrink::ShrinkVerifierData::from_trusted_key(
                                    trusted.as_ref().clone(),
                                ),
                                &bundle.public_values,
                            )
                            .map_err(|e| {
                                ZKMVerificationError::CompactShrink(anyhow::anyhow!("{e:?}"))
                            })
                    }};
                }
                match proof {
                    crate::CompactShrinkProof::Keccak256(p) => {
                        verify!(p, zkm_prover::Keccak256Suite)
                    }
                    crate::CompactShrinkProof::Sha256(p) => verify!(p, zkm_prover::Sha256Suite),
                    crate::CompactShrinkProof::Blake3(p) => verify!(p, zkm_prover::Blake3Suite),
                }
            }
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
