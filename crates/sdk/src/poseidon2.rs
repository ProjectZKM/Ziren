//! Native Poseidon2 recursion. Its keys and proof stream are distinct from Binary and Word.

use std::borrow::Borrow;

use anyhow::{ensure, Result};
use bincode::Options;
use p3_field::PrimeField32;
use serde::{Deserialize, Serialize};
use zkm_core_executor::ZKMReduceProof;
use zkm_pcs::ZKMProverOpts;
use zkm_prover::ZKMProver;
use zkm_recursion_core::air::{RecursionPublicValues, RECURSIVE_PROOF_NUM_PV_ELTS};

pub use zkm_prover::{
    Blake3Suite, CompactShrink, CompressedSC, HashableKey, ZKMProvingKey, ZKMVerifyingKey,
};

use crate::{ExecutionReport, ZKMContext, ZKMPublicValues, ZKMStdin, ZKM_CIRCUIT_VERSION};

pub type CompressedProof = ZKMReduceProof<CompressedSC>;

// The fixed-width bincode discriminant of StarkVerifier's ZKMProof::Compressed.
const COMPRESSED: u32 = 1;

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct ProofWithPublicValues {
    pub proof: CompressedProof,
    pub public_values: ZKMPublicValues,
    pub zkm_version: String,
}

impl ProofWithPublicValues {
    /// Encode only the proof for StarkVerifier. Public values and version travel separately.
    pub fn bytes(&self) -> Result<Vec<u8>> {
        Ok(bincode::serialize(&(COMPRESSED, &self.proof))?)
    }
}

/// Decode exactly one compressed artifact before adding it to the deferred stream.
pub fn decode_compressed(bytes: &[u8]) -> Result<CompressedProof> {
    ensure!(bytes.starts_with(&COMPRESSED.to_le_bytes()), "expected compressed proof");
    let proof: CompressedProof = bincode::DefaultOptions::new()
        .with_fixint_encoding()
        .reject_trailing_bytes()
        .with_limit(bytes.len() as u64)
        .deserialize(&bytes[4..])?;
    ensure!(
        proof.proof.public_values.len() == RECURSIVE_PROOF_NUM_PV_ELTS,
        "invalid public values length"
    );
    Ok(proof)
}

/// CPU client using Ziren's native prover configuration (respects `VERIFY_VK`).
pub struct ProverClient {
    prover: ZKMProver,
}

impl ProverClient {
    /// Build recursion programs lazily to avoid prewarming unrelated shapes.
    pub fn cpu() -> Self {
        Self { prover: ZKMProver::uninitialized() }
    }

    /// Derive both keys locally from the guest ELF.
    pub fn setup(&self, elf: &[u8]) -> (ZKMProvingKey, ZKMVerifyingKey) {
        let (pk, _, _, vk) = self.prover.setup(elf);
        (pk, vk)
    }

    /// Execute the guest with deferred verification enabled.
    pub fn execute(
        &self,
        elf: &[u8],
        stdin: &ZKMStdin,
    ) -> Result<(ZKMPublicValues, ExecutionReport)> {
        Ok(self.prover.execute(elf, stdin, ZKMContext::default())?)
    }

    /// Compress the execution together with the proofs in guest syscall order.
    pub fn prove_compressed(
        &self,
        pk: &ZKMProvingKey,
        stdin: &ZKMStdin,
    ) -> Result<(ProofWithPublicValues, u64)> {
        let program = self.prover.get_program(&pk.elf).map_err(|e| anyhow::anyhow!("{e}"))?;
        let opts = ZKMProverOpts::default();
        let core = self.prover.prove_core(&pk.pk, program, stdin, opts, ZKMContext::default())?;
        let cycles = core.cycles;
        let public_values = core.public_values.clone();
        let deferred = stdin.proofs.iter().map(|(proof, _)| proof.clone()).collect();
        let proof = self.prover.compress(&pk.vk, core, deferred, opts)?;
        Ok((
            ProofWithPublicValues { proof, public_values, zkm_version: ZKM_CIRCUIT_VERSION.into() },
            cycles,
        ))
    }

    /// Check the version and public output as well as the proof and application key.
    pub fn verify(&self, bundle: &ProofWithPublicValues, vk: &ZKMVerifyingKey) -> Result<()> {
        ensure!(bundle.zkm_version == ZKM_CIRCUIT_VERSION, "unexpected circuit version");
        let values = &bundle.proof.proof.public_values;
        ensure!(values.len() == RECURSIVE_PROOF_NUM_PV_ELTS, "invalid public values length");
        let public: &RecursionPublicValues<_> = values.as_slice().borrow();
        let digest = public
            .committed_value_digest
            .iter()
            .flat_map(|word| word.0.iter().map(|x| x.as_canonical_u32()));
        ensure!(
            digest.eq(bundle.public_values.hash_blake3().map(u32::from)),
            "public values mismatch"
        );
        self.prover.verify_compressed(&bundle.proof, vk)?;
        Ok(())
    }

    /// Shrink a verified application proof with the compact BLAKE3 suite.
    pub fn shrink(
        &self,
        bundle: ProofWithPublicValues,
        vk: &ZKMVerifyingKey,
    ) -> Result<ZKMReduceProof<CompactShrink<Blake3Suite>>> {
        self.verify(&bundle, vk)?;
        Ok(self
            .prover
            .shrink_with::<CompactShrink<Blake3Suite>>(bundle.proof, ZKMProverOpts::default())?)
    }
}
