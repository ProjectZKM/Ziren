/// The recursion verifying-key-allowlist root baked into the generated Solidity
/// verifier. Kept next to `crates/verifier/bn254-vk/vk_root.bin`, which
/// `cargo run -p zkm-prover --bin write_vk_root --release` regenerates.
static VK_ROOT_BYTES: &[u8; 32] = include_bytes!("../../../verifier/bn254-vk/vk_root.bin");

use std::{
    fs::File,
    io::{Read, Write},
    path::{Path, PathBuf},
};

use crate::{
    ffi::{
        build_plonk_bn254, build_plonk_bn254_unsafe_dev, prove_plonk_bn254, test_plonk_bn254,
        verify_plonk_bn254,
    },
    witness::GnarkWitness,
    PlonkBn254Proof,
};

use anyhow::Result;
use num_bigint::BigUint;
use sha2::{Digest, Sha256};
use zkm_core_machine::ZKM_CIRCUIT_VERSION;
use zkm_recursion_compiler::{
    constraints::Constraint,
    ir::{Config, Witness},
};

/// A prover that can generate proofs with the PLONK protocol using bindings to Gnark.
#[derive(Debug, Clone)]
pub struct PlonkBn254Prover;

impl PlonkBn254Prover {
    /// Creates a new [PlonkBn254Prover].
    pub fn new() -> Self {
        Self
    }

    pub fn get_vkey_hash(build_dir: &Path) -> [u8; 32] {
        let vkey_path = build_dir.join("plonk_vk.bin");
        let vk_bin_bytes = std::fs::read(vkey_path).unwrap();
        Sha256::digest(vk_bin_bytes).into()
    }

    /// Executes the prover in testing mode with a circuit definition and witness.
    pub fn test<C: Config>(constraints: Vec<Constraint>, witness: Witness<C>) {
        let serialized = serde_json::to_string(&constraints).unwrap();

        let mut constraints_file = tempfile::NamedTempFile::new().unwrap();
        constraints_file.write_all(serialized.as_bytes()).unwrap();

        let mut witness_file = tempfile::NamedTempFile::new().unwrap();
        let gnark_witness = GnarkWitness::new(witness);
        let serialized = serde_json::to_string(&gnark_witness).unwrap();
        witness_file.write_all(serialized.as_bytes()).unwrap();

        test_plonk_bn254(
            witness_file.path().to_str().unwrap(),
            constraints_file.path().to_str().unwrap(),
        );
    }

    /// Builds the PLONK circuit locally, with the Aztec Ignition SRS.
    pub fn build<C: Config>(constraints: Vec<Constraint>, witness: Witness<C>, build_dir: PathBuf) {
        Self::build_with(constraints, witness, build_dir, build_plonk_bn254);
    }

    /// Builds the PLONK circuit with parameters whose secret the build draws instead of the Aztec
    /// Ignition SRS. Proofs under these keys show nothing: for tests only.
    pub fn build_unsafe_dev<C: Config>(
        constraints: Vec<Constraint>,
        witness: Witness<C>,
        build_dir: PathBuf,
    ) {
        Self::build_with(constraints, witness, build_dir, build_plonk_bn254_unsafe_dev);
    }

    fn build_with<C: Config>(
        constraints: Vec<Constraint>,
        witness: Witness<C>,
        build_dir: PathBuf,
        build_keys: fn(&str),
    ) {
        let serialized = serde_json::to_string(&constraints).unwrap();

        let constraints_path = build_dir.join("constraints.json");
        let mut file = File::create(constraints_path).unwrap();
        file.write_all(serialized.as_bytes()).unwrap();

        let witness_path = build_dir.join("plonk_witness.json");
        let gnark_witness = GnarkWitness::new(witness);
        let mut file = File::create(witness_path).unwrap();
        let serialized = serde_json::to_string(&gnark_witness).unwrap();
        file.write_all(serialized.as_bytes()).unwrap();

        build_keys(build_dir.to_str().unwrap());

        Self::build_contracts(build_dir);
    }

    /// Renders `ZKMVerifierPlonk.sol` for the circuit in `build_dir` (its verifier hash, the
    /// circuit version and the vk root this crate is built with) and prepares the exported
    /// `PlonkVerifier.sol`; running it again on the same directory gives the same files.
    pub fn build_contracts(build_dir: PathBuf) {
        let zkm_verifier_path = build_dir.join("ZKMVerifierPlonk.sol");
        let vkey_hash = Self::get_vkey_hash(&build_dir);
        let zkm_verifier_str = include_str!("../assets/ZKMVerifierPlonk.txt")
            .replace("{ZKM_CIRCUIT_VERSION}", ZKM_CIRCUIT_VERSION)
            .replace("{VERIFIER_HASH}", format!("0x{}", hex::encode(vkey_hash)).as_str())
            .replace("{VK_ROOT}", format!("0x{}", hex::encode(*VK_ROOT_BYTES)).as_str())
            .replace("{PROOF_SYSTEM}", "Plonk");
        let mut zkm_verifier_file = File::create(zkm_verifier_path).unwrap();
        zkm_verifier_file.write_all(zkm_verifier_str.as_bytes()).unwrap();

        let plonk_verifier_path = build_dir.join("PlonkVerifier.sol");
        Self::modify_plonk_verifier(&plonk_verifier_path);
    }

    /// Generates a PLONK proof given a witness.
    pub fn prove<C: Config>(&self, witness: Witness<C>, build_dir: PathBuf) -> PlonkBn254Proof {
        let mut witness_file = tempfile::NamedTempFile::new().unwrap();
        let gnark_witness = GnarkWitness::new(witness);
        let serialized = serde_json::to_string(&gnark_witness).unwrap();
        witness_file.write_all(serialized.as_bytes()).unwrap();

        let mut proof =
            prove_plonk_bn254(build_dir.to_str().unwrap(), witness_file.path().to_str().unwrap());
        proof.plonk_vkey_hash = Self::get_vkey_hash(&build_dir);
        proof
    }

    /// Verify a PLONK proof and verify that the supplied vkey_hash and committed_values_digest
    /// match.
    pub fn verify(
        &self,
        proof: &PlonkBn254Proof,
        vkey_hash: &BigUint,
        committed_values_digest: &BigUint,
        vk_root: &BigUint,
        build_dir: &Path,
    ) -> Result<()> {
        if proof.plonk_vkey_hash != Self::get_vkey_hash(build_dir) {
            return Err(anyhow::anyhow!(
                "Proof vkey hash does not match circuit vkey hash, it was generated with a different circuit."
            ));
        }
        verify_plonk_bn254(
            build_dir
                .to_str()
                .ok_or_else(|| anyhow::anyhow!("Failed to convert build dir to string"))?,
            &proof.raw_proof,
            &vkey_hash.to_string(),
            &committed_values_digest.to_string(),
            &vk_root.to_string(),
        )
        .map_err(|e| anyhow::anyhow!("failed to verify proof: {e}"))
    }

    /// Modify the PlonkVerifier so that it works with the ZKMVerifier.
    fn modify_plonk_verifier(file_path: &Path) {
        let mut content = String::new();
        File::open(file_path).unwrap().read_to_string(&mut content).unwrap();

        content = content.replace("pragma solidity ^0.8.19;", "pragma solidity ^0.8.20;");

        let mut file = File::create(file_path).unwrap();
        file.write_all(content.as_bytes()).unwrap();
    }
}

impl Default for PlonkBn254Prover {
    fn default() -> Self {
        Self::new()
    }
}
