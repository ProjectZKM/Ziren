//! Compact byte-hash strategies and their native verifier.
use super::{CompactShrinkStrategy, ShrinkStrategy};
use std::borrow::Borrow;
use zkm_pcs::shrink::{HashSuite, ShrinkVerifierData};

use p3_field::{PrimeCharacteristicRing, PrimeField32};
use p3_koala_bear::KoalaBear;
use zkm_core_executor::ZKMReduceProof;
use zkm_pcs::{
    CpuProver, MachineAir, MachineProof, MachineProver, MachineVerificationError,
    StarkGenericConfig, StarkVerifyingKey, ZKMProverOpts,
};
use zkm_primitives::io::ZKMPublicValues;
use zkm_recursion_circuit::machine::{
    PublicValuesOutputDigest, RootPublicValues, ZKMWrapWitnessValues,
};
use zkm_recursion_circuit::witness::Witnessable;
use zkm_recursion_compiler::config::InnerConfig;
use zkm_recursion_core::{air::RecursionPublicValues, Runtime};

use crate::{
    components::ZKMProverComponents, utils::is_root_public_values_valid, CompactShrink,
    CompressedSC, InnerSC, ShrinkAir, ZKMProver, ZKMRecursionProverError, ZKMVerifyingKey,
};

/// `log2` of the compact shrink machine's row cube under the key `vk`: the
/// smallest that holds the key's tallest preprocessed table. Every table of
/// the shrink program has as many rows as its preprocessed table, so the key
/// fixes the cube, and the key ID binds it through the table heights. Each
/// row variable is a GKR layer and a zerocheck round of the on-chain verifier.
#[must_use]
pub fn compact_shrink_log_row_count<S: HashSuite>(
    vk: &StarkVerifyingKey<CompactShrink<S>>,
) -> usize {
    vk.chip_information.iter().map(|(_, domain, _)| domain.log_size).max().unwrap_or(0)
}

/// The compact shrink prover for the key `vk`, in the row cube the key fixes
/// ([`compact_shrink_log_row_count`]). Construct only when this optional
/// shrink is needed. Existing prover construction and the Groth16/PLONK path
/// allocate no extra shrink machine.
pub fn compact_shrink_prover<S: HashSuite>(
    vk: &StarkVerifyingKey<CompactShrink<S>>,
) -> CpuProver<CompactShrink<S>, ShrinkAir<KoalaBear>> {
    CpuProver::new(
        ShrinkAir::shrink_machine(CompactShrink::<S>::default())
            .with_max_log_row_count(compact_shrink_log_row_count(vk)),
    )
}

impl<S: HashSuite> ShrinkStrategy for CompactShrink<S> {
    type Config = CompactShrink<S>;

    fn shrink<C: ZKMProverComponents>(
        prover: &ZKMProver<C>,
        reduced_proof: ZKMReduceProof<CompressedSC>,
        opts: ZKMProverOpts,
    ) -> Result<ZKMReduceProof<Self::Config>, ZKMRecursionProverError> {
        if !prover.vk_verification {
            return Err(ZKMRecursionProverError::RuntimeError(
                "Compact shrink requires recursion-key admission".into(),
            ));
        }
        let ZKMReduceProof { vk, proof } = reduced_proof;
        let vk_merkle_data = prover.make_merkle_proofs(std::slice::from_ref(&vk))?;
        let input = ZKMWrapWitnessValues {
            vks_and_proofs: vec![(vk, *proof.jagged_shard_proof)],
            vk_merkle_data,
        };
        let program = std::sync::Arc::new(
            // The compact shrink is terminal: commit the root digest, which
            // byte-hash verifiers recompute with 7 Poseidon2 permutations
            // instead of 28.
            zkm_recursion_circuit::machine::programs::build_wrap_program_with_digest(
                prover.root_prover.machine(),
                &input,
                prover.root_prover.machine().max_log_row_count(),
                prover.vk_verification,
                PublicValuesOutputDigest::ReduceToRoot,
            ),
        );
        let mut witness_stream = Vec::new();
        Witnessable::<InnerConfig>::write(&input, &mut witness_stream);
        prove_compact::<S, C>(prover, program, witness_stream, opts)
    }
}

/// Runs a shrink program on its witness and proves the run under
/// `CompactShrink<S>`.
pub(crate) fn prove_compact<S: HashSuite, C: ZKMProverComponents>(
    prover: &ZKMProver<C>,
    program: std::sync::Arc<zkm_recursion_core::RecursionProgram<KoalaBear>>,
    witness_stream: Vec<zkm_recursion_circuit::witness::WitnessBlock<InnerConfig>>,
    opts: ZKMProverOpts,
) -> Result<ZKMReduceProof<CompactShrink<S>>, ZKMRecursionProverError> {
    let mut runtime = Runtime::<zkm_pcs::Val<InnerSC>, zkm_pcs::Challenge<InnerSC>, _>::new(
        program.clone(),
        prover.shrink_prover.machine().config().perm.clone(),
    );
    runtime.witness_stream = witness_stream.into();
    runtime.run().map_err(|e| ZKMRecursionProverError::RuntimeError(e.to_string()))?;
    let (pk, vk) = ShrinkAir::shrink_machine(CompactShrink::<S>::default()).setup(&program);
    let prover = compact_shrink_prover::<S>(&vk);
    let cube = 1usize << prover.machine().max_log_row_count();
    if let Some((name, rows)) = prover
        .machine()
        .chips()
        .iter()
        .filter_map(|chip| Some((chip.name(), chip.num_rows(&runtime.record)?)))
        .find(|(_, rows)| *rows > cube)
    {
        return Err(ZKMRecursionProverError::RuntimeError(format!(
            "compact shrink: {name} has {rows} rows, past the {cube}-row cube"
        )));
    }
    let mut challenger = prover.machine().config().challenger();
    let mut proof = prover
        .prove(&pk, vec![runtime.record], &mut challenger, opts.recursion_opts)
        .map_err(|e| ZKMRecursionProverError::RuntimeError(e.to_string()))?;
    Ok(ZKMReduceProof { vk, proof: proof.shard_proofs.pop().expect("one shrink shard") })
}

impl<S: HashSuite> CompactShrinkStrategy for CompactShrink<S> {
    type Suite = S;
}

impl<C: ZKMProverComponents> ZKMProver<C> {
    /// Authenticate the shrink key, application key, recursion root and full
    /// committed public-values digest. The expected shrink ID MUST come from
    /// independently approved setup, never from the submitted proof itself.
    pub fn verify_shrink_with<T: CompactShrinkStrategy>(
        &self,
        proof: &ZKMReduceProof<CompactShrink<T::Suite>>,
        application_vk: &ZKMVerifyingKey,
        trusted: &ShrinkVerifierData<T::Suite>,
        public_values: &ZKMPublicValues,
    ) -> Result<(), MachineVerificationError<CompactShrink<T::Suite>>> {
        use crate::HashableKey;
        use zkm_pcs::shard_level::shard_proof::EvaluationProof;
        if !self.vk_verification || zkm_pcs::shrink::shrink_key_digest(&proof.vk) != *trusted.id() {
            return Err(MachineVerificationError::InvalidVerificationKey);
        }
        if proof.proof.public_values.len() != zkm_recursion_core::air::RECURSIVE_PROOF_NUM_PV_ELTS {
            return Err(MachineVerificationError::InvalidPublicValues(
                "shrink public-value length",
            ));
        }
        let bytes = match &proof.proof.jagged_shard_proof.evaluation_proof {
            EvaluationProof::Bytes(bytes) => bytes,
            _ => return Err(MachineVerificationError::InvalidPublicValues("shrink WHIR opening")),
        };
        let bundle = zkm_pcs::jagged_pcs::jagged::JaggedPcsProofGeneric::<
            zkm_pcs::shrink::CompactMmcs<T::Suite>,
        >::from_bytes_for_verification(bytes)
        .ok_or(MachineVerificationError::InvalidPublicValues("shrink WHIR encoding"))?;
        if bundle.commit.original_commitment.roots().len() != 1 {
            return Err(MachineVerificationError::InvalidPublicValues(
                "shrink requires single-root cap",
            ));
        }
        let prover = compact_shrink_prover::<T::Suite>(trusted.vk());
        let mut challenger = prover.machine().config().challenger();
        prover.machine().verify(
            trusted.vk(),
            &MachineProof::from_shards(vec![proof.proof.clone()]),
            &mut challenger,
        )?;
        // The shrink AIR constrains only `pv.digest`. The compact shrink commits
        // the root digest (`ReduceToRoot`), so recomputing it binds exactly the
        // statement fields: application key, committed-value digest, exit code
        // and recursion root. Completeness, including the execution-shard flag,
        // is enforced in-circuit; the flag checks below are defensive.
        let root: &RootPublicValues<_> = proof.proof.public_values.as_slice().borrow();
        let pv: &RecursionPublicValues<_> = proof.proof.public_values.as_slice().borrow();
        if !is_root_public_values_valid(self.compress_prover.machine().config(), root)
            || pv.vk_root != self.recursion_vk_root
            || pv.zkm_vk_digest != application_vk.hash_koalabear()
            || pv.is_complete != KoalaBear::ONE
            || pv.contains_execution_shard != KoalaBear::ONE
            || pv.exit_code != KoalaBear::ZERO
        {
            return Err(MachineVerificationError::InvalidPublicValues(
                "shrink application binding",
            ));
        }
        if pv
            .committed_value_digest
            .iter()
            .flat_map(|w| w.0.iter())
            .zip(public_values.hash())
            .any(|(value, byte)| value.as_canonical_u32() != u32::from(byte))
        {
            return Err(MachineVerificationError::InvalidPublicValues(
                "public values digest mismatch",
            ));
        }
        Ok(())
    }

    /// Authenticate the shrink key, application key, recursion root and full
    /// 256-bit BLAKE3 public-values digest (`public_values.hash_blake3()`),
    /// independent of legacy `ZKM_IMM_WRAP_VK` settings.
    pub fn verify_shrink_blake3<T: CompactShrinkStrategy>(
        &self,
        proof: &ZKMReduceProof<CompactShrink<T::Suite>>,
        application_vk: &ZKMVerifyingKey,
        trusted: &ShrinkVerifierData<T::Suite>,
        public_values: &ZKMPublicValues,
    ) -> Result<(), MachineVerificationError<CompactShrink<T::Suite>>> {
        use crate::HashableKey;
        use zkm_pcs::shard_level::shard_proof::EvaluationProof;
        if zkm_pcs::shrink::shrink_key_digest(&proof.vk) != *trusted.id() {
            return Err(MachineVerificationError::InvalidVerificationKey);
        }
        if proof.proof.public_values.len() != zkm_recursion_core::air::RECURSIVE_PROOF_NUM_PV_ELTS {
            return Err(MachineVerificationError::InvalidPublicValues(
                "shrink public-value length",
            ));
        }
        let bytes = match &proof.proof.jagged_shard_proof.evaluation_proof {
            EvaluationProof::Bytes(bytes) => bytes,
            _ => return Err(MachineVerificationError::InvalidPublicValues("shrink WHIR opening")),
        };
        let bundle = zkm_pcs::jagged_pcs::jagged::JaggedPcsProofGeneric::<
            zkm_pcs::shrink::CompactMmcs<T::Suite>,
        >::from_bytes_for_verification(bytes)
        .ok_or(MachineVerificationError::InvalidPublicValues("shrink WHIR encoding"))?;
        if bundle.commit.original_commitment.roots().len() != 1 {
            return Err(MachineVerificationError::InvalidPublicValues(
                "shrink requires single-root cap",
            ));
        }
        let prover = compact_shrink_prover::<T::Suite>(trusted.vk());
        let mut challenger = prover.machine().config().challenger();
        prover.machine().verify(
            trusted.vk(),
            &MachineProof::from_shards(vec![proof.proof.clone()]),
            &mut challenger,
        )?;
        let root: &RootPublicValues<_> = proof.proof.public_values.as_slice().borrow();
        let pv: &RecursionPublicValues<_> = proof.proof.public_values.as_slice().borrow();
        if !is_root_public_values_valid(self.compress_prover.machine().config(), root)
            || pv.vk_root != self.recursion_vk_root
            || pv.zkm_vk_digest != application_vk.hash_koalabear()
            || pv.is_complete != KoalaBear::ONE
            || pv.contains_execution_shard != KoalaBear::ONE
            || pv.exit_code != KoalaBear::ZERO
        {
            return Err(MachineVerificationError::InvalidPublicValues(
                "shrink application binding",
            ));
        }
        if pv
            .committed_value_digest
            .iter()
            .flat_map(|w| w.0.iter())
            .zip(public_values.hash_blake3())
            .any(|(value, byte)| value.as_canonical_u32() != u32::from(byte))
        {
            return Err(MachineVerificationError::InvalidPublicValues(
                "public values BLAKE3 digest mismatch",
            ));
        }
        Ok(())
    }
}
