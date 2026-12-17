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
        let run = prover.compact_shrink_run(reduced_proof)?;
        prove_compact_shrink_run::<S, CpuProver<CompactShrink<S>, ShrinkAir<KoalaBear>>>(run, opts)
    }
}

/// The compact shrink keys of a prover, by the type of their hash suite: each
/// entry is an `Arc<StarkVerifyingKey<CompactShrink<S>>>`.
pub type CompactShrinkVkCache =
    std::collections::HashMap<std::any::TypeId, std::sync::Arc<dyn std::any::Any + Send + Sync>>;

/// A compact shrink that has run and is not yet proved: the shrink program
/// and the record of its run. The run does not depend on the hash suite or on
/// the prover that proves it ([`prove_compact_shrink_run`]).
pub struct CompactShrinkRun {
    pub program: std::sync::Arc<zkm_recursion_core::RecursionProgram<KoalaBear>>,
    pub record: zkm_recursion_core::ExecutionRecord<KoalaBear>,
}

impl<C: ZKMProverComponents> ZKMProver<C> {
    /// Builds the compact shrink program that verifies `reduced_proof` and
    /// runs it: what [`Self::shrink_with`] proves for a `CompactShrink<S>`.
    /// A prover of another backend proves the run with [`prove_compact_shrink_run`].
    pub fn compact_shrink_run(
        &self,
        reduced_proof: ZKMReduceProof<CompressedSC>,
    ) -> Result<CompactShrinkRun, ZKMRecursionProverError> {
        if !self.vk_verification {
            return Err(ZKMRecursionProverError::RuntimeError(
                "Compact shrink requires recursion-key admission".into(),
            ));
        }
        let ZKMReduceProof { vk, proof } = reduced_proof;
        let vk_merkle_data = self.make_merkle_proofs(std::slice::from_ref(&vk))?;
        let input = ZKMWrapWitnessValues {
            vks_and_proofs: vec![(vk, *proof.jagged_shard_proof)],
            vk_merkle_data,
        };
        let program = self.compact_shrink_program(&input);
        let mut witness_stream = Vec::new();
        Witnessable::<InnerConfig>::write(&input, &mut witness_stream);
        run_compact_shrink(self, program, witness_stream)
    }

    /// The compact shrink program for a compressed proof of the shape of
    /// `input`. It depends on that shape and not on the proof.
    fn compact_shrink_program(
        &self,
        input: &ZKMWrapWitnessValues<CompressedSC>,
    ) -> std::sync::Arc<zkm_recursion_core::RecursionProgram<KoalaBear>> {
        std::sync::Arc::new(
            // The compact shrink is terminal: commit the root digest, which
            // byte-hash verifiers recompute with 7 Poseidon2 permutations
            // instead of 28.
            zkm_recursion_circuit::machine::programs::build_wrap_program_with_digest(
                self.root_prover.machine(),
                input,
                self.root_prover.machine().max_log_row_count(),
                self.vk_verification,
                PublicValuesOutputDigest::ReduceToRoot,
            ),
        )
    }

    /// The compact shrink key of this prover under the suite `S`, from setup
    /// and from no proof: what a verifier trusts
    /// ([`ShrinkVerifierData::from_trusted_key`]).
    ///
    /// A compressed proof is the root of the recursion tree, whose shape is
    /// pinned to one class, so every compact shrink runs the same program and
    /// has this key. The program is built over a dummy proof of that shape,
    /// as the native shrink's is for the key allowlist.
    ///
    /// The first call for a suite builds the program and commits to its
    /// preprocessed tables, a few seconds on the host; later calls answer
    /// from [`Self::compact_shrink_vks_cache`].
    pub fn compact_shrink_vk<S: HashSuite>(
        &self,
    ) -> Result<std::sync::Arc<StarkVerifyingKey<CompactShrink<S>>>, ZKMRecursionProverError> {
        let suite = std::any::TypeId::of::<S>();
        let cached = |cache: &CompactShrinkVkCache| {
            cache
                .get(&suite)
                .map(|vk| vk.clone().downcast().expect("the entry of a suite is that suite's key"))
        };
        if let Some(vk) = cached(&self.compact_shrink_vks_cache.lock().unwrap()) {
            return Ok(vk);
        }
        // Built outside the lock: two first callers may both build the key,
        // which is the same key.
        let vk = std::sync::Arc::new(self.build_compact_shrink_vk::<S>()?);
        self.compact_shrink_vks_cache.lock().unwrap().insert(suite, vk.clone());
        Ok(vk)
    }

    fn build_compact_shrink_vk<S: HashSuite>(
        &self,
    ) -> Result<StarkVerifyingKey<CompactShrink<S>>, ZKMRecursionProverError> {
        if !self.vk_verification {
            return Err(ZKMRecursionProverError::RuntimeError(
                "Compact shrink requires recursion-key admission".into(),
            ));
        }
        let mut root = self
            .compress_shape_config
            .as_ref()
            .and_then(|config| {
                config.get_all_shape_combinations(1).nth(zkm_pcs::jagged::RecursionPins::ROOT_CLASS)
            })
            .and_then(|mut shapes| shapes.pop())
            .ok_or_else(|| {
                ZKMRecursionProverError::RuntimeError(
                    "the compact shrink key needs the fixed recursion shapes".into(),
                )
            })?;
        root.inner.sort();
        let shape = zkm_recursion_circuit::machine::ZKMCompressWithVkeyShape {
            compress_shape: vec![root].into(),
            merkle_tree_height: crate::VK_MERKLE_TREE_HEIGHT,
        };
        let input = ZKMWrapWitnessValues::dummy(self.root_prover.machine(), &shape);
        let program = self.compact_shrink_program(&input);
        let (_, vk) = ShrinkAir::shrink_machine(CompactShrink::<S>::default()).setup(&program);
        Ok(vk)
    }
}

/// Runs a shrink program on its witness.
pub(crate) fn run_compact_shrink<C: ZKMProverComponents>(
    prover: &ZKMProver<C>,
    program: std::sync::Arc<zkm_recursion_core::RecursionProgram<KoalaBear>>,
    witness_stream: Vec<zkm_recursion_circuit::witness::WitnessBlock<InnerConfig>>,
) -> Result<CompactShrinkRun, ZKMRecursionProverError> {
    let mut runtime = Runtime::<zkm_pcs::Val<InnerSC>, zkm_pcs::Challenge<InnerSC>, _>::new(
        program.clone(),
        prover.shrink_prover.machine().config().perm.clone(),
    );
    runtime.witness_stream = witness_stream.into();
    runtime.run().map_err(|e| ZKMRecursionProverError::RuntimeError(e.to_string()))?;
    Ok(CompactShrinkRun { program, record: runtime.record })
}

/// Proves a compact shrink run under `CompactShrink<S>` with the prover `P`,
/// in the row cube the run's key fixes ([`compact_shrink_log_row_count`]).
/// Setup does not depend on the cube, so `P` sets the key up at the machine's
/// default cube and proves at the key's.
///
/// The proof does not depend on `P`: every `P` gives the proof of
/// [`ZKMProver::shrink_with`]. Its serialization may differ in the key's
/// `chip_ordering` alone, a hash map with no fixed order.
pub fn prove_compact_shrink_run<S, P>(
    run: CompactShrinkRun,
    opts: ZKMProverOpts,
) -> Result<ZKMReduceProof<CompactShrink<S>>, ZKMRecursionProverError>
where
    S: HashSuite,
    P: MachineProver<CompactShrink<S>, ShrinkAir<KoalaBear>>,
{
    let CompactShrinkRun { program, record } = run;
    let machine = || ShrinkAir::shrink_machine(CompactShrink::<S>::default());
    // The key outlives the prover that set it up only on the host: a device
    // key may hold that prover's resources, so it lives until the proof.
    let setup_prover = P::new(machine());
    let (pk, vk) = setup_prover.setup(&program);
    let prover = P::new(machine().with_max_log_row_count(compact_shrink_log_row_count(&vk)));
    check_compact_shrink_cube(prover.machine(), &record)?;
    let mut challenger = prover.machine().config().challenger();
    let mut proof = prover
        .prove(&pk, vec![record], &mut challenger, opts.recursion_opts)
        .map_err(|e| ZKMRecursionProverError::RuntimeError(e.to_string()))?;
    Ok(ZKMReduceProof { vk, proof: proof.shard_proofs.pop().expect("one shrink shard") })
}

/// Refuses a run with a table past the machine's row cube.
fn check_compact_shrink_cube<S: HashSuite>(
    machine: &zkm_pcs::StarkMachine<CompactShrink<S>, ShrinkAir<KoalaBear>>,
    record: &zkm_recursion_core::ExecutionRecord<KoalaBear>,
) -> Result<(), ZKMRecursionProverError> {
    let cube = 1usize << machine.max_log_row_count();
    match machine
        .chips()
        .iter()
        .filter_map(|chip| Some((chip.name(), chip.num_rows(record)?)))
        .find(|(_, rows)| *rows > cube)
    {
        Some((name, rows)) => Err(ZKMRecursionProverError::RuntimeError(format!(
            "compact shrink: {name} has {rows} rows, past the {cube}-row cube"
        ))),
        None => Ok(()),
    }
}

/// Runs a shrink program on its witness and proves the run under
/// `CompactShrink<S>`.
#[cfg(feature = "zk")]
pub(crate) fn prove_compact_shrink<S: HashSuite, C: ZKMProverComponents>(
    prover: &ZKMProver<C>,
    program: std::sync::Arc<zkm_recursion_core::RecursionProgram<KoalaBear>>,
    witness_stream: Vec<zkm_recursion_circuit::witness::WitnessBlock<InnerConfig>>,
    opts: ZKMProverOpts,
) -> Result<ZKMReduceProof<CompactShrink<S>>, ZKMRecursionProverError> {
    let run = run_compact_shrink(prover, program, witness_stream)?;
    prove_compact_shrink_run::<S, CpuProver<CompactShrink<S>, ShrinkAir<KoalaBear>>>(run, opts)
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
}
