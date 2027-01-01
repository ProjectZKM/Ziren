//! Compact byte-hash strategies and their native verifier.
use super::{CompactShrinkStrategy, ShrinkRun, ShrinkStrategy};
use std::borrow::Borrow;
use zkm_pcs::shrink::{HashSuite, ShrinkVerifierData};

use p3_field::{PrimeCharacteristicRing, PrimeField32};
use p3_koala_bear::KoalaBear;
use zkm_core_executor::ZKMReduceProof;
use zkm_pcs::{
    CpuProver, MachineProof, MachineProver, MachineVerificationError, StarkGenericConfig,
    StarkVerifyingKey, ZKMProverOpts,
};
use zkm_primitives::io::ZKMPublicValues;
use zkm_recursion_circuit::machine::{
    PublicValuesOutputDigest, RootPublicValues, ZKMWrapWitnessValues,
};
use zkm_recursion_circuit::witness::Witnessable;
use zkm_recursion_compiler::config::InnerConfig;
use zkm_recursion_core::{air::RecursionPublicValues, shape::RecursionShapeConfig, Runtime};

use crate::{
    components::ZKMProverComponents, utils::is_root_public_values_valid, CompactShrink,
    CompressAir, CompressedSC, InnerSC, ShrinkAir, ZKMProver, ZKMRecursionProverError,
    ZKMVerifyingKey,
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

    const ID: &'static str = S::ID;

    /// The run does not depend on the hash suite `S`.
    fn run<C: ZKMProverComponents>(
        prover: &ZKMProver<C>,
        reduced_proof: ZKMReduceProof<CompressedSC>,
    ) -> Result<ShrinkRun, ZKMRecursionProverError> {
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
        let program = prover.compact_shrink_program(&input);
        let mut witness_stream = Vec::new();
        Witnessable::<InnerConfig>::write(&input, &mut witness_stream);
        run_shrink_program(prover, program, witness_stream)
    }

    fn prove_run<P: MachineProver<CompactShrink<S>, ShrinkAir<KoalaBear>>>(
        run: ShrinkRun,
        opts: ZKMProverOpts,
    ) -> Result<ZKMReduceProof<CompactShrink<S>>, ZKMRecursionProverError> {
        prove_compact_run::<S, P>(run, opts)
    }

    fn shrink<C: ZKMProverComponents>(
        prover: &ZKMProver<C>,
        reduced_proof: ZKMReduceProof<CompressedSC>,
        opts: ZKMProverOpts,
    ) -> Result<ZKMReduceProof<Self::Config>, ZKMRecursionProverError> {
        let run = <Self as ShrinkStrategy>::run(prover, reduced_proof)?;
        <Self as ShrinkStrategy>::prove_run::<CpuProver<CompactShrink<S>, ShrinkAir<KoalaBear>>>(
            run, opts,
        )
    }
}

/// The compact shrink keys of a prover, by the type of their hash suite: each
/// entry is an `Arc<StarkVerifyingKey<CompactShrink<S>>>`.
pub type CompactShrinkVkCache =
    std::collections::HashMap<std::any::TypeId, std::sync::Arc<dyn std::any::Any + Send + Sync>>;

impl<C: ZKMProverComponents> ZKMProver<C> {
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

    /// The compact shrink key this prover derives under the suite `S`, from
    /// setup and from no proof.
    ///
    /// A verifier trusts the key checked in for this build
    /// ([`ShrinkVerifierData::pinned`]), which is this key: a test holds the
    /// two equal, and `write_compact_shrink_vks` writes one from the other.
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
        let program = self.dummy_compact_shrink_program()?;
        let (_, vk) = ShrinkAir::shrink_machine(CompactShrink::<S>::default()).setup(&program);
        let vk = std::sync::Arc::new(vk);
        self.compact_shrink_vks_cache.lock().unwrap().insert(suite, vk.clone());
        Ok(vk)
    }

    /// The compact shrink program over a dummy compressed proof of the root's
    /// shape: the program of every compact shrink.
    pub(crate) fn dummy_compact_shrink_program(
        &self,
    ) -> Result<
        std::sync::Arc<zkm_recursion_core::RecursionProgram<KoalaBear>>,
        ZKMRecursionProverError,
    > {
        if !self.vk_verification {
            return Err(ZKMRecursionProverError::RuntimeError(
                "Compact shrink requires recursion-key admission".into(),
            ));
        }
        let mut root = self
            .compress_shape_config
            .as_ref()
            .and_then(|config| config.all_shapes().get(zkm_pcs::jagged::RecursionPins::ROOT_CLASS))
            .map(RecursionShapeConfig::<KoalaBear, CompressAir<KoalaBear>>::as_ordered_shape)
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
        Ok(self.compact_shrink_program(&input))
    }
}

/// Runs a shrink program on its witness.
pub(crate) fn run_shrink_program<C: ZKMProverComponents>(
    prover: &ZKMProver<C>,
    program: std::sync::Arc<zkm_recursion_core::RecursionProgram<KoalaBear>>,
    witness_stream: Vec<zkm_recursion_circuit::witness::WitnessBlock<InnerConfig>>,
) -> Result<ShrinkRun, ZKMRecursionProverError> {
    let mut runtime = Runtime::<zkm_pcs::Val<InnerSC>, zkm_pcs::Challenge<InnerSC>, _>::new(
        program.clone(),
        prover.shrink_prover.machine().config().perm.clone(),
    );
    runtime.witness_stream = witness_stream.into();
    runtime.run().map_err(|e| ZKMRecursionProverError::RuntimeError(e.to_string()))?;
    Ok(ShrinkRun { program, record: runtime.record })
}

/// Proves a shrink run under `CompactShrink<S>` with the prover `P`
/// ([`ShrinkStrategy::prove_run`]), in the smallest row cube that holds the
/// program's tables. That is the cube the program's key fixes
/// ([`compact_shrink_log_row_count`]), since every table of the shrink
/// program has as many rows as its preprocessed table; a program and a key
/// that disagree are refused.
pub(crate) fn prove_compact_run<S, P>(
    run: ShrinkRun,
    opts: ZKMProverOpts,
) -> Result<ZKMReduceProof<CompactShrink<S>>, ZKMRecursionProverError>
where
    S: HashSuite,
    P: MachineProver<CompactShrink<S>, ShrinkAir<KoalaBear>>,
{
    let ShrinkRun { program, record } = run;
    let machine = ShrinkAir::shrink_machine(CompactShrink::<S>::default());
    let log_rows = ShrinkAir::<KoalaBear>::heights(&program)
        .into_iter()
        .map(|(_, rows)| rows.next_power_of_two().trailing_zeros() as usize)
        .max()
        .unwrap_or(0);
    let prover = P::new(machine.with_max_log_row_count(log_rows));
    let (pk, vk) = prover.setup(&program);
    let key_log_rows = compact_shrink_log_row_count(&vk);
    if key_log_rows != log_rows {
        return Err(ZKMRecursionProverError::RuntimeError(format!(
            "compact shrink: the program's tallest table has 2^{log_rows} rows, \
             the key's 2^{key_log_rows}"
        )));
    }
    let mut challenger = prover.machine().config().challenger();
    let mut proof = prover
        .prove(&pk, vec![record], &mut challenger, opts.recursion_opts)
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
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::components::DefaultProverComponents;
    use zkm_pcs::shrink::{shrink_key_digest, Blake3Suite, Keccak256Suite, Sha256Suite};

    /// The key checked in for a suite is the key this build derives, and the
    /// key a proof is made under: setup in the row cube of the proving
    /// machine gives the key of the default machine.
    fn pinned_is_derived<S: HashSuite>(prover: &ZKMProver<DefaultProverComponents>) {
        let derived = prover.compact_shrink_vk::<S>().unwrap();
        let pinned = ShrinkVerifierData::<S>::pinned().expect("a pinned key for the suite");
        assert_eq!(
            *pinned.id(),
            shrink_key_digest(&derived),
            "the pinned compact shrink key of {} is stale: run \
             `cargo run -p zkm-prover --bin write_compact_shrink_vks --release`",
            S::ID
        );
        let program = prover.dummy_compact_shrink_program().unwrap();
        let (_, proving) = compact_shrink_prover::<S>(&derived).setup(&program);
        assert_eq!(shrink_key_digest(&proving), shrink_key_digest(&derived));
    }

    #[test]
    fn pinned_compact_shrink_keys_are_the_derived_keys() {
        let prover = ZKMProver::<DefaultProverComponents>::new_with_vk_verification(Some(true));
        pinned_is_derived::<Keccak256Suite>(&prover);
        pinned_is_derived::<Sha256Suite>(&prover);
        pinned_is_derived::<Blake3Suite>(&prover);
    }

    /// The shrink program of a real root is the dummy root's, whose key is
    /// the pinned one: the compact shrink of a compressed proof runs one
    /// program, whatever was proved.
    #[test]
    fn a_real_root_runs_the_pinned_compact_shrink_program() {
        use zkm_core_executor::ZKMContext;
        use zkm_core_machine::io::ZKMStdin;

        let prover = ZKMProver::<DefaultProverComponents>::new();
        let opts = ZKMProverOpts::default();
        let (_, pk_d, program, vk) = prover.setup(test_artifacts::HELLO_WORLD_ELF);
        let core = prover
            .prove_core(&pk_d, program, &ZKMStdin::new(), opts, ZKMContext::default())
            .unwrap();
        let root = prover.compress(&vk, core, Vec::new(), opts).unwrap();

        let run = <CompactShrink<Keccak256Suite> as ShrinkStrategy>::run(&prover, root).unwrap();
        let pinned = ShrinkVerifierData::<Keccak256Suite>::pinned().unwrap();
        let (_, key) = compact_shrink_prover::<Keccak256Suite>(pinned.vk()).setup(&run.program);
        assert_eq!(shrink_key_digest(&key), *pinned.id());
    }
}
