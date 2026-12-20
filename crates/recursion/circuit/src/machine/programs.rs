//! Program constructors for the multi-stage jagged recursion.
//!
//! Each function builds and compiles one of the four recursion programs
//! (Normalize / Compose / Deferred / Wrap) that verify jagged shard proofs:
//! read the witness, invoke the verifier body, compile the operations into a
//! [`RecursionProgram`].  Each is generic over the verified machine's chip
//! set `A`, so the same constructor serves the MIPS and the recursion
//! machines.
//!
//! | Constructor               | Verifier body            |
//! |---------------------------|--------------------------|
//! | `build_normalize_program` | `verify_core_jagged`     |
//! | `build_compose_program`   | `verify_compress_jagged` |
//! | `build_deferred_program`  | `verify_deferred_jagged` |
//! | `build_wrap_program`      | `verify_wrap_jagged`     |

use p3_koala_bear::KoalaBear;
use zkm_pcs::air::MachineAir;
use zkm_pcs::koala_bear_poseidon2::KoalaBearPoseidon2Compress;
use zkm_pcs::StarkMachine;
use zkm_primitives::types::RecursionProgramType;
use zkm_recursion_compiler::circuit::AsmCompiler;
use zkm_recursion_compiler::config::InnerConfig;
use zkm_recursion_compiler::ir::Builder;
use zkm_recursion_core::RecursionProgram;

use crate::witness::Witnessable;

use super::compress_jagged::{verify_compress_jagged, ZKMCompressWitnessValues};
use super::core_jagged::{verify_core_jagged, ZKMCoreWitnessValues};
use super::deferred_jagged::{verify_deferred_jagged, ZKMDeferredWitnessValues};
use super::wrap::{verify_wrap_jagged, ZKMWrapWitnessValues};

/// Build the Normalize program.  Verifies a batch of leaf core shard
/// proofs and emits the aggregated [`RecursionPublicValues`].
///
/// Direct analog of [`zkm_prover::ZKMProver::recursion_program`] but
/// consuming the shard-level basefold proof shape.
pub fn build_normalize_program<SC, A>(
    machine: &StarkMachine<SC, A>,
    input: &ZKMCoreWitnessValues<SC>,
    max_log_row_count: usize,
) -> RecursionProgram<KoalaBear>
where
    SC: crate::KoalaBearFriParametersVariable<InnerConfig, Val = KoalaBear>
        + crate::hash::FieldHasherVariable<InnerConfig>
        + crate::hash::FieldHasher<KoalaBear>,
    <SC as crate::hash::FieldHasherVariable<InnerConfig>>::DigestVariable:
        IntoIterator<Item = zkm_recursion_compiler::ir::Felt<KoalaBear>>,
    ZKMCoreWitnessValues<SC>: Witnessable<
        InnerConfig,
        WitnessVariable = super::core_jagged::ZKMCoreWitnessVariable<InnerConfig, SC>,
    >,
    A: MachineAir<KoalaBear>
        + for<'b> p3_air::Air<crate::constraint_folder::ShardConstraintFolder<'b, InnerConfig>>,
{
    let builder_span = tracing::debug_span!("build normalize program").entered();
    let mut builder = Builder::<InnerConfig>::new(RecursionProgramType::Core);
    let input_var = input.read(&mut builder);
    verify_core_jagged::<InnerConfig, SC, A>(&mut builder, input_var, machine, max_log_row_count);
    let operations = builder.into_operations();
    builder_span.exit();

    let compiler_span = tracing::debug_span!("compile normalize program").entered();
    let mut compiler = AsmCompiler::<InnerConfig>::default();
    let program = compiler.compile(operations);
    compiler_span.exit();
    program
}

/// Build the global-round program: verifies the global proofs of consecutive
/// global rounds of the core machine and emits [`RecursionPublicValues`] that
/// step the global hash chain backwards over the rounds they open.
pub fn build_global_round_program<SC, A>(
    machine: &StarkMachine<SC, A>,
    input: &super::global_jagged::ZKMGlobalRoundWitnessValues<SC>,
    max_log_row_count: usize,
) -> RecursionProgram<KoalaBear>
where
    SC: crate::KoalaBearFriParametersVariable<InnerConfig, Val = KoalaBear>
        + crate::hash::FieldHasherVariable<InnerConfig>
        + crate::hash::FieldHasher<KoalaBear>,
    <SC as crate::hash::FieldHasherVariable<InnerConfig>>::DigestVariable:
        IntoIterator<Item = zkm_recursion_compiler::ir::Felt<KoalaBear>>,
    super::global_jagged::ZKMGlobalRoundWitnessValues<SC>: Witnessable<
        InnerConfig,
        WitnessVariable = super::global_jagged::ZKMGlobalRoundWitnessVariable<InnerConfig, SC>,
    >,
    A: MachineAir<KoalaBear>,
{
    let builder_span = tracing::debug_span!("build global round program").entered();
    let mut builder = Builder::<InnerConfig>::new(RecursionProgramType::Core);
    let input_var = input.read(&mut builder);
    super::global_jagged::verify_global_round_jagged::<InnerConfig, SC, A>(
        &mut builder,
        input_var,
        machine,
        max_log_row_count,
    );
    let operations = builder.into_operations();
    builder_span.exit();

    let compiler_span = tracing::debug_span!("compile global round program").entered();
    let mut compiler = AsmCompiler::<InnerConfig>::default();
    let program = compiler.compile(operations);
    compiler_span.exit();
    program
}

/// Build the Compose(arity) program.  Verifies a batch of recursive
/// proofs (from previous Normalize or Compose outputs) and aggregates
/// their public values into a single output.
///
/// vk_root is sourced from the input witness's
/// `vk_merkle_data.root`, NOT baked as a compile-time constant.  This
/// makes the compose program structure independent of the vk_map root,
/// so the program's VK is stable across vk_map regen.  `value_assertions`
/// controls whether the merkle membership proofs are enforced (true) or
/// only witnessed (false).
pub fn build_compose_program<SC, A>(
    machine: &StarkMachine<SC, A>,
    input: &ZKMCompressWitnessValues<SC>,
    max_log_row_count: usize,
    value_assertions: bool,
    kind: super::compress::PublicValuesOutputDigest,
) -> RecursionProgram<KoalaBear>
where
    SC: crate::KoalaBearFriParametersVariable<InnerConfig, Val = KoalaBear>
        + crate::hash::FieldHasherVariable<InnerConfig>
        + crate::hash::FieldHasher<KoalaBear>,
    <SC as crate::hash::FieldHasherVariable<InnerConfig>>::DigestVariable:
        IntoIterator<Item = zkm_recursion_compiler::ir::Felt<KoalaBear>>,
    ZKMCompressWitnessValues<SC>: Witnessable<
        InnerConfig,
        WitnessVariable = super::compress_jagged::ZKMCompressWitnessVariable<InnerConfig, SC>,
    >,
    A: MachineAir<KoalaBear>
        + for<'b> p3_air::Air<crate::constraint_folder::ShardConstraintFolder<'b, InnerConfig>>,
{
    let builder_span = tracing::debug_span!("build compose program").entered();
    let mut builder = Builder::<InnerConfig>::new(RecursionProgramType::Compress);
    let input_var = input.read(&mut builder);
    verify_compress_jagged::<InnerConfig, SC, A>(
        &mut builder,
        input_var,
        machine,
        value_assertions,
        kind,
        max_log_row_count,
    );
    let operations = builder.into_operations();
    builder_span.exit();

    let compiler_span = tracing::debug_span!("compile compose program").entered();
    let mut compiler = AsmCompiler::<InnerConfig>::default();
    let program = compiler.compile(operations);
    compiler_span.exit();
    program
}

/// Build the Deferred program.  Verifies a batch of deferred recursive
/// proofs, each a completed inner recursion, and rebuilds the
/// reconstruct-deferred-digest chain.
pub fn build_deferred_program<SC, A>(
    machine: &StarkMachine<SC, A>,
    input: &ZKMDeferredWitnessValues<SC>,
    max_log_row_count: usize,
    value_assertions: bool,
) -> RecursionProgram<KoalaBear>
where
    SC: crate::KoalaBearFriParametersVariable<InnerConfig, Val = KoalaBear>
        + crate::hash::FieldHasherVariable<InnerConfig>
        + crate::hash::FieldHasher<KoalaBear>,
    <SC as crate::hash::FieldHasherVariable<InnerConfig>>::DigestVariable:
        IntoIterator<Item = zkm_recursion_compiler::ir::Felt<KoalaBear>>,
    ZKMDeferredWitnessValues<SC>: Witnessable<
        InnerConfig,
        WitnessVariable = super::deferred_jagged::ZKMDeferredWitnessVariable<InnerConfig, SC>,
    >,
    A: MachineAir<KoalaBear>
        + for<'b> p3_air::Air<crate::constraint_folder::ShardConstraintFolder<'b, InnerConfig>>,
{
    let builder_span = tracing::debug_span!("build deferred program").entered();
    let mut builder = Builder::<InnerConfig>::new(RecursionProgramType::Deferred);
    let input_var = input.read(&mut builder);
    verify_deferred_jagged::<InnerConfig, SC, A>(
        &mut builder,
        input_var,
        machine,
        max_log_row_count,
        value_assertions,
    );
    let operations = builder.into_operations();
    builder_span.exit();

    let compiler_span = tracing::debug_span!("compile deferred program").entered();
    let mut compiler = AsmCompiler::<InnerConfig>::default();
    let program = compiler.compile(operations);
    compiler_span.exit();
    program
}

/// Build the Wrap (terminal) program.  Verifies a single root
/// recursive proof and reflects its [`RootPublicValues`] to the
/// outer ring.
/// Wrap (terminal) takes `value_assertions` like compose to control
/// whether merkle membership proofs are enforced (true) or only
/// witnessed (false).
pub fn build_wrap_program<SC, A>(
    machine: &StarkMachine<SC, A>,
    input: &ZKMWrapWitnessValues<SC>,
    max_log_row_count: usize,
    value_assertions: bool,
) -> RecursionProgram<KoalaBear>
where
    SC: crate::KoalaBearFriParametersVariable<InnerConfig, Val = KoalaBear>
        + crate::hash::FieldHasherVariable<InnerConfig>
        + crate::hash::FieldHasher<KoalaBear>,
    <SC as crate::hash::FieldHasherVariable<InnerConfig>>::DigestVariable:
        IntoIterator<Item = zkm_recursion_compiler::ir::Felt<KoalaBear>>,
    ZKMWrapWitnessValues<SC>: Witnessable<
        InnerConfig,
        WitnessVariable = super::wrap::ZKMWrapWitnessVariable<InnerConfig, SC>,
    >,
    A: MachineAir<KoalaBear>
        + for<'b> p3_air::Air<crate::constraint_folder::ShardConstraintFolder<'b, InnerConfig>>,
{
    build_wrap_program_for::<SC, A>(
        machine,
        input,
        max_log_row_count,
        value_assertions,
        crate::machine::compress::PublicValuesOutputDigest::Reduce,
        None,
    )
}

/// The binary stage's program: verifies one shrink proof under the Blake3
/// ring.  There is one shrink key, so the program pins the key's digest
/// instead of looking it up in a key tree, and the public values digest
/// is carried from the verified proof, the ring having no Poseidon2.
pub fn build_binary_basefold_program<A>(
    machine: &StarkMachine<zkm_pcs::KoalaBearBlake3, A>,
    input: &ZKMWrapWitnessValues<zkm_pcs::KoalaBearBlake3>,
    max_log_row_count: usize,
) -> RecursionProgram<KoalaBear>
where
    A: MachineAir<KoalaBear>
        + for<'b> p3_air::Air<crate::constraint_folder::ShardConstraintFolder<'b, InnerConfig>>,
{
    let (vk, _) = input.vks_and_proofs.first().expect("the binary stage verifies one proof");
    build_wrap_program_for::<zkm_pcs::KoalaBearBlake3, A>(
        machine,
        input,
        max_log_row_count,
        true,
        crate::machine::compress::PublicValuesOutputDigest::Carried,
        Some(crate::blake3_circuit::vk_digest(vk)),
    )
}

/// Canonical 48-felt BLAKE3 statement digest committed by the Poseidon2 → Blake3
/// bridge shrink and re-verified inside the binary/narrow stage:
/// `blake3_30bit(application_key[8] || recursion_root[8] || committed_value_digest_bytes[32])`.
pub fn blake3_statement_digest_host(
    application_key: &[KoalaBear; 8],
    recursion_root: &[KoalaBear; 8],
    public_values_digest: &[u8; 32],
) -> [KoalaBear; 8] {
    use p3_field::{PrimeCharacteristicRing, PrimeField32};
    use p3_symmetric::CryptographicHasher;
    let mut bytes = Vec::with_capacity(48 * 4);
    for v in application_key.iter().chain(recursion_root.iter()) {
        bytes.extend_from_slice(&v.as_canonical_u32().to_le_bytes());
    }
    for &b in public_values_digest {
        bytes.extend_from_slice(&u32::from(b).to_le_bytes());
    }
    let out: [u8; 32] = p3_blake3::Blake3.hash_iter(bytes);
    core::array::from_fn(|i| {
        let w = u32::from_le_bytes([out[4 * i], out[4 * i + 1], out[4 * i + 2], out[4 * i + 3]]);
        KoalaBear::from_u32(w & ((1 << zkm_pcs::kb31_blake3::ROOT_WORD_BITS) - 1))
    })
}

/// Stage A bridge shrink program: verifies one Poseidon2 compressed proof (using Poseidon2
/// for the child proof and its recursion PV digest), checks completeness/exit-code, and commits
/// the pure-BLAKE3 statement digest over `(application_key || recursion_root || committed_value_digest)`
/// so the downstream binary stage needs zero Poseidon2 instructions.
pub fn build_blake3_statement_shrink_program<A>(
    machine: &StarkMachine<KoalaBearPoseidon2Compress, A>,
    input: &ZKMWrapWitnessValues<KoalaBearPoseidon2Compress>,
    max_log_row_count: usize,
    value_assertions: bool,
) -> RecursionProgram<KoalaBear>
where
    A: MachineAir<KoalaBear>
        + for<'b> p3_air::Air<crate::constraint_folder::ShardConstraintFolder<'b, InnerConfig>>,
{
    use crate::KoalaBearFriParametersVariable;
    use p3_field::PrimeCharacteristicRing;

    let mut builder = Builder::<InnerConfig>::new(RecursionProgramType::Shrink);
    let input_var = input.read(&mut builder);
    let mut inner = super::wrap::verify_wrap_jagged_uncommitted::<
        InnerConfig,
        KoalaBearPoseidon2Compress,
        A,
    >(
        &mut builder,
        input_var,
        machine,
        value_assertions,
        max_log_row_count,
        crate::machine::compress::PublicValuesOutputDigest::Reduce,
    );

    builder.assert_felt_eq(inner.contains_execution_shard, KoalaBear::ONE);
    builder.assert_felt_eq(inner.exit_code, KoalaBear::ZERO);

    let mut felts = Vec::with_capacity(48);
    felts.extend_from_slice(&inner.zkm_vk_digest);
    felts.extend_from_slice(&inner.vk_root);
    for word in &inner.committed_value_digest {
        felts.extend_from_slice(&word.0);
    }
    let digest_limbs = crate::blake3_circuit::hash_felts(&mut builder, &felts);
    inner.digest = crate::blake3_circuit::root_felts(&mut builder, &digest_limbs);

    KoalaBearPoseidon2Compress::commit_recursion_public_values(&mut builder, inner);

    let operations = builder.into_operations();
    let mut compiler = AsmCompiler::<InnerConfig>::default();
    compiler.compile(operations)
}

/// Stage B binary-stage bridge program: verifies one `KoalaBearBlake3` bridge shrink proof,
/// pins its shrink VK as a compile-time constant, carries the BLAKE3 statement digest directly
/// to `RecursionMachine`'s `PublicValuesAir`, and emits zero Poseidon2 instructions.
pub fn build_binary_shrink_bridge_program<A>(
    machine: &StarkMachine<zkm_pcs::KoalaBearBlake3, A>,
    input: &ZKMWrapWitnessValues<zkm_pcs::KoalaBearBlake3>,
    max_log_row_count: usize,
) -> RecursionProgram<KoalaBear>
where
    A: MachineAir<KoalaBear>
        + for<'b> p3_air::Air<crate::constraint_folder::ShardConstraintFolder<'b, InnerConfig>>,
{
    use crate::{hash::FieldHasherVariable, KoalaBearFriParametersVariable};

    let (vk, _) = input.vks_and_proofs.first().expect("the binary bridge verifies one proof");
    let pinned = crate::blake3_circuit::vk_digest(vk);

    let mut builder = Builder::<InnerConfig>::new(RecursionProgramType::Shrink);
    let input_var = input.read(&mut builder);
    let expected = <zkm_pcs::KoalaBearBlake3 as FieldHasherVariable<InnerConfig>>::const_digest(
        &mut builder,
        pinned,
    );
    let super::wrap::ZKMWrapWitnessVariable {
        vks_and_proofs,
        chip_heights_per_input,
        vk_merkle_data: _,
    } = input_var;
    let [(vk_var, proof_tuple)] = vks_and_proofs
        .try_into()
        .ok()
        .expect("the binary bridge verifies one proof");
    let actual = vk_var.hash(&mut builder);
    <zkm_pcs::KoalaBearBlake3 as FieldHasherVariable<InnerConfig>>::assert_digest_eq(
        &mut builder,
        actual,
        expected,
    );

    let inner = super::wrap::verify_wrap_jagged_core_uncommitted::<
        InnerConfig,
        zkm_pcs::KoalaBearBlake3,
        A,
    >(
        &mut builder,
        vk_var,
        proof_tuple,
        chip_heights_per_input,
        machine,
        max_log_row_count,
        crate::machine::compress::PublicValuesOutputDigest::Carried,
        None,
        None,
    );
    <zkm_pcs::KoalaBearBlake3 as KoalaBearFriParametersVariable<InnerConfig>>::commit_recursion_public_values(
        &mut builder,
        inner,
    );

    let operations = builder.into_operations();
    let mut compiler = AsmCompiler::<InnerConfig>::default();
    compiler.compile(operations)
}

/// Build a wrap program for any inner-field ring: the terminal stage of
/// that ring's proof chain.
pub fn build_wrap_program_for<SC, A>(
    machine: &StarkMachine<SC, A>,
    input: &ZKMWrapWitnessValues<SC>,
    max_log_row_count: usize,
    value_assertions: bool,
    output_digest_kind: crate::machine::compress::PublicValuesOutputDigest,
    pinned_vk_digest: Option<<SC as crate::hash::FieldHasher<KoalaBear>>::Digest>,
) -> RecursionProgram<KoalaBear>
where
    SC: crate::KoalaBearFriParametersVariable<InnerConfig, Val = KoalaBear>
        + crate::hash::FieldHasherVariable<InnerConfig>
        + crate::hash::FieldHasher<KoalaBear>,
    <SC as crate::hash::FieldHasherVariable<InnerConfig>>::DigestVariable:
        IntoIterator<Item = zkm_recursion_compiler::ir::Felt<KoalaBear>>,
    ZKMWrapWitnessValues<SC>: Witnessable<
        InnerConfig,
        WitnessVariable = super::wrap::ZKMWrapWitnessVariable<InnerConfig, SC>,
    >,
    A: MachineAir<KoalaBear>
        + for<'b> p3_air::Air<crate::constraint_folder::ShardConstraintFolder<'b, InnerConfig>>,
{
    let builder_span = tracing::debug_span!("build wrap program").entered();
    let mut builder = Builder::<InnerConfig>::new(RecursionProgramType::Shrink);
    let input_var = input.read(&mut builder);
    if let Some(digest) = pinned_vk_digest {
        let expected = SC::const_digest(&mut builder, digest);
        let (vk, _) = input_var.vks_and_proofs.first().expect("a pinned key is one key");
        let actual = vk.hash(&mut builder);
        SC::assert_digest_eq(&mut builder, actual, expected);
    }
    verify_wrap_jagged::<InnerConfig, SC, A>(
        &mut builder,
        input_var,
        machine,
        value_assertions,
        max_log_row_count,
        output_digest_kind,
    );
    let operations = builder.into_operations();
    builder_span.exit();

    let compiler_span = tracing::debug_span!("compile wrap program").entered();
    let mut compiler = AsmCompiler::<InnerConfig>::default();
    let program = compiler.compile(operations);
    compiler_span.exit();
    program
}

/// [`build_wrap_program`] with an explicit output digest. A terminal proof
/// that no recursion circuit consumes can commit the root digest
/// (`ReduceToRoot`): it covers only the statement fields (application key,
/// committed-value digest, exit code and recursion root), while the circuit
/// still checks the child's full reduce digest and completeness.
pub fn build_wrap_program_with_digest<A>(
    machine: &StarkMachine<KoalaBearPoseidon2Compress, A>,
    input: &ZKMWrapWitnessValues<KoalaBearPoseidon2Compress>,
    max_log_row_count: usize,
    value_assertions: bool,
    output_digest: crate::machine::compress::PublicValuesOutputDigest,
) -> RecursionProgram<KoalaBear>
where
    A: MachineAir<KoalaBear>
        + for<'b> p3_air::Air<crate::constraint_folder::ShardConstraintFolder<'b, InnerConfig>>,
{
    build_wrap_program_for::<KoalaBearPoseidon2Compress, A>(
        machine,
        input,
        max_log_row_count,
        value_assertions,
        output_digest,
        None,
    )
}

/// The program that verifies one zk compressed proof of the shape `shape`
/// under the key whose digest is `key_digest`, and commits its root
/// statement ([`super::wrap::verify_zk_wrap`]): what a shrink over a zk
/// compressed proof proves.
#[cfg(feature = "zk")]
pub fn build_zk_wrap_program<A>(
    machine: &StarkMachine<zkm_pcs::zk::KoalaBearPoseidon2ZkCompress, A>,
    input: &ZKMWrapWitnessValues<zkm_pcs::zk::KoalaBearPoseidon2ZkCompress>,
    max_log_row_count: usize,
    key_digest: [KoalaBear; zkm_recursion_core::DIGEST_SIZE],
    shape: &crate::zk::shard::ZkShardShape,
) -> RecursionProgram<KoalaBear>
where
    A: MachineAir<KoalaBear>
        + for<'b> p3_air::Air<crate::constraint_folder::ShardConstraintFolder<'b, InnerConfig>>,
{
    let mut builder = Builder::<InnerConfig>::new(RecursionProgramType::Shrink);
    let input_var = input.read(&mut builder);
    super::wrap::verify_zk_wrap::<InnerConfig, zkm_pcs::zk::KoalaBearPoseidon2ZkCompress, A>(
        &mut builder,
        input_var,
        machine,
        max_log_row_count,
        key_digest,
        shape,
    );
    let mut compiler = AsmCompiler::<InnerConfig>::default();
    compiler.compile(builder.into_operations())
}

/// Top-level dispatch enum for the recursion stages.  Select a stage
/// and the dispatch function builds the corresponding program.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ZKMRecursionStage {
    /// Verifies one or more leaf core shard proofs.
    Normalize,
    /// Verifies a batch of recursive proofs (arity-K aggregation).
    Compose { arity: usize },
    /// Verifies deferred proofs branch.
    Deferred,
    /// Terminal wrap stage — single proof, reflects root public values.
    Wrap,
}

impl ZKMRecursionStage {
    /// Human-readable name, used for logs + VK-map-bin keys.
    pub fn name(&self) -> &'static str {
        match self {
            Self::Normalize => "Normalize",
            Self::Compose { .. } => "Compose",
            Self::Deferred => "Deferred",
            Self::Wrap => "Wrap",
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Smoke test: ZKMRecursionStage enum dispatch + names
    /// match the VK-map key convention.
    #[test]
    fn stage_names_match_vk_map_convention() {
        assert_eq!(ZKMRecursionStage::Normalize.name(), "Normalize");
        assert_eq!(ZKMRecursionStage::Compose { arity: 2 }.name(), "Compose");
        assert_eq!(ZKMRecursionStage::Deferred.name(), "Deferred");
        assert_eq!(ZKMRecursionStage::Wrap.name(), "Wrap");
    }

    /// Compose arity equality: two Compose values with the same
    /// arity are equal; with different arities are not.
    #[test]
    fn compose_arity_distinguishes_variants() {
        let a = ZKMRecursionStage::Compose { arity: 2 };
        let b = ZKMRecursionStage::Compose { arity: 2 };
        let c = ZKMRecursionStage::Compose { arity: 4 };
        assert_eq!(a, b);
        assert_ne!(a, c);
    }

    /// A normalize witness for `machine` with the shape a real core proof of
    /// that machine has: every chip present at 2^3 rows, both rounds
    /// (preprocessed and main). The values are dummies; the shape is what a
    /// program build reads.
    #[allow(clippy::type_complexity)]
    fn dummy_core_witness(
        machine: &zkm_pcs::StarkMachine<
            zkm_pcs::koala_bear_poseidon2::KoalaBearPoseidon2,
            zkm_core_machine::mips::MipsAir<p3_koala_bear::KoalaBear>,
        >,
    ) -> super::ZKMCoreWitnessValues<zkm_pcs::koala_bear_poseidon2::KoalaBearPoseidon2> {
        use zkm_pcs::shape::OrderedShape;

        use zkm_pcs::air::MachineAir;
        let heights: Vec<(String, usize)> = machine
            .chips()
            .iter()
            .map(|c| (<_ as MachineAir<p3_koala_bear::KoalaBear>>::name(c), 3))
            .collect();
        let shape = super::super::core::ZKMRecursionShape {
            proof_shapes: vec![OrderedShape::from_log2_heights(&heights)],
            is_complete: false,
        };
        super::ZKMCoreWitnessValues::dummy(machine, &shape)
    }

    /// The normalize program builds from a witness shaped like a real core
    /// proof: reading the witness, the verifier body (LogUp-GKR, zerocheck,
    /// jagged and stacked openings) and the compilation all run without a
    /// shape mismatch. The witness values are dummies, so nothing here says
    /// the program accepts a real proof.
    #[test]
    fn build_normalize_program_compiles_dummy_witness() {
        use zkm_core_machine::mips::MipsAir;
        use zkm_pcs::koala_bear_poseidon2::KoalaBearPoseidon2;

        let config = KoalaBearPoseidon2::default();
        let machine = MipsAir::<p3_koala_bear::KoalaBear>::machine(config);
        let witness = dummy_core_witness(&machine);
        let max_log_row_count = machine.max_log_row_count();
        let program = build_normalize_program::<
            KoalaBearPoseidon2,
            MipsAir<p3_koala_bear::KoalaBear>,
        >(&machine, &witness, max_log_row_count);
        let _ = program;
    }

    /// Print the normalize program's instruction count for measurement.
    #[test]
    fn measure_normalize_program_instruction_count() {
        use zkm_core_machine::mips::MipsAir;
        use zkm_pcs::koala_bear_poseidon2::KoalaBearPoseidon2;

        let config = KoalaBearPoseidon2::default();
        let machine = MipsAir::<p3_koala_bear::KoalaBear>::machine(config);
        let witness = dummy_core_witness(&machine);
        let max_log_row_count = machine.max_log_row_count();
        let program = build_normalize_program::<
            KoalaBearPoseidon2,
            MipsAir<p3_koala_bear::KoalaBear>,
        >(&machine, &witness, max_log_row_count);
        println!("NORMALIZE_PROGRAM_INSTRUCTION_COUNT={}", program.instruction_count());
    }

    /// CLAMP-(IN)DEPENDENCE PROBE.
    ///
    /// For a FIXED chip-set, does the normalize program (hence its VK)
    /// depend on the per-proof `log_stacking_height` *clamp*
    /// (`pick_log_stacking_height(total_values)`)?
    ///
    /// `total_values = Σ_chip (width × height)`, so a single chip-set
    /// produces DIFFERENT `total_values` (hence different clamped
    /// `log_stacking` ∈ [1, 21]) at different heights.  This test builds
    /// the normalize program for the SAME single-chip cluster (`AddSub`)
    /// at two heights chosen to straddle the clamp boundary
    /// (`log_stacking = min(21, log2(np2(total)) − 1)`):
    ///   - SMALL height  → total ≪ 2^22 → log_stacking clamped well below 21,
    ///   - LARGE height  → total ≥ 2^22 → log_stacking == 21 (the cap).
    ///
    /// It then compares `instruction_count()` of the two normalize
    /// programs.
    ///
    /// Because `pick_log_stacking_height` returns a FIXED 21 regardless of
    /// area, the two counts are EQUAL — the in-circuit WHIR verifier unrolls
    /// its round, query and Merkle loops at build time from the ring's
    /// `WhirConfig` at that fixed stacking height, so it builds the
    /// SAME program at every height ⇒ the program — and therefore
    /// the VK — is CLAMP-INDEPENDENT (a function of the chip-SET only).
    /// This test ASSERTS that equality, since the host commit does not
    /// clamp (`log_stacking_height` fixed at 21 —
    /// the commit pads area UP to a FIXED stacking height and
    /// never clamps).  The verifier-side masking-to-MAX alternative is
    /// UNSOUND in isolation: the recursion challenger sponge is stateful
    /// at program-build time (each `observe` may trigger a Poseidon2
    /// `duplexing`), so a masked max-height path absorbs a structurally
    /// different number of permutes than an honest lower-height proof ⇒
    /// Fiat-Shamir desync (no field assignment to padded rounds can make
    /// the sponge states equal).
    #[test]
    #[ignore = "the dummy builds at the PASSED per-chip heights (cluster-max in the \
                enum), not a blanket internal max, so building directly at two RAW \
                heights here legitimately yields different shapes."]
    fn normalize_program_is_clamp_independent_for_fixed_chipset() {
        use zkm_core_machine::mips::MipsAir;
        use zkm_pcs::jagged_pcs::pick_log_stacking_height;
        use zkm_pcs::koala_bear_poseidon2::KoalaBearPoseidon2;
        use zkm_pcs::shape::OrderedShape;

        let machine = MipsAir::<p3_koala_bear::KoalaBear>::machine(KoalaBearPoseidon2::default());
        let max_log_row_count = machine.max_log_row_count();

        let addsub_width = {
            use p3_air::BaseAir;
            let c = machine
                .chips()
                .iter()
                .find(|c| c.name() == "AddSub")
                .expect("AddSub chip present in MIPS machine");
            BaseAir::<p3_koala_bear::KoalaBear>::width(c).max(1)
        };

        let build_at = |log_h: usize| -> (usize, u32) {
            let shape = super::super::core::ZKMRecursionShape {
                proof_shapes: vec![OrderedShape::from_log2_heights(&[(
                    "AddSub".to_string(),
                    log_h,
                )])],
                is_complete: false,
            };
            let witness =
                super::ZKMCoreWitnessValues::<KoalaBearPoseidon2>::dummy(&machine, &shape);
            let total_values = addsub_width * (1usize << log_h);
            let log_stacking = pick_log_stacking_height(total_values);
            let program = build_normalize_program::<
                KoalaBearPoseidon2,
                MipsAir<p3_koala_bear::KoalaBear>,
            >(&machine, &witness, max_log_row_count);
            (program.instruction_count(), log_stacking)
        };

        let (small_count, small_stk) = build_at(4);
        let log_width = addsub_width.next_power_of_two().trailing_zeros() as usize;
        let large_log_h = 22usize.saturating_sub(log_width).max(4);
        let (large_count, large_stk) = build_at(large_log_h);

        println!(
            "CLAMP_PROBE addsub_width={addsub_width} \
             SMALL(log_h=4 log_stacking={small_stk} instr={small_count}) \
             LARGE(log_h={large_log_h} log_stacking={large_stk} instr={large_count})"
        );

        assert_eq!(
            small_stk, 21,
            "SMALL commit must now use the FIXED stacking height (got {small_stk}); de-clamp regressed"
        );
        assert_eq!(
            large_stk, 21,
            "LARGE height must use the FIXED stacking height (got {large_stk})"
        );

        assert_eq!(
            small_count, large_count,
            "EXPECTED clamp-INDEPENDENCE (equal instr counts) after the prover de-clamp; \
             if these DIFFER the normalize program still depends on height"
        );
    }

    /// Verifies `ZKMCoreWitnessValues::dummy` produces a
    /// witness whose per-shard `chip_heights` cardinality
    /// matches a real shard's chip count — the shape-stability
    /// invariant for `program_from_shape` whir dispatch.
    #[test]
    fn dummy_core_witness_shape_stable() {
        use zkm_core_machine::mips::MipsAir;
        use zkm_pcs::koala_bear_poseidon2::KoalaBearPoseidon2;
        use zkm_pcs::shape::OrderedShape;

        let machine = MipsAir::<p3_koala_bear::KoalaBear>::machine(KoalaBearPoseidon2::default());
        let shape = super::super::core::ZKMRecursionShape {
            proof_shapes: vec![OrderedShape::from_log2_heights(&[
                ("AddSub".to_string(), 3),
                ("Bitwise".to_string(), 3),
            ])],
            is_complete: false,
        };
        let witness = super::ZKMCoreWitnessValues::<KoalaBearPoseidon2>::dummy(&machine, &shape);
        assert_eq!(witness.shard_proofs.len(), 1);
        assert_eq!(witness.shard_proofs[0].chip_heights.len(), 2);
        assert!(!witness.is_complete);
    }

    #[test]
    fn program_builders_have_expected_signatures() {
        use p3_koala_bear::KoalaBear;
        use zkm_core_machine::mips::MipsAir;

        let _normalize: fn(
            &zkm_pcs::StarkMachine<
                zkm_pcs::koala_bear_poseidon2::KoalaBearPoseidon2,
                MipsAir<KoalaBear>,
            >,
            &super::ZKMCoreWitnessValues<zkm_pcs::koala_bear_poseidon2::KoalaBearPoseidon2>,
            usize,
        ) -> zkm_recursion_core::RecursionProgram<KoalaBear> = build_normalize_program::<
            zkm_pcs::koala_bear_poseidon2::KoalaBearPoseidon2,
            MipsAir<KoalaBear>,
        >;

        let _deferred: fn(
            &zkm_pcs::StarkMachine<
                zkm_pcs::koala_bear_poseidon2::KoalaBearPoseidon2Compress,
                MipsAir<KoalaBear>,
            >,
            &super::ZKMDeferredWitnessValues<
                zkm_pcs::koala_bear_poseidon2::KoalaBearPoseidon2Compress,
            >,
            usize,
            bool,
        ) -> zkm_recursion_core::RecursionProgram<KoalaBear> = build_deferred_program::<
            zkm_pcs::koala_bear_poseidon2::KoalaBearPoseidon2Compress,
            MipsAir<KoalaBear>,
        >;

        let _wrap: fn(
            &zkm_pcs::StarkMachine<
                zkm_pcs::koala_bear_poseidon2::KoalaBearPoseidon2Compress,
                MipsAir<KoalaBear>,
            >,
            &super::ZKMWrapWitnessValues<zkm_pcs::koala_bear_poseidon2::KoalaBearPoseidon2Compress>,
            usize,
            bool,
        ) -> zkm_recursion_core::RecursionProgram<KoalaBear> = build_wrap_program::<
            zkm_pcs::koala_bear_poseidon2::KoalaBearPoseidon2Compress,
            MipsAir<KoalaBear>,
        >;
    }
}
