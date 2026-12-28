//! Poseidon2 Compressed STARK → Blake3 Bridge Shrink → Binary Stage (`RecursionMachine`) →
//! Narrow Recursion (`TapeMachine`) → `ZTAP` tape bridge (Phase 0C).
//!
//! Public-input contract across every boundary:
//! - Guest → Poseidon2: 96-byte Operator public values committed as full 256-bit BLAKE3
//!   `public_values_digest = public_values.hash_blake3()` (no BN254 truncation, independent of
//!   `ZKM_IMM_WRAP_VK`).
//! - Stage A (Blake3 Bridge Shrink, `CompressAir<KoalaBear>` under `KoalaBearBlake3`):
//!   verifies the Poseidon2 compressed proof (`CompressedSC`) including its Poseidon2 recursion
//!   public-values digest, `is_complete == 1`, `contains_execution_shard == 1`, `exit_code == 0`,
//!   and commits the pure-BLAKE3 statement digest
//!   `blake3_30bit(application_key[8] || recursion_root[8] || public_values_digest[32])`
//!   so downstream binary circuits require zero Poseidon2 instructions.
//! - Stage B (Binary Stage, `RecursionMachine` over `GF(2^128)`):
//!   verifies the Stage A `KoalaBearBlake3` proof with its shrink VK pinned as a compile-time
//!   constant and carries the 8×30-bit BLAKE3 statement digest directly into `PublicValuesAir`.
//! - Stage C (Narrow Recursion, `TapeMachine` rounds 0..R → `ZTAP` v2):
//!   Round 0 pins `RecursionMachine`'s VK, `application_key`, and `recursion_root` as compile-time
//!   constants, exposes the **full 256-bit** `public_values_digest` as `num_public = 2`
//!   `GF(2^128)` inputs (`inputs[0]` = bytes `0..16` LE, `inputs[1]` = bytes `16..32` LE),
//!   recomputes the 8×30-bit statement digest in-tape with BLAKE3, and verifies `RecursionMachine`.
//!   Rounds 1..R narrow the `TapeMachine` proof keeping `num_public = 2` (`inputs[0..2]` = exact
//!   256-bit `public_values_digest`), emitting a `ZTAP` v2 tape ready for `whir-gc`.

use std::borrow::Borrow;
use std::io::Write;
use std::path::Path;
use std::sync::Arc;
use std::time::Instant;

use p3_binary_field::TowerLevel;
use p3_field::{PrimeCharacteristicRing, PrimeField32};
use p3_koala_bear::KoalaBear;
use zkm_binary_recursion::bytes::{blake3, byte_bits, constant_byte, from_bytes, to_bytes, Piece};
use zkm_binary_recursion::challenger::TracedChallenger;
use zkm_binary_recursion::config::{lift_key, TracedConfig};
use zkm_binary_recursion::machine::ledger::MAX_PUBLIC;
use zkm_binary_recursion::machine::program::Program;
use zkm_binary_recursion::machine::TapeMachine;
use zkm_binary_recursion::tape::{kind_index, KbOp, Op, Operand, Tape, F as Fb};
use zkm_binary_recursion::Traced;
use zkm_binary_stark::config::MachineProof;
use zkm_binary_stark::machine::public_values::PublicValuesAir;
use zkm_binary_stark::machine::{RecursionMachine, StageBackend};
use zkm_binary_stark::{use_protocol_of, BinarySchedule, TRANSCRIPT_DOMAIN};
use zkm_core_executor::ZKMReduceProof;
use zkm_pcs::{
    CpuProver, KoalaBearBlake3, MachineProof as PcsMachineProof, MachineProver,
    MachineVerificationError, StarkGenericConfig, StarkMachine, StarkVerifyingKey, ZKMProverOpts,
};
use zkm_primitives::io::ZKMPublicValues;
use zkm_recursion_circuit::blake3_circuit::{limbs_digest, vk_digest};
use zkm_recursion_circuit::machine::programs::{
    blake3_statement_digest_host, build_binary_shrink_bridge_program,
    build_blake3_statement_shrink_program,
};
use zkm_recursion_circuit::machine::wrap::ZKMWrapWitnessValues;
use zkm_recursion_circuit::machine::ZKMMerkleProofWitnessValues;
use zkm_recursion_circuit::witness::Witnessable;
use zkm_recursion_compiler::config::InnerConfig;
use zkm_recursion_core::air::{RecursionPublicValues, RECURSIVE_PROOF_NUM_PV_ELTS};
use zkm_recursion_core::{Instruction, RecursionProgram, Runtime as RecursionRuntime, DIGEST_SIZE};

use crate::components::ZKMProverComponents;
use crate::shrink::adapter::ShrinkStatement;
use crate::{
    CompressedSC, HashableKey, ShrinkAir, ZKMProver, ZKMRecursionProverError, ZKMVerifyingKey,
};

/// Number of `GF(2^128)` public input slots carried through Narrow Recursion and `ZTAP`:
/// 2 × 128 bits = exact 256-bit `public_values_digest = blake3(guest_public_values)`.
pub const NARROW_PUBLIC_SLOTS: usize = 2;

const ZTAP_MAGIC: &[u8; 4] = b"ZTAP";
const ZTAP_VERSION_V2: u32 = 2;
const ZTAP_VERSION_V3: u32 = 3;

/// Independently trusted Stage A (`KoalaBearBlake3`) bridge shrink verifier data.
#[derive(Clone)]
pub struct Blake3BridgeShrinkData {
    vk: StarkVerifyingKey<KoalaBearBlake3>,
    id: [u8; 32],
}

impl Blake3BridgeShrinkData {
    #[must_use]
    pub fn from_trusted_key(vk: StarkVerifyingKey<KoalaBearBlake3>) -> Self {
        let id = limbs_digest(&vk_digest(&vk));
        Self { vk, id }
    }

    #[must_use]
    pub fn vk(&self) -> &StarkVerifyingKey<KoalaBearBlake3> {
        &self.vk
    }

    #[must_use]
    pub fn id(&self) -> &[u8; 32] {
        &self.id
    }
}

/// `log2` of the Stage A bridge shrink row cube under `vk`: matches the tallest preprocessed
/// table so Stage B verifies the tightest possible jagged row cube.
#[must_use]
pub fn blake3_bridge_shrink_log_row_count(vk: &StarkVerifyingKey<KoalaBearBlake3>) -> usize {
    vk.chip_information.iter().map(|(_, domain, _)| domain.log_size).max().unwrap_or(0)
}

/// The degree-9 `ShrinkAir` machine under `KoalaBearBlake3` used for Stage A bridge shrink:
/// carries both `Poseidon2Wide<9>` (to verify the Poseidon2 compressed proof) and
/// `Blake3Compress` / `FeltLimbs` / `Byte` (to emit the pure-BLAKE3 statement digest),
/// using the tight row cube fixed by `vk`.
#[must_use]
pub fn blake3_bridge_shrink_machine_for(
    vk: &StarkVerifyingKey<KoalaBearBlake3>,
) -> StarkMachine<KoalaBearBlake3, ShrinkAir<KoalaBear>> {
    ShrinkAir::blake3_shrink_machine(KoalaBearBlake3::default())
        .with_max_log_row_count(blake3_bridge_shrink_log_row_count(vk))
}

/// Pack a 32-byte `public_values_digest` into 2 `GF(2^128)` public input slots (little-endian).
#[must_use]
pub fn pack_public_values_digest_slots(digest: &[u8; 32]) -> [Fb; NARROW_PUBLIC_SLOTS] {
    let lo = u128::from_le_bytes(digest[0..16].try_into().unwrap());
    let hi = u128::from_le_bytes(digest[16..32].try_into().unwrap());
    [Fb::from_repr(lo), Fb::from_repr(hi)]
}

/// Unpack 2 `GF(2^128)` public input slots back to the 32-byte `public_values_digest`.
#[must_use]
pub fn unpack_public_values_digest_slots(slots: &[Fb; NARROW_PUBLIC_SLOTS]) -> [u8; 32] {
    let mut out = [0u8; 32];
    out[0..16].copy_from_slice(&slots[0].to_repr().to_le_bytes());
    out[16..32].copy_from_slice(&slots[1].to_repr().to_le_bytes());
    out
}

/// Expand the 2 `GF(2^128)` public slots into `[Fb; MAX_PUBLIC]` (trailing 6 slots zeroed).
#[must_use]
pub fn narrow_public_array(digest: &[u8; 32]) -> [Fb; MAX_PUBLIC] {
    let slots = pack_public_values_digest_slots(digest);
    let mut public = [Fb::ZERO; MAX_PUBLIC];
    public[..NARROW_PUBLIC_SLOTS].copy_from_slice(&slots);
    public
}

/// Compute the 8×30-bit BLAKE3 statement digest for a [`ShrinkStatement`].
#[must_use]
pub fn statement_digest_u32(statement: &ShrinkStatement) -> [u32; DIGEST_SIZE] {
    let app: [KoalaBear; 8] = statement.application_key.map(KoalaBear::from_u32);
    let root: [KoalaBear; 8] = statement.recursion_root.map(KoalaBear::from_u32);
    blake3_statement_digest_host(&app, &root, &statement.public_values_digest)
        .map(|x| x.as_canonical_u32())
}

/// Stage A prover: shrink a Poseidon2 compressed proof (`CompressedSC`) into a
/// `KoalaBearBlake3` bridge proof whose committed `pv.digest` is the pure-BLAKE3 statement digest.
pub fn prove_blake3_bridge_shrink<C: ZKMProverComponents>(
    prover: &ZKMProver<C>,
    reduced_proof: ZKMReduceProof<CompressedSC>,
    opts: ZKMProverOpts,
) -> Result<ZKMReduceProof<KoalaBearBlake3>, ZKMRecursionProverError> {
    let ZKMReduceProof { vk, proof } = reduced_proof;
    let vk_merkle_data = prover.make_merkle_proofs(std::slice::from_ref(&vk))?;
    let input = ZKMWrapWitnessValues {
        vks_and_proofs: vec![(vk, *proof.jagged_shard_proof)],
        vk_merkle_data,
    };
    let program = Arc::new(build_blake3_statement_shrink_program(
        prover.root_prover.machine(),
        &input,
        prover.root_prover.machine().max_log_row_count(),
        prover.vk_verification,
    ));
    let mut witness_stream = Vec::new();
    Witnessable::<InnerConfig>::write(&input, &mut witness_stream);

    let mut runtime = RecursionRuntime::<KoalaBear, zkm_pcs::Challenge<CompressedSC>, _>::new(
        program.clone(),
        prover.compress_prover.machine().config().perm.clone(),
    );
    runtime.witness_stream = witness_stream.into();
    runtime.run().map_err(|e| ZKMRecursionProverError::RuntimeError(e.to_string()))?;

    let setup_machine = ShrinkAir::blake3_shrink_machine(KoalaBearBlake3::default());
    let (pk, vk) = setup_machine.setup(&program);
    let machine = blake3_bridge_shrink_machine_for(&vk);
    let mut records = vec![runtime.record];
    machine
        .generate_dependencies(&mut records, &opts.recursion_opts, None)
        .map_err(|_| ZKMRecursionProverError::DependenciesGenerationError)?;
    let blake3_prover = CpuProver::new(machine);
    let mut challenger = blake3_prover.machine().config().challenger();
    let mut proved = blake3_prover
        .prove(&pk, records, &mut challenger, opts.recursion_opts)
        .map_err(|e| ZKMRecursionProverError::RuntimeError(e.to_string()))?;
    Ok(ZKMReduceProof { vk, proof: proved.shard_proofs.pop().expect("one bridge shrink shard") })
}

/// Independently verify a Stage A `KoalaBearBlake3` bridge shrink proof against the caller's
/// trusted shrink key, application VK, recursion root, and full 256-bit BLAKE3 public values.
pub fn verify_blake3_bridge_shrink<C: ZKMProverComponents>(
    prover: &ZKMProver<C>,
    proof: &ZKMReduceProof<KoalaBearBlake3>,
    application_vk: &ZKMVerifyingKey,
    trusted: &Blake3BridgeShrinkData,
    public_values: &ZKMPublicValues,
) -> Result<ShrinkStatement, MachineVerificationError<KoalaBearBlake3>> {
    if limbs_digest(&vk_digest(&proof.vk)) != *trusted.id() {
        return Err(MachineVerificationError::InvalidVerificationKey);
    }
    if proof.proof.public_values.len() != RECURSIVE_PROOF_NUM_PV_ELTS {
        return Err(MachineVerificationError::InvalidPublicValues(
            "bridge shrink public-value length",
        ));
    }
    let machine = blake3_bridge_shrink_machine_for(trusted.vk());
    let mut challenger = machine.config().challenger();
    machine.verify(
        trusted.vk(),
        &PcsMachineProof::from_shards(vec![proof.proof.clone()]),
        &mut challenger,
    )?;

    let pv: &RecursionPublicValues<KoalaBear> = proof.proof.public_values.as_slice().borrow();
    let expected_app = application_vk.hash_koalabear();
    let expected_pv_digest = public_values.hash_blake3();
    let expected_stmt_digest =
        blake3_statement_digest_host(&expected_app, &prover.recursion_vk_root, &expected_pv_digest);

    if pv.digest != expected_stmt_digest
        || pv.vk_root != prover.recursion_vk_root
        || pv.zkm_vk_digest != expected_app
        || pv.is_complete != KoalaBear::ONE
        || pv.contains_execution_shard != KoalaBear::ONE
        || pv.exit_code != KoalaBear::ZERO
    {
        return Err(MachineVerificationError::InvalidPublicValues(
            "bridge shrink statement binding mismatch",
        ));
    }
    if pv
        .committed_value_digest
        .iter()
        .flat_map(|w| w.0.iter())
        .zip(expected_pv_digest)
        .any(|(value, byte)| value.as_canonical_u32() != u32::from(byte))
    {
        return Err(MachineVerificationError::InvalidPublicValues(
            "bridge shrink committed BLAKE3 digest mismatch",
        ));
    }

    Ok(ShrinkStatement {
        application_key: expected_app.map(|x| x.as_canonical_u32()),
        recursion_root: prover.recursion_vk_root.map(|x| x.as_canonical_u32()),
        public_values_digest: expected_pv_digest,
        shrink_key_id: *trusted.id(),
    })
}

/// Independently trusted Stage B (`RecursionMachine`) verifier state.
pub struct BinaryStageVerifierData {
    pub program: Arc<RecursionProgram<KoalaBear>>,
    pub machine: RecursionMachine,
    pub schedule: BinarySchedule,
    pub shrink_key_id: [u8; 32],
}

/// Stage B proof over `GF(2^128)` (Boolean WHIR + BLAKE3).
pub struct BinaryStageProof {
    pub proof: MachineProof,
    pub statement_digest: [u32; DIGEST_SIZE],
    pub statement: ShrinkStatement,
    pub prove_secs: f64,
}

/// Build the Stage B binary-stage program and `RecursionMachine` for a Stage A bridge proof,
/// asserting that the compiled program emits zero `Poseidon2` instructions.
pub fn setup_binary_stage_from_shrink(
    sample_shrink: &ZKMReduceProof<KoalaBearBlake3>,
    trusted_shrink: &Blake3BridgeShrinkData,
    schedule: BinarySchedule,
) -> Result<BinaryStageVerifierData, String> {
    if limbs_digest(&vk_digest(&sample_shrink.vk)) != *trusted_shrink.id() {
        return Err("sample shrink VK does not match trusted shrink key ID".into());
    }
    let shrink_machine = blake3_bridge_shrink_machine_for(trusted_shrink.vk());
    let wrap_input = ZKMWrapWitnessValues {
        vks_and_proofs: vec![(
            trusted_shrink.vk().clone(),
            (*sample_shrink.proof.jagged_shard_proof).clone(),
        )],
        vk_merkle_data: ZKMMerkleProofWitnessValues::<KoalaBearBlake3>::dummy(1, 1),
    };
    let program = Arc::new(build_binary_shrink_bridge_program(
        &shrink_machine,
        &wrap_input,
        shrink_machine.max_log_row_count(),
    ));

    let mut instr_total = 0usize;
    let mut blake3_count = 0usize;
    for instr in program.iter_instructions() {
        instr_total += 1;
        if matches!(instr, Instruction::Poseidon2(_)) {
            return Err("binary stage program must emit zero Poseidon2 instructions".into());
        }
        if matches!(instr, Instruction::Blake3Compress(_)) {
            blake3_count += 1;
        }
    }
    eprintln!(
        "0C Stage B program compiled: total_instrs={instr_total}, blake3_compress={blake3_count}, poseidon2=0"
    );

    use_protocol_of(&schedule);
    let t_setup = Instant::now();
    let machine = RecursionMachine::new(&program, &schedule).map_err(|e| format!("{e:?}"))?;
    let total_cells: usize = machine
        .airs()
        .iter()
        .map(|air| {
            let rows = 1usize << air.log_height();
            let width = p3_air::BaseAir::<zkm_binary_stark::F>::width(air);
            eprintln!("  Stage B AIR {:<22}: 2^{:<2} rows x {} bits", air.name(), air.log_height(), width);
            rows.saturating_mul(width)
        })
        .sum();
    eprintln!(
        "0C Stage B RecursionMachine setup in {:.1} s (total trace bits: {:.2} M)",
        t_setup.elapsed().as_secs_f64(),
        total_cells as f64 / 1e6
    );
    Ok(BinaryStageVerifierData {
        program,
        machine,
        schedule,
        shrink_key_id: *trusted_shrink.id(),
    })
}

/// Stage B prover: prove verification of a verified Stage A `KoalaBearBlake3` bridge shrink
/// proof on `RecursionMachine` over `GF(2^128)`.
pub fn prove_binary_stage_from_shrink(
    shrink_proof: &ZKMReduceProof<KoalaBearBlake3>,
    statement: &ShrinkStatement,
    stage: &BinaryStageVerifierData,
) -> Result<BinaryStageProof, String> {
    prove_binary_stage_from_shrink_on(shrink_proof, statement, stage, &p3_multi_stark::HostProver)
}

/// [`prove_binary_stage_from_shrink`] on `backend`: the same proof, its commitment, zerocheck
/// and bus where the backend computes them.
pub fn prove_binary_stage_from_shrink_on(
    shrink_proof: &ZKMReduceProof<KoalaBearBlake3>,
    statement: &ShrinkStatement,
    stage: &BinaryStageVerifierData,
    backend: &dyn StageBackend,
) -> Result<BinaryStageProof, String> {
    if statement.shrink_key_id != stage.shrink_key_id {
        return Err("shrink_key_id does not match BinaryStageVerifierData".into());
    }
    let wrap_input = ZKMWrapWitnessValues {
        vks_and_proofs: vec![(
            shrink_proof.vk.clone(),
            (*shrink_proof.proof.jagged_shard_proof).clone(),
        )],
        vk_merkle_data: ZKMMerkleProofWitnessValues::<KoalaBearBlake3>::dummy(1, 1),
    };
    let mut witness_stream = Vec::new();
    Witnessable::<InnerConfig>::write(&wrap_input, &mut witness_stream);

    let mut runtime = RecursionRuntime::<KoalaBear, zkm_pcs::Challenge<KoalaBearBlake3>, _>::new(
        stage.program.clone(),
        zkm_pcs::inner_perm(),
    );
    runtime.witness_stream = witness_stream.into();
    runtime.run().map_err(|e| format!("binary stage runtime failed: {e}"))?;

    let statement_digest = PublicValuesAir::digest(&runtime.record);
    let expected = statement_digest_u32(statement);
    if statement_digest != expected {
        return Err(format!(
            "binary stage committed digest {statement_digest:?} != expected {expected:?}"
        ));
    }

    use_protocol_of(&stage.schedule);
    let t0 = Instant::now();
    let proof = stage
        .machine
        .prove_on(&runtime.record, backend)
        .map_err(|e| format!("binary stage prove failed: {e:?}"))?;
    let prove_secs = t0.elapsed().as_secs_f64();

    Ok(BinaryStageProof {
        proof,
        statement_digest,
        statement: statement.clone(),
        prove_secs,
    })
}

/// Independently verify a Stage B `RecursionMachine` proof against trusted verifier data
/// and an expected [`ShrinkStatement`].
pub fn verify_binary_stage(
    proof: &BinaryStageProof,
    trusted: &BinaryStageVerifierData,
    expected: &ShrinkStatement,
) -> Result<(), String> {
    if expected.shrink_key_id != trusted.shrink_key_id {
        return Err("shrink_key_id mismatch against trusted binary verifier".into());
    }
    let expected_digest = statement_digest_u32(expected);
    use_protocol_of(&trusted.schedule);
    trusted
        .machine
        .verify(&proof.proof, &expected_digest)
        .map_err(|e| format!("binary stage verify failed: {e:?}"))
}

/// Convert a 32-byte traced BLAKE3 digest into the 8×30-bit `Traced` field elements expected
/// by `RecursionMachine`'s `PublicValuesAir`, using zero extra inputs and zero `KbOp`.
fn traced_blake3_30bit_words(digest: &[Traced; 2]) -> [Traced; DIGEST_SIZE] {
    let lo_bytes = to_bytes(digest[0]);
    let hi_bytes = to_bytes(digest[1]);
    let mut all_bytes = [constant_byte(0); 32];
    all_bytes[0..16].copy_from_slice(&lo_bytes);
    all_bytes[16..32].copy_from_slice(&hi_bytes);

    let zero = constant_byte(0);
    core::array::from_fn(|w| {
        let b0 = all_bytes[4 * w];
        let b1 = all_bytes[4 * w + 1];
        let b2 = all_bytes[4 * w + 2];
        let b3_bits = byte_bits(all_bytes[4 * w + 3]);
        // Mask top 2 bits of byte 3: low 6 bits linearly combined into a byte value in 0..64.
        let mut b3_low6 = Traced::constant(Fb::ZERO);
        for (i, &bit) in b3_bits.iter().take(6).enumerate() {
            b3_low6 = b3_low6 + bit * Traced::constant(Fb::from_repr(1u128 << i));
        }
        let word_bytes: [Traced; 16] =
            [b0, b1, b2, b3_low6, zero, zero, zero, zero, zero, zero, zero, zero, zero, zero, zero, zero];
        from_bytes(&word_bytes)
    })
}

/// Stage C Round 0: record `RecursionMachine`'s verifier as a `ZTAP` v2 `Tape` whose first
/// `NARROW_PUBLIC_SLOTS = 2` inputs are the full 256-bit `public_values_digest` (little-endian),
/// with `RecursionMachine`'s VK, `application_key`, and `recursion_root` pinned as constants.
pub fn record_binary_stage_verifier_tape(
    trusted: &BinaryStageVerifierData,
    binary_proof: &BinaryStageProof,
) -> Result<Tape, String> {
    let (main, preprocessed) = trusted.machine.shapes();
    use_protocol_of(&trusted.schedule);
    let config =
        TracedConfig::new(&main, &preprocessed, &trusted.schedule).map_err(|e| format!("{e:?}"))?;
    let vk = lift_key(trusted.machine.verifying_key());
    let pub_slots = pack_public_values_digest_slots(&binary_proof.statement.public_values_digest);

    let (verdict, tape) = zkm_binary_recursion::record(|| {
        // Tape inputs 0 and 1: the exact 256-bit `public_values_digest` (128 bits each, LE).
        let pub_lo = Traced::input(pub_slots[0]);
        let pub_hi = Traced::input(pub_slots[1]);
        let pv_lo_bytes = to_bytes(pub_lo);
        let pv_hi_bytes = to_bytes(pub_hi);

        // Build the exact 48×4 = 192-byte preimage matching `blake3_statement_digest_host`:
        // application_key[8] (const LE32) || recursion_root[8] (const LE32) || pv_digest[32] (u32 LE)
        let mut pieces = Vec::with_capacity(48 * 4);
        for &word in binary_proof
            .statement
            .application_key
            .iter()
            .chain(binary_proof.statement.recursion_root.iter())
        {
            for byte in word.to_le_bytes() {
                pieces.push(Piece::Byte(constant_byte(byte)));
            }
        }
        let zero = constant_byte(0);
        for &byte in pv_lo_bytes.iter().chain(pv_hi_bytes.iter()) {
            pieces.push(Piece::Byte(byte));
            pieces.push(Piece::Byte(zero));
            pieces.push(Piece::Byte(zero));
            pieces.push(Piece::Byte(zero));
        }

        let hash_digest = blake3(&pieces);
        let expected_public = traced_blake3_30bit_words(&hash_digest);

        let traced_proof = config.read_proof(&binary_proof.proof);
        let instances = trusted.machine.verifier_instances(&vk, &expected_public);
        let mut challenger = TracedChallenger::new(TRANSCRIPT_DOMAIN);
        let res = p3_multi_stark::verify(&config, instances, &traced_proof, 0, &mut challenger)
            .map_err(|e| format!("{e:?}"));
        zkm_binary_recursion::queries::take();
        res
    });

    verdict?;
    if tape.inputs[..NARROW_PUBLIC_SLOTS] != pub_slots {
        return Err("round 0 tape inputs[0..2] do not match packed public_values_digest".into());
    }
    let rerun = tape.run(&tape.inputs).map_err(|e| format!("round 0 tape self-check: {e:?}"))?;
    if rerun != tape.values {
        return Err("round 0 tape rerun did not reproduce recorded values".into());
    }
    Ok(tape)
}

/// Independently trusted Narrow Recursion round verifier (`TapeMachine` with `num_public = 2`).
pub struct NarrowRoundVerifier {
    pub machine: TapeMachine,
    pub schedule: BinarySchedule,
}

impl NarrowRoundVerifier {
    /// Independently verify a Narrow Recursion proof against the full 256-bit BLAKE3
    /// `public_values_digest`, binding the thread-local protocol options to `self.schedule`.
    pub fn verify(
        &self,
        proof: &MachineProof,
        public_values_digest: &[u8; 32],
    ) -> Result<(), String> {
        use_protocol_of(&self.schedule);
        let expected_public = narrow_public_array(public_values_digest);
        self.machine
            .verify(proof, &expected_public)
            .map_err(|e| format!("narrow round verify failed: {e:?}"))
    }
}

/// Metrics & artifacts from one Narrow Recursion round.
#[derive(Clone, Debug)]
pub struct NarrowRoundReport {
    pub round: usize,
    pub schedule: String,
    pub num_public_slots: usize,
    pub public_bits: usize,
    pub input_elements: usize,
    pub input_bits: usize,
    pub ops: usize,
    pub variables: usize,
    pub hashed_bytes: usize,
    pub and_gates: String,
    pub tape_version: u32,
    pub prove_secs: f64,
}

/// Build the `TapeMachine` for a Narrow Recursion tape carrying `NARROW_PUBLIC_SLOTS = 2`
/// public `GF(2^128)` inputs (256 bits).
pub fn setup_narrow_round(
    source_tape: &Tape,
    schedule: BinarySchedule,
) -> Result<NarrowRoundVerifier, String> {
    use_protocol_of(&schedule);
    let program = Program::new(source_tape, NARROW_PUBLIC_SLOTS);
    let floor: &[(&str, usize)] =
        if schedule.narrow.merge_claims { &[("Public", 7), ("Gather", 7)] } else { &[] };
    let machine = TapeMachine::new_with_floor(program, &schedule, floor)
        .map_err(|e| format!("narrow TapeMachine setup failed: {e:?}"))?;
    Ok(NarrowRoundVerifier { machine, schedule })
}

/// Prove one Narrow Recursion round (`TapeMachine`) on `source_tape`, verify the proof against
/// the full 256-bit `public_values_digest`, and record the next verifier tape (also with
/// `num_public = 2`).
pub fn prove_and_record_narrow_round(
    round: usize,
    source_tape: &Tape,
    verifier: &NarrowRoundVerifier,
    public_values_digest: &[u8; 32],
) -> Result<(MachineProof, Tape, NarrowRoundReport), String> {
    let expected_public = narrow_public_array(public_values_digest);
    let tape_public = verifier.machine.public_values(&source_tape.inputs);
    if tape_public != expected_public {
        return Err("narrow round source tape public values do not match expected digest".into());
    }

    use_protocol_of(&verifier.schedule);
    let t0 = Instant::now();
    let proof = verifier
        .machine
        .prove(source_tape, &source_tape.inputs)
        .map_err(|e| format!("narrow round {round} prove failed: {e:?}"))?;
    let prove_secs = t0.elapsed().as_secs_f64();

    verifier
        .machine
        .verify(&proof, &expected_public)
        .map_err(|e| format!("narrow round {round} native verify failed: {e:?}"))?;

    // Record the verifier of this round as the next tape, keeping only the 2 public slots
    // (256 bits) as `Traced::input` and pinning the 6 unused trailing slots to constant ZERO!
    let (main, preprocessed) = verifier.machine.shapes();
    let config = TracedConfig::new(&main, &preprocessed, &verifier.schedule)
        .map_err(|e| format!("{e:?}"))?;
    let vk = lift_key(verifier.machine.verifying_key());

    let (verdict, next_tape) = zkm_binary_recursion::record(|| {
        let mut public = [Traced::constant(Fb::ZERO); MAX_PUBLIC];
        for i in 0..NARROW_PUBLIC_SLOTS {
            public[i] = Traced::input(expected_public[i]);
        }
        let traced_proof = config.read_proof(&proof);
        let instances = verifier.machine.verifier_instances(&vk, &public);
        let mut challenger = TracedChallenger::new(TRANSCRIPT_DOMAIN);
        let res = p3_multi_stark::verify(&config, instances, &traced_proof, 0, &mut challenger)
            .map_err(|e| format!("{e:?}"));
        zkm_binary_recursion::queries::take();
        res
    });
    verdict?;

    if next_tape.inputs[..NARROW_PUBLIC_SLOTS] != expected_public[..NARROW_PUBLIC_SLOTS] {
        return Err("narrow round next tape inputs[0..2] mismatch".into());
    }
    let rerun = next_tape
        .run(&next_tape.inputs)
        .map_err(|e| format!("narrow round {round} tape self-check failed: {e:?}"))?;
    if rerun != next_tape.values {
        return Err(format!("narrow round {round} tape rerun did not match values"));
    }

    let tape_version = if next_tape.ops.iter().any(|op| matches!(op, Op::Kb(..))) {
        ZTAP_VERSION_V3
    } else {
        ZTAP_VERSION_V2
    };
    let report = NarrowRoundReport {
        round,
        schedule: format!("{:?}", verifier.schedule),
        num_public_slots: NARROW_PUBLIC_SLOTS,
        public_bits: NARROW_PUBLIC_SLOTS * 128,
        input_elements: next_tape.inputs.len(),
        input_bits: next_tape.inputs.len() * 128,
        ops: next_tape.ops.len(),
        variables: next_tape.values.len(),
        hashed_bytes: next_tape.hashed_bytes(),
        and_gates: next_tape.and_gates().to_string(),
        tape_version,
        prove_secs,
    };
    Ok((proof, next_tape, report))
}

/// Serialize a [`Tape`] to Ziren's `ZTAP` binary format (consumed by `whir-gc`).
pub fn encode_ztap_tape(tape: &Tape) -> Vec<u8> {
    fn put_operand(w: &mut Vec<u8>, operand: &Operand) {
        match operand {
            Operand::Var(v) => {
                w.push(0);
                w.extend_from_slice(&v.to_le_bytes());
            }
            Operand::Const(c) => {
                w.push(1);
                w.extend_from_slice(&c.to_repr().to_le_bytes());
            }
        }
    }
    fn put_operands(w: &mut Vec<u8>, operands: &[Operand]) {
        w.extend_from_slice(&u32::try_from(operands.len()).unwrap().to_le_bytes());
        for operand in operands {
            put_operand(w, operand);
        }
    }

    let mut w =
        Vec::with_capacity(16 * (tape.values.len() + tape.inputs.len()) + 32 * tape.ops.len());
    w.extend_from_slice(ZTAP_MAGIC);
    let version = if tape.ops.iter().any(|op| matches!(op, Op::Kb(..))) {
        ZTAP_VERSION_V3
    } else {
        ZTAP_VERSION_V2
    };
    w.extend_from_slice(&version.to_le_bytes());
    w.extend_from_slice(&(tape.ops.len() as u64).to_le_bytes());
    for op in &tape.ops {
        w.push(u8::try_from(kind_index(op)).unwrap());
        match op {
            Op::Input(n) => w.extend_from_slice(&(*n as u64).to_le_bytes()),
            Op::Add(a, b) | Op::Mul(a, b) | Op::AssertEq(a, b) => {
                put_operand(&mut w, a);
                put_operand(&mut w, b);
            }
            Op::Square(a)
            | Op::Inv(a)
            | Op::AssertNonZero(a)
            | Op::ToBytes(a)
            | Op::ByteBits(a) => {
                put_operand(&mut w, a);
            }
            Op::FromBytes(v) | Op::Transpose(v) => put_operands(&mut w, v),
            Op::Blake3 { slots, len } => {
                put_operands(&mut w, slots);
                w.extend_from_slice(&(*len as u64).to_le_bytes());
            }
            Op::Select(s, a, b) => {
                put_operand(&mut w, s);
                put_operand(&mut w, a);
                put_operand(&mut w, b);
            }
            Op::MerkleNode { bit, cur, sib } => {
                for operand in [bit, &cur[0], &cur[1], &sib[0], &sib[1]] {
                    put_operand(&mut w, operand);
                }
            }
            Op::Kb(kind, a, b) => {
                w.push(match kind {
                    KbOp::Add => 0,
                    KbOp::Sub => 1,
                    KbOp::Mul => 2,
                });
                put_operand(&mut w, a);
                put_operand(&mut w, b);
            }
        }
    }
    for list in [&tape.inputs, &tape.values] {
        w.extend_from_slice(&(list.len() as u64).to_le_bytes());
        for x in list.iter() {
            w.extend_from_slice(&x.to_repr().to_le_bytes());
        }
    }
    w
}

/// Write a [`Tape`] in `ZTAP` format to `path`.
pub fn write_ztap_tape(tape: &Tape, path: &Path) -> std::io::Result<usize> {
    if let Some(parent) = path.parent() {
        std::fs::create_dir_all(parent)?;
    }
    let bytes = encode_ztap_tape(tape);
    let mut f = std::fs::File::create(path)?;
    f.write_all(&bytes)?;
    Ok(bytes.len())
}

/// Recommended CPU-feasible 2-round Narrow Recursion schedules (100-bit security,
/// `UniqueDecoding` with grinding <= 24 bits) that fit comfortably in 32 GiB RAM while
/// exercising Narrow Recursion optimizations (`merge_claims`, `forms`, `digest_bytes = 25`,
/// `joint_switch`, `factored_bus`, `half_rounds`) and preserving `NARROW_PUBLIC_SLOTS = 2`
/// (full 256-bit BLAKE3). Production GPU proving uses `paper_schedule(1..=4)` (Johnson,
/// rates 5/5/8/10, 44-bit grind + `closing` on Round 4) to converge to ~565k input bits.
#[must_use]
pub fn cpu_narrow_schedule(round: usize) -> BinarySchedule {
    use zkm_binary_stark::{NarrowOptions, WhirRegime};
    let (log_inv_rate, folding) = match round {
        1 => (3, 4),
        _ => (4, 4),
    };
    let mut schedule = BinarySchedule {
        regime: WhirRegime::UniqueDecoding,
        log_inv_rate,
        folding,
        ..BinarySchedule::default()
    };
    if round >= 2 {
        schedule.narrow = NarrowOptions {
            merge_claims: true,
            forms: true,
            digest_bytes: 25,
            joint_switch: true,
            factored_bus: true,
            half_rounds: true,
            closing: false,
            ..NarrowOptions::default()
        };
    }
    schedule
}
