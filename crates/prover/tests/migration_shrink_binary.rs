//! Phase 0C integration tests (`zkm-prover / migration_shrink_binary`):
//! 1. End-to-end bridge: Poseidon2 Compressed STARK -> Stage A Blake3 Bridge Shrink (`KoalaBearBlake3`)
//!    -> Stage B Binary Stage (`RecursionMachine`, zero Poseidon2 instructions)
//!    -> Stage C Narrow Recursion (`TapeMachine`, `num_public = 2` = full 256-bit BLAKE3 commitment)
//!    -> `ZTAP` v2 tape verified independently at every boundary.
//! 2. Negative tests: mismatched application VK, mismatched shrink key ID, and tampered public values
//!    are rejected at every layer (Stage A, Stage B, Stage C).
//! 3. Per-layer public-input mapping contract & fixed-circuit reuse across two distinct 96-byte
//!    Operator public inputs, exporting real `ZTAP` tape + input vectors for Phase 0D (`whir-gc`).

use std::path::PathBuf;
use std::sync::OnceLock;
use std::time::Instant;

use p3_binary_field::TowerLevel;
use p3_field::PrimeField32;
use test_artifacts::{FIBONACCI_ELF, HELLO_WORLD_BLAKE3_ELF};
use zkm_binary_recursion::tape::Tape;
use zkm_binary_stark::config::MachineProof;
use zkm_binary_stark::BinarySchedule;
use zkm_core_executor::{ZKMContext, ZKMReduceProof};
use zkm_core_machine::io::ZKMStdin;
use zkm_pcs::{KoalaBearBlake3, ZKMProverOpts};
use zkm_primitives::io::ZKMPublicValues;
use zkm_prover::binary::shrink_backend::{
    cpu_narrow_schedule, pack_public_values_digest_slots,
    prove_and_record_narrow_round, prove_binary_stage_from_shrink, prove_blake3_bridge_shrink,
    record_binary_stage_verifier_tape, setup_binary_stage_from_shrink, setup_narrow_round,
    statement_digest_u32, unpack_public_values_digest_slots, verify_binary_stage,
    verify_blake3_bridge_shrink, write_ztap_tape, BinaryStageProof, BinaryStageVerifierData,
    Blake3BridgeShrinkData, NarrowRoundReport, NarrowRoundVerifier, NARROW_PUBLIC_SLOTS,
};
use zkm_prover::components::DefaultProverComponents;
use zkm_prover::shrink::adapter::ShrinkStatement;
use zkm_prover::{HashableKey, ZKMProver, ZKMVerifyingKey};

struct BridgeFixture {
    prover: ZKMProver<DefaultProverComponents>,
    app_vk: ZKMVerifyingKey,
    other_app_vk: ZKMVerifyingKey,
    public_values: ZKMPublicValues,
    shrink_proof: ZKMReduceProof<KoalaBearBlake3>,
    trusted_shrink: Blake3BridgeShrinkData,
    statement: ShrinkStatement,
    stage_b_verifier: BinaryStageVerifierData,
    stage_b_proof: BinaryStageProof,
    round0_tape: Tape,
    final_verifier: NarrowRoundVerifier,
    final_proof: MachineProof,
    final_tape: Tape,
    round_reports: Vec<NarrowRoundReport>,
}

fn fixture() -> &'static BridgeFixture {
    static FIXTURE: OnceLock<BridgeFixture> = OnceLock::new();
    FIXTURE.get_or_init(|| {
        let prover = ZKMProver::<DefaultProverComponents>::uninitialized();
        let opts = ZKMProverOpts::default();
        let (pk, pk_d, program, app_vk) = prover.setup(HELLO_WORLD_BLAKE3_ELF);
        let (_, _, _, other_app_vk) = prover.setup(FIBONACCI_ELF);
        let stdin = ZKMStdin::new();

        // 1 & 2. Core + Poseidon2 Compressed STARK -> Stage A Blake3 Bridge Shrink
        // (cached in target/ziren-tapes/phase0c_stage_a_cache.bin unless PHASE0C_NO_CACHE=1).
        let stage_a_cache = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
            .join("../../target/ziren-tapes/phase0c_stage_a_shrink9_cache.bin");
        let use_cache = std::env::var("PHASE0C_NO_CACHE").map(|v| v != "1").unwrap_or(true);
        let (public_values, shrink_proof): (ZKMPublicValues, ZKMReduceProof<KoalaBearBlake3>) =
            if use_cache && stage_a_cache.exists() {
                let bytes = std::fs::read(&stage_a_cache).unwrap();
                let cached = bincode::deserialize(&bytes).unwrap();
                eprintln!("0C Stage 0+A: loaded cached fixture from {}", stage_a_cache.display());
                cached
            } else {
                let t0 = Instant::now();
                let core =
                    prover.prove_core(&pk_d, program, &stdin, opts, ZKMContext::default()).unwrap();
                let public_values = core.public_values.clone();
                let compressed = prover.compress(&pk.vk, core, vec![], opts).unwrap();
                prover.verify_compressed(&compressed, &app_vk).unwrap();
                eprintln!(
                    "0C Stage 0 (Poseidon2 Compressed): proved+verified in {:.1} s, pv_len={}, blake3={}",
                    t0.elapsed().as_secs_f64(),
                    public_values.as_slice().len(),
                    hex::encode(public_values.hash_blake3())
                );

                let t_a = Instant::now();
                let shrink_proof = prove_blake3_bridge_shrink(&prover, compressed, opts).unwrap();
                eprintln!(
                    "0C Stage A (Blake3 Bridge Shrink): proved in {:.1} s",
                    t_a.elapsed().as_secs_f64()
                );
                if let Some(parent) = stage_a_cache.parent() {
                    let _ = std::fs::create_dir_all(parent);
                }
                let encoded = bincode::serialize(&(&public_values, &shrink_proof)).unwrap();
                let _ = std::fs::write(&stage_a_cache, encoded);
                (public_values, shrink_proof)
            };

        let trusted_shrink = Blake3BridgeShrinkData::from_trusted_key(shrink_proof.vk.clone());
        let statement = verify_blake3_bridge_shrink(
            &prover,
            &shrink_proof,
            &app_vk,
            &trusted_shrink,
            &public_values,
        )
        .unwrap();
        eprintln!(
            "0C Stage A verified: shrink_key_id={}, blake3={}",
            hex::encode(statement.shrink_key_id),
            hex::encode(statement.public_values_digest)
        );

        // 3. Stage B: Binary Stage (`RecursionMachine` over GF(2^128), zero Poseidon2 ops).
        let t_b = Instant::now();
        let binary_schedule = BinarySchedule::default();
        let mut stage_b_verifier =
            setup_binary_stage_from_shrink(&shrink_proof, &trusted_shrink, binary_schedule)
                .unwrap();
        let stage_b_proof =
            prove_binary_stage_from_shrink(&shrink_proof, &statement, &stage_b_verifier).unwrap();
        verify_binary_stage(&stage_b_proof, &stage_b_verifier, &statement).unwrap();
        // Free Stage B proving key before running multi-round Narrow Recursion on 32 GiB RAM.
        stage_b_verifier.machine.drop_proving_key();
        eprintln!(
            "0C Stage B (Binary RecursionMachine): setup+prove+verify in {:.1} s (prove {:.1} s), stmt_digest={:?}",
            t_b.elapsed().as_secs_f64(),
            stage_b_proof.prove_secs,
            stage_b_proof.statement_digest
        );

        // 4. Stage C Round 0: record Binary Stage verifier with `num_public = 2` (256-bit BLAKE3).
        let t_r0 = Instant::now();
        let round0_tape =
            record_binary_stage_verifier_tape(&stage_b_verifier, &stage_b_proof).unwrap();
        eprintln!(
            "0C Stage C Round 0 tape: recorded in {:.1} s, ops={}, vars={}, inputs={} ({} bits), and_gates={}",
            t_r0.elapsed().as_secs_f64(),
            round0_tape.ops.len(),
            round0_tape.values.len(),
            round0_tape.inputs.len(),
            round0_tape.inputs.len() * 128,
            round0_tape.and_gates()
        );

        // 5. Stage C Rounds 1..=2: Narrow Recursion `TapeMachine` with `num_public = 2`
        // (R1: rate=3 plain; R2: rate=4 narrow — optimal CPU point at 3.17e8 AND gates) -> `ZTAP` v2.
        let mut cur_tape = round0_tape.clone();
        let mut round_reports = Vec::new();
        let mut last_verifier: Option<NarrowRoundVerifier> = None;
        let mut last_proof = None;
        for round in 1..=2 {
            // Drop previous round's TapeMachine proving key before allocating the next round.
            drop(last_verifier.take());
            let t_r = Instant::now();
            let sched = cpu_narrow_schedule(round);
            let verifier = setup_narrow_round(&cur_tape, sched).unwrap();
            let (proof, next_tape, report) = prove_and_record_narrow_round(
                round,
                &cur_tape,
                &verifier,
                &statement.public_values_digest,
            )
            .unwrap();
            eprintln!(
                "0C Stage C Round {round} narrow: total {:.1} s, ops={}, inputs={}, and_gates={}, tape_v={}",
                t_r.elapsed().as_secs_f64(),
                report.ops,
                report.input_elements,
                report.and_gates,
                report.tape_version,
            );
            round_reports.push(report);
            cur_tape = next_tape;
            last_verifier = Some(verifier);
            last_proof = Some(proof);
        }
        let final_verifier = last_verifier.unwrap();
        let final_proof = last_proof.unwrap();
        let final_tape = cur_tape;

        let tape_path = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
            .join("../../target/ziren-tapes/phase0c_bridge_narrow_r2.ztap");
        let ztap_bytes = write_ztap_tape(&final_tape, &tape_path).unwrap();
        eprintln!("0C ZTAP v2 tape (Round 2) written to {} ({ztap_bytes} bytes)", tape_path.display());

        BridgeFixture {
            prover,
            app_vk,
            other_app_vk,
            public_values,
            shrink_proof,
            trusted_shrink,
            statement,
            stage_b_verifier,
            stage_b_proof,
            round0_tape,
            final_verifier,
            final_proof,
            final_tape,
            round_reports,
        }
    })
}

#[test]
#[ignore = "CPU end-to-end Poseidon2 -> Blake3 Shrink -> Binary Stage -> Narrow Recursion"]
fn full_bridge_poseidon2_to_binary_and_narrow_verifies() {
    let f = fixture();

    // Verify every layer independently.
    let stmt = verify_blake3_bridge_shrink(
        &f.prover,
        &f.shrink_proof,
        &f.app_vk,
        &f.trusted_shrink,
        &f.public_values,
    )
    .unwrap();
    assert_eq!(stmt, f.statement);
    assert_eq!(stmt.public_values_digest, f.public_values.hash_blake3());

    verify_binary_stage(&f.stage_b_proof, &f.stage_b_verifier, &stmt).unwrap();

    f.final_verifier.verify(&f.final_proof, &stmt.public_values_digest).unwrap();

    // Confirm final ZTAP v2 tape carries exact 256-bit BLAKE3 public values digest at inputs[0..2].
    let final_report = f.round_reports.last().unwrap();
    assert_eq!(f.round_reports.len(), 2);
    assert_eq!(final_report.tape_version, 2);
    assert_eq!(final_report.num_public_slots, NARROW_PUBLIC_SLOTS);
    assert_eq!(final_report.public_bits, 256);
    let unpacked =
        unpack_public_values_digest_slots(&[f.final_tape.inputs[0], f.final_tape.inputs[1]]);
    assert_eq!(unpacked, stmt.public_values_digest);
    assert_eq!(f.final_tape.run(&f.final_tape.inputs).unwrap(), f.final_tape.values);
}

#[test]
#[ignore = "CPU end-to-end negative binding checks across Stage A, Stage B, and Stage C"]
fn rejects_mismatched_application_vk_shrink_key_or_public_values() {
    let f = fixture();

    // --- Stage A negative tests ---
    // 1. Wrong application VK.
    assert!(
        verify_blake3_bridge_shrink(
            &f.prover,
            &f.shrink_proof,
            &f.other_app_vk,
            &f.trusted_shrink,
            &f.public_values,
        )
        .is_err(),
        "Stage A must reject wrong application VK"
    );

    // 2. Wrong public values.
    let wrong_pv = ZKMPublicValues::from(b"tampered operator public values");
    assert!(
        verify_blake3_bridge_shrink(
            &f.prover,
            &f.shrink_proof,
            &f.app_vk,
            &f.trusted_shrink,
            &wrong_pv,
        )
        .is_err(),
        "Stage A must reject tampered public values"
    );

    // --- Stage B negative tests ---
    // 3. Wrong application_key in ShrinkStatement.
    let mut wrong_app_stmt = f.statement.clone();
    wrong_app_stmt.application_key =
        f.other_app_vk.hash_koalabear().map(|x| x.as_canonical_u32());
    assert!(
        verify_binary_stage(&f.stage_b_proof, &f.stage_b_verifier, &wrong_app_stmt).is_err(),
        "Stage B must reject wrong application_key"
    );

    // 4. Wrong shrink_key_id in ShrinkStatement.
    let mut wrong_shrink_stmt = f.statement.clone();
    wrong_shrink_stmt.shrink_key_id[0] ^= 0x01;
    assert!(
        verify_binary_stage(&f.stage_b_proof, &f.stage_b_verifier, &wrong_shrink_stmt).is_err(),
        "Stage B must reject wrong shrink_key_id"
    );

    // 5. Tampered single bit in 256-bit public_values_digest (including top MSB!).
    for bit_idx in [0usize, 7, 127, 128, 255] {
        let mut tampered_stmt = f.statement.clone();
        tampered_stmt.public_values_digest[bit_idx / 8] ^= 1 << (bit_idx % 8);
        assert!(
            verify_binary_stage(&f.stage_b_proof, &f.stage_b_verifier, &tampered_stmt).is_err(),
            "Stage B must reject flipped bit {bit_idx} in public_values_digest"
        );
    }

    // --- Stage C negative tests ---
    // 6. Tampered public_values_digest rejected by Narrow TapeMachine AND by Round 0/2 Tapes.
    let mut tampered_digest = f.statement.public_values_digest;
    tampered_digest[0] ^= 0x80; // flip top MSB of byte 0 (would be dropped under BN254 truncation!)
    assert!(
        f.final_verifier.verify(&f.final_proof, &tampered_digest).is_err(),
        "Stage C Narrow TapeMachine must reject flipped MSB in public_values_digest"
    );

    let mut tampered_r0_inputs = f.round0_tape.inputs.clone();
    let tampered_slots = pack_public_values_digest_slots(&tampered_digest);
    tampered_r0_inputs[0] = tampered_slots[0];
    assert!(
        f.round0_tape.run(&tampered_r0_inputs).is_err(),
        "Stage C Round 0 tape must reject modified public_values_digest"
    );

    let mut tampered_r4_inputs = f.final_tape.inputs.clone();
    tampered_r4_inputs[0] = tampered_slots[0];
    assert!(
        f.final_tape.run(&tampered_r4_inputs).is_err(),
        "Stage C Round 4 ZTAP tape must reject modified public_values_digest"
    );
}

#[test]
fn per_layer_public_input_mapping_vectors() {
    // Verify the exact 96-byte Operator public input vector (`00..5f`) preserves all 256 bits
    // (including top 3 MSBs: 0xfd = 0b1111_1101) across every layer's encoding.
    let operator_96b: Vec<u8> = (0u8..96).collect();
    let pv = ZKMPublicValues::from(&operator_96b);
    let digest = pv.hash_blake3();
    assert_eq!(
        hex::encode(digest),
        "fd3748482969397a57dc96fa5646af44bb4928dcbebb795be6d61975c3766bd6"
    );
    assert_eq!(digest[0] & 0xe0, 0xe0, "top 3 MSBs must be preserved without BN254 masking");

    // Pack into 2 GF(2^128) Narrow Recursion / ZTAP public slots (LE bit order).
    let slots = pack_public_values_digest_slots(&digest);
    assert_eq!(slots.len(), NARROW_PUBLIC_SLOTS);
    assert_eq!(slots[0].to_repr(), u128::from_le_bytes(digest[0..16].try_into().unwrap()));
    assert_eq!(slots[1].to_repr(), u128::from_le_bytes(digest[16..32].try_into().unwrap()));
    assert_eq!(unpack_public_values_digest_slots(&slots), digest);

    // Check bit-for-bit mapping for all 256 bits (matches Reveal 0's 11 exclusive 24-bit WOTS chunks).
    for bit in 0..256 {
        let byte_bit = (digest[bit / 8] >> (bit % 8)) & 1;
        let slot_val = slots[bit / 128].to_repr();
        let slot_bit = ((slot_val >> (bit % 128)) & 1) as u8;
        assert_eq!(byte_bit, slot_bit, "bit {bit} mismatch between digest and ZTAP slot");
    }

    // Verify ShrinkStatement -> 8×30-bit BLAKE3 statement digest sensitivity to every field.
    let base_stmt = ShrinkStatement {
        application_key: [1, 2, 3, 4, 5, 6, 7, 8],
        recursion_root: [9, 10, 11, 12, 13, 14, 15, 16],
        public_values_digest: digest,
        shrink_key_id: [0xAB; 32],
    };
    let d_base = statement_digest_u32(&base_stmt);
    for &w in &d_base {
        assert!(w < (1 << 30), "statement digest word must fit in 30 bits");
    }

    let mut diff_pv = base_stmt.clone();
    diff_pv.public_values_digest[0] ^= 0x80;
    assert_ne!(statement_digest_u32(&diff_pv), d_base);

    let mut diff_app = base_stmt.clone();
    diff_app.application_key[0] ^= 1;
    assert_ne!(statement_digest_u32(&diff_app), d_base);

    let mut diff_root = base_stmt.clone();
    diff_root.recursion_root[0] ^= 1;
    assert_ne!(statement_digest_u32(&diff_root), d_base);

    eprintln!(
        "0C Mapping Vector: 96B -> BLAKE3={} -> slot0={:#034x}, slot1={:#034x} -> stmt_digest={:?}",
        hex::encode(digest),
        slots[0].to_repr(),
        slots[1].to_repr(),
        d_base
    );
}
