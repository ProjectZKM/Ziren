//! Phase 0B differential tests comparing `StarkVerifier`'s lightweight fallible entry points
//! against Ziren's native compressed STARK verifier across four mandatory categories:
//! 1. Valid compressed proof
//! 2. Incomplete proof (`is_complete != 1`)
//! 3. Public values / application VK mismatch
//! 4. Malformed inputs (empty, truncated, trailing bytes, huge bincode length, wrong variant,
//!    corrupted STARK proof bytes, non-canonical VK hash) — must return `Err` without panic.

use std::borrow::BorrowMut;
use std::sync::OnceLock;

use p3_field::PrimeCharacteristicRing;
use p3_koala_bear::KoalaBear;
use p3_symmetric::CryptographicHasher;
use test_artifacts::HELLO_WORLD_BLAKE3_ELF;
use zkm_pcs::koala_bear_poseidon2::MyHash as InnerHash;
use zkm_recursion_core::air::{RecursionPublicValues, NUM_PV_ELMS_TO_HASH};
use zkm_sdk::{
    poseidon2::{HashableKey, ProofWithPublicValues, ProverClient, ZKMVerifyingKey},
    ZKMStdin,
};
use zkm_verifier::{StarkError, StarkVerifier};

struct Fixture {
    vk: ZKMVerifyingKey,
    vk_bytes: Vec<u8>,
    vk_hash: String,
    bundle: ProofWithPublicValues,
    proof_bytes: Vec<u8>,
    other_vk_bytes: Vec<u8>,
    other_vk_hash: String,
}

fn fixture() -> &'static Fixture {
    static FIXTURE: OnceLock<Fixture> = OnceLock::new();
    FIXTURE.get_or_init(|| {
        let client = ProverClient::cpu();
        let (pk, vk) = client.setup(HELLO_WORLD_BLAKE3_ELF);
        let (_, other_vk) = client.setup(test_artifacts::FIBONACCI_ELF);
        let stdin = ZKMStdin::new();
        let (bundle, cycles) = client.prove_compressed(&pk, &stdin).unwrap();
        let proof_bytes = bundle.bytes().unwrap();
        let vk_bytes = bincode::serialize(&vk).unwrap();
        let vk_hash = vk.bytes32();
        let other_vk_bytes = bincode::serialize(&other_vk).unwrap();
        let other_vk_hash = other_vk.bytes32();
        eprintln!(
            "migration_stark_verifier fixture: {cycles} cycles, {} proof bytes, {} vk bytes, VK {vk_hash}",
            proof_bytes.len(),
            vk_bytes.len()
        );
        Fixture { vk, vk_bytes, vk_hash, bundle, proof_bytes, other_vk_bytes, other_vk_hash }
    })
}

fn assert_both_accept(proof: &[u8], public_inputs: &[u8], vk_bytes: &[u8], vk_hash: &str) {
    let native = StarkVerifier::verify_blake3(proof, public_inputs, vk_bytes);
    let light_vk = StarkVerifier::verify_blake3_lightweight(proof, public_inputs, vk_bytes);
    let light_hash =
        StarkVerifier::verify_blake3_lightweight_with_vk_hash(proof, public_inputs, vk_hash);
    assert!(native.is_ok(), "native rejected valid proof: {native:?}");
    assert!(light_vk.is_ok(), "lightweight(vk) rejected valid proof: {light_vk:?}");
    assert!(light_hash.is_ok(), "lightweight(vk_hash) rejected valid proof: {light_hash:?}");
}

fn assert_both_reject(
    label: &str,
    proof: &[u8],
    public_inputs: &[u8],
    vk_bytes: &[u8],
    vk_hash: &str,
) {
    let native = StarkVerifier::verify_blake3(proof, public_inputs, vk_bytes);
    let light_vk = StarkVerifier::verify_blake3_lightweight(proof, public_inputs, vk_bytes);
    let light_hash =
        StarkVerifier::verify_blake3_lightweight_with_vk_hash(proof, public_inputs, vk_hash);
    assert!(native.is_err(), "{label}: native unexpectedly accepted");
    assert!(light_vk.is_err(), "{label}: lightweight(vk) unexpectedly accepted");
    assert!(light_hash.is_err(), "{label}: lightweight(vk_hash) unexpectedly accepted");
    eprintln!(
        "diff[{label}]: native={:?} | light_vk={:?} | light_hash={:?}",
        native.unwrap_err(),
        light_vk.unwrap_err(),
        light_hash.unwrap_err()
    );
}

#[test]
#[ignore = "CPU compression, differential check against native verifier"]
fn valid_proof_matches_native() {
    let f = fixture();
    assert_both_accept(
        &f.proof_bytes,
        f.bundle.public_values.as_slice(),
        &f.vk_bytes,
        &f.vk_hash,
    );
}

#[test]
#[ignore = "CPU compression, differential check against native verifier"]
fn incomplete_proof_matches_native() {
    let f = fixture();

    // Case 1: flip is_complete to 0 while recomputing the recursion PV digest so it
    // passes the PV digest check and specifically triggers the `is_complete != 1` gate.
    let mut incomplete = f.bundle.clone();
    {
        let pv: &mut RecursionPublicValues<KoalaBear> =
            incomplete.proof.proof.public_values.as_mut_slice().borrow_mut();
        pv.is_complete = KoalaBear::ZERO;
        let config = zkm_sdk::poseidon2::CompressedSC::default();
        let hasher = InnerHash::new(config.perm);
        let pv_array = pv.as_array();
        pv.digest = hasher.hash_slice(&pv_array[0..NUM_PV_ELMS_TO_HASH]);
    }
    let incomplete_bytes = incomplete.bytes().unwrap();
    assert_both_reject(
        "incomplete_rehashed_pv",
        &incomplete_bytes,
        f.bundle.public_values.as_slice(),
        &f.vk_bytes,
        &f.vk_hash,
    );

    // Case 2: flip is_complete without rehashing (triggers invalid recursion PV digest).
    let mut raw_incomplete = f.bundle.clone();
    {
        let pv: &mut RecursionPublicValues<KoalaBear> =
            raw_incomplete.proof.proof.public_values.as_mut_slice().borrow_mut();
        pv.is_complete = KoalaBear::ZERO;
    }
    let raw_bytes = raw_incomplete.bytes().unwrap();
    assert_both_reject(
        "incomplete_unhashed_pv",
        &raw_bytes,
        f.bundle.public_values.as_slice(),
        &f.vk_bytes,
        &f.vk_hash,
    );
}

#[test]
#[ignore = "CPU compression, differential check against native verifier"]
fn public_values_and_vk_mismatch_matches_native() {
    let f = fixture();

    // Wrong public inputs.
    assert_both_reject(
        "wrong_public_inputs",
        &f.proof_bytes,
        b"tampered public inputs",
        &f.vk_bytes,
        &f.vk_hash,
    );

    // Wrong application VK / vk_hash.
    assert_ne!(f.vk.hash_u32(), zkm_verifier::decode_vk_hash_koalabear(&f.other_vk_hash)
        .unwrap()
        .map(|x| p3_field::PrimeField32::as_canonical_u32(&x)));
    assert_both_reject(
        "wrong_application_vk",
        &f.proof_bytes,
        f.bundle.public_values.as_slice(),
        &f.other_vk_bytes,
        &f.other_vk_hash,
    );
}

#[test]
#[ignore = "CPU compression, differential check against native verifier"]
fn malformed_inputs_reject_without_panic_and_match_native() {
    let f = fixture();
    let pv = f.bundle.public_values.as_slice();

    // 1. Empty proof.
    assert_both_reject("empty_proof", &[], pv, &f.vk_bytes, &f.vk_hash);

    // 2. Truncated proof.
    assert_both_reject("truncated_header", &f.proof_bytes[..3], pv, &f.vk_bytes, &f.vk_hash);
    assert_both_reject(
        "truncated_body",
        &f.proof_bytes[..f.proof_bytes.len() / 2],
        pv,
        &f.vk_bytes,
        &f.vk_hash,
    );

    // 3. Trailing byte.
    let mut trailing = f.proof_bytes.clone();
    trailing.push(0x00);
    assert_both_reject("trailing_byte", &trailing, pv, &f.vk_bytes, &f.vk_hash);

    // 4. Malicious huge bincode length prefix (must not OOM or panic).
    let mut huge_len = vec![1, 0, 0, 0]; // Compressed discriminant
    huge_len.extend_from_slice(&u64::MAX.to_le_bytes());
    huge_len.extend_from_slice(&[0u8; 64]);
    assert_both_reject("huge_bincode_length", &huge_len, pv, &f.vk_bytes, &f.vk_hash);

    // 5. Core proof variant.
    let core = bincode::serialize(&zkm_sdk::ZKMProof::Core(vec![])).unwrap();
    assert!(matches!(
        StarkVerifier::verify_blake3(&core, pv, &f.vk_bytes),
        Err(StarkError::UnexpectedProofVariant)
    ));
    assert!(matches!(
        StarkVerifier::verify_blake3_lightweight(&core, pv, &f.vk_bytes),
        Err(StarkError::UnexpectedProofVariant)
    ));
    assert!(matches!(
        StarkVerifier::verify_blake3_lightweight_with_vk_hash(&core, pv, &f.vk_hash),
        Err(StarkError::UnexpectedProofVariant)
    ));

    // 6. Corrupted byte inside the WHIR STARK evaluation proof payload.
    let mut corrupted = f.proof_bytes.clone();
    let idx = corrupted.len() / 2;
    corrupted[idx] ^= 0x01;
    assert_both_reject("corrupted_stark_payload", &corrupted, pv, &f.vk_bytes, &f.vk_hash);

    // 7. Non-canonical vk_hash rejected cleanly.
    assert!(matches!(
        StarkVerifier::verify_blake3_lightweight_with_vk_hash(
            &f.proof_bytes,
            pv,
            &f.vk_hash.to_uppercase()
        ),
        Err(StarkError::MalformedVerifyingKey)
    ));
    assert!(matches!(
        StarkVerifier::verify_blake3_lightweight_with_vk_hash(
            &f.proof_bytes,
            pv,
            "0x0100000000000000000000000000000000000000000000000000000000000000"
        ),
        Err(StarkError::MalformedVerifyingKey)
    ));
}
