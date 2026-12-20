use std::sync::OnceLock;

use test_artifacts::HELLO_WORLD_BLAKE3_ELF;
use zkm_sdk::{
    poseidon2::{
        decode_compressed, HashableKey, ProofWithPublicValues, ProverClient, ZKMVerifyingKey,
    },
    ZKMPublicValues, ZKMStdin, ZKM_CIRCUIT_VERSION,
};
use zkm_verifier::StarkVerifier;

fn fixture() -> &'static (ProverClient, ZKMVerifyingKey, ProofWithPublicValues) {
    static FIXTURE: OnceLock<(ProverClient, ZKMVerifyingKey, ProofWithPublicValues)> =
        OnceLock::new();
    FIXTURE.get_or_init(|| {
        let client = ProverClient::cpu();
        let (pk, vk) = client.setup(HELLO_WORLD_BLAKE3_ELF);
        let stdin = ZKMStdin::new();
        let (pv, _) = client.execute(&pk.elf, &stdin).unwrap();
        assert_eq!(pv.as_slice(), bincode::serialize("hello world").unwrap());
        assert_eq!(pv.hash_blake3(), *blake3::hash(pv.as_slice()).as_bytes());
        let (proof, cycles) = client.prove_compressed(&pk, &stdin).unwrap();
        assert_eq!(proof.public_values.as_slice(), pv.as_slice());
        eprintln!(
            "hello-world: {cycles} cycles, {} bytes, VK {}",
            proof.bytes().unwrap().len(),
            vk.bytes32()
        );
        (client, vk, proof)
    })
}

#[test]
#[ignore = "CPU compression, requires BLAKE3 public values"]
fn cpu_and_standalone_verifier_agree() {
    let (client, vk, bundle) = fixture();
    client.verify(bundle, vk).unwrap();
    StarkVerifier::verify_blake3(
        &bundle.bytes().unwrap(),
        bundle.public_values.as_slice(),
        &bincode::serialize(vk).unwrap(),
    )
    .unwrap();
}

#[test]
#[ignore = "CPU compression, requires BLAKE3 public values"]
fn compressed_round_trip() {
    let (client, vk, bundle) = fixture();
    let mut bytes = bundle.bytes().unwrap();
    assert_eq!(&bytes[..4], &[1, 0, 0, 0]);
    let decoded = ProofWithPublicValues {
        proof: decode_compressed(&bytes).unwrap(),
        public_values: bundle.public_values.clone(),
        zkm_version: ZKM_CIRCUIT_VERSION.to_owned(),
    };
    let key: ZKMVerifyingKey = bincode::deserialize(&bincode::serialize(vk).unwrap()).unwrap();
    assert_eq!(key.hash_u32(), vk.hash_u32());
    client.verify(&decoded, &key).unwrap();
    assert_eq!(bytes, decoded.bytes().unwrap());
    bytes.push(0);
    assert!(decode_compressed(&bytes).is_err());
}

#[test]
#[ignore = "CPU compression, requires BLAKE3 public values"]
fn rejects_wrong_key_version_and_output() {
    let (client, vk, bundle) = fixture();
    let (_, other) = client.setup(test_artifacts::FIBONACCI_ELF);
    assert_ne!(other.hash_u32(), vk.hash_u32());
    assert!(client.verify(bundle, &other).is_err());
    assert!(StarkVerifier::verify_blake3(
        &bundle.bytes().unwrap(),
        bundle.public_values.as_slice(),
        &bincode::serialize(&other).unwrap()
    )
    .is_err());
    let mut invalid = bundle.clone();
    invalid.zkm_version.clear();
    assert!(client.verify(&invalid, vk).is_err());
    invalid.zkm_version.clone_from(&bundle.zkm_version);
    invalid.public_values = ZKMPublicValues::from(b"other");
    assert!(client.verify(&invalid, vk).is_err());
    assert!(StarkVerifier::verify_blake3(
        &bundle.bytes().unwrap(),
        b"other",
        &bincode::serialize(vk).unwrap()
    )
    .is_err());
}

#[test]
fn rejects_core_format() {
    let core = bincode::serialize(&zkm_sdk::ZKMProof::Core(vec![])).unwrap();
    assert!(decode_compressed(&core).is_err());
    assert!(matches!(
        StarkVerifier::verify_blake3(&core, &[], &[]),
        Err(zkm_verifier::StarkError::UnexpectedProofVariant)
    ));
}

#[test]
fn full_blake3_public_values() {
    let bytes: Vec<u8> = (0..96).collect();
    let values = ZKMPublicValues::from(&bytes);
    assert_eq!(
        hex::encode(values.hash_blake3()),
        "fd3748482969397a57dc96fa5646af44bb4928dcbebb795be6d61975c3766bd6"
    );
}
