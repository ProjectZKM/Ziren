//! The vectors `crates/go-runtime/zkvm_runtime/deferred_test.go` checks the Go digest of deferred
//! proofs against, recomputed here so that the two cannot drift apart.

use std::path::Path;

use p3_field::{PrimeCharacteristicRing, PrimeField32};
use p3_koala_bear::KoalaBear;
use p3_symmetric::Permutation;
use serde_json::{json, Value};
use zkm_primitives::{hash_deferred_proof, poseidon2_init};

/// Three proofs in one chain, with the digest after each and every permuted state. The words of
/// the last verifying key digest are over the modulus: both sides reduce them.
fn vectors() -> Value {
    let permutation = poseidon2_init();
    let canonical = |state: &[KoalaBear; 16]| state.map(|word| word.as_canonical_u32());
    let mut digest = [KoalaBear::ZERO; 8];
    let mut proofs = Vec::new();
    let mut permutations = Vec::new();
    for i in 0..3u32 {
        let vk_digest: [u32; 8] = std::array::from_fn(|j| match i {
            2 => KoalaBear::ORDER_U32 + j as u32,
            _ => (i * 8 + j as u32 + 1).wrapping_mul(0x9e37_79b9) % KoalaBear::ORDER_U32,
        });
        let pv_digest: [u8; 32] = std::array::from_fn(|j| (i * 101 + j as u32 * 7 + 249) as u8);
        let (vk, pv) = (vk_digest.map(KoalaBear::from_u32), pv_digest.map(KoalaBear::from_u8));

        let input = [&digest[..], &vk[..], &pv[..]].concat();
        let mut state = [KoalaBear::ZERO; 16];
        for block in input.chunks(8) {
            state[..8].copy_from_slice(block);
            let before = canonical(&state);
            permutation.permute_mut(&mut state);
            permutations.push([before, canonical(&state)]);
        }

        digest = hash_deferred_proof(&digest, &vk, &pv);
        assert_eq!(digest, state[..8], "the recorded states are those of the sponge");
        proofs.push(json!({
            "vk_digest": vk_digest,
            "pv_digest": pv_digest,
            "digest": digest.map(|word| word.as_canonical_u32()),
        }));
    }
    json!({ "proofs": proofs, "permutations": permutations })
}

/// Run with `WRITE_GO_VECTORS=1` to rewrite the file.
#[test]
fn deferred_proof_vectors_of_the_go_runtime() {
    let path = Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../../go-runtime/zkvm_runtime/testdata/deferred_proofs.json");
    let vectors = vectors();
    if std::env::var_os("WRITE_GO_VECTORS").is_some() {
        std::fs::write(&path, serde_json::to_string(&vectors).unwrap() + "\n").unwrap();
    }
    let file: Value = serde_json::from_str(&std::fs::read_to_string(&path).unwrap()).unwrap();
    assert_eq!(file, vectors);
}
