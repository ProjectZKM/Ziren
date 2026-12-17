//! Write the compact shrink key of each hash suite to `crates/verifier/bn254-vk`.
//!
//! A verifier of a compact shrink proof trusts the key of the one program
//! every compact shrink runs (`ShrinkVerifierData::pinned`). The key changes
//! with the shrink program, so rerun this whenever the recursion programs
//! change, with the key map (`vk_map.bin`) and its root (`write_vk_root`).
//!
//! ```bash
//! cargo run -p zkm-prover --bin write_compact_shrink_vks --release
//! ```

use std::path::PathBuf;

use zkm_pcs::shrink::{shrink_key_digest, ShrinkVerifierData};
use zkm_prover::{
    components::DefaultProverComponents, Blake3Suite, HashSuite, Keccak256Suite, Sha256Suite,
    ZKMProver,
};

/// Writes the key `prover` derives under `S` to `name`, unless the key there
/// is that key already: a key's bytes are not unique, since its chip order is
/// a hash map.
fn write<S: HashSuite>(prover: &ZKMProver<DefaultProverComponents>, name: &str) {
    let vk = prover.compact_shrink_vk::<S>().expect("derive the compact shrink key");
    let id = shrink_key_digest(&vk);
    let dest = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../verifier/bn254-vk").join(name);
    if ShrinkVerifierData::<S>::pinned().is_some_and(|pinned| *pinned.id() == id) {
        println!("{} is current: {} 0x{}", dest.display(), S::ID, hex::encode(id));
        return;
    }
    let bytes = bincode::serialize(vk.as_ref()).expect("serialize the compact shrink key");
    std::fs::write(&dest, bytes).expect("write the compact shrink key");
    println!("wrote {}: {} 0x{}", dest.display(), S::ID, hex::encode(id));
}

fn main() {
    // The compact shrink admits recursion keys, whatever `VERIFY_VK` says.
    let prover = ZKMProver::<DefaultProverComponents>::new_with_vk_verification(Some(true));
    write::<Keccak256Suite>(&prover, "compact_shrink_vk_keccak256.bin");
    write::<Sha256Suite>(&prover, "compact_shrink_vk_sha256.bin");
    write::<Blake3Suite>(&prover, "compact_shrink_vk_blake3.bin");
}
