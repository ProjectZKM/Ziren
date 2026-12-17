//! Consumer-independent compact shrink proof configuration and verifier data.
mod compact;
pub mod suites;
pub use compact::*;
pub use suites::{Blake3Suite, HashSuite, Keccak256Suite, Sha256Suite};

/// Independently approved verifying key. Construct at trusted setup, never
/// from a submitted proof. The resolved suite/profile/key identity is immutable.
#[derive(Clone)]
pub struct ShrinkVerifierData<S: HashSuite> {
    vk: crate::StarkVerifyingKey<CompactShrink<S>>,
    id: [u8; 32],
}
impl<S: HashSuite> ShrinkVerifierData<S> {
    pub fn from_trusted_key(vk: crate::StarkVerifyingKey<CompactShrink<S>>) -> Self {
        let id = shrink_key_digest(&vk);
        Self { vk, id }
    }

    /// The compact shrink key of this build under `S`: the key of the one
    /// program every compact shrink of a compressed proof runs, checked in
    /// next to the recursion key root (`crates/verifier/bn254-vk`). `None`
    /// for a suite with no key checked in.
    ///
    /// A verifier takes the key from here, never from a proof. The key
    /// changes when the shrink program or the suite's bytes do;
    /// `cargo run -p zkm-prover --bin write_compact_shrink_vks --release`
    /// writes it again, and a test of `zkm-prover` holds it equal to the key
    /// that build derives.
    pub fn pinned() -> Option<Self> {
        let bytes: &[u8] = match S::ID {
            Keccak256Suite::ID => {
                include_bytes!("../../../verifier/bn254-vk/compact_shrink_vk_keccak256.bin")
            }
            Sha256Suite::ID => {
                include_bytes!("../../../verifier/bn254-vk/compact_shrink_vk_sha256.bin")
            }
            Blake3Suite::ID => {
                include_bytes!("../../../verifier/bn254-vk/compact_shrink_vk_blake3.bin")
            }
            _ => return None,
        };
        bincode::deserialize(bytes).ok().map(Self::from_trusted_key)
    }
    pub fn id(&self) -> &[u8; 32] {
        &self.id
    }
    pub fn vk(&self) -> &crate::StarkVerifyingKey<CompactShrink<S>> {
        &self.vk
    }
    pub fn suite_id(&self) -> &'static str {
        S::ID
    }
}

#[cfg(test)]
mod tests;
