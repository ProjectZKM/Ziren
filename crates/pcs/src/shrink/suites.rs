//! Versioned byte-hash suites for compact shrink proofs.
use p3_symmetric::CryptographicHasher;
use serde::{Deserialize, Serialize};

/// All byte conventions are part of a suite, not just its hash function.
///
/// The hash function is a Plonky3 byte hasher; a suite adds what Plonky3 has
/// no type for: its id, its domain separators and its absorb cap.
pub trait HashSuite: Copy + Clone + Default + core::fmt::Debug + Send + Sync + 'static {
    type Hasher: CryptographicHasher<u8, [u8; 32]> + Copy + core::fmt::Debug + Send + Sync + 'static;
    const HASHER: Self::Hasher;
    const ID: &'static str;
    const TRANSCRIPT_DOMAIN: &'static [u8];
    const ROOT_DOMAIN: &'static [u8];
    const KEY_DOMAIN: &'static [u8];
    const ABSORB_CAP_BYTES: usize = 100;
    fn hash(bytes: &[u8]) -> [u8; 32] {
        Self::HASHER.hash_slice(bytes)
    }
}

#[derive(Clone, Copy, Debug, Default, Serialize, Deserialize)]
pub struct Keccak256Suite;
impl HashSuite for Keccak256Suite {
    type Hasher = p3_keccak::Keccak256Hash;
    const HASHER: Self::Hasher = p3_keccak::Keccak256Hash;
    const ID: &'static str = "keccak256-v1";
    // Existing domain bytes remain stable across the API refactor.
    const TRANSCRIPT_DOMAIN: &'static [u8] = b"ziren-koalabear-keccak-terminal-v1";
    const ROOT_DOMAIN: &'static [u8] = b"ziren-keccak-root-felts-v1";
    const KEY_DOMAIN: &'static [u8] = b"ziren-keccak-terminal-key-v2";
}

#[derive(Clone, Copy, Debug, Default, Serialize, Deserialize)]
pub struct Sha256Suite;
impl HashSuite for Sha256Suite {
    type Hasher = p3_sha256::Sha256;
    const HASHER: Self::Hasher = p3_sha256::Sha256;
    const ID: &'static str = "sha256-v1";
    const TRANSCRIPT_DOMAIN: &'static [u8] = b"ziren-compact-shrink-sha256-transcript-v1";
    const ROOT_DOMAIN: &'static [u8] = b"ziren-compact-shrink-sha256-root-v1";
    const KEY_DOMAIN: &'static [u8] = b"ziren-compact-shrink-sha256-key-v1";
}

#[derive(Clone, Copy, Debug, Default, Serialize, Deserialize)]
pub struct Blake3Suite;
impl HashSuite for Blake3Suite {
    type Hasher = p3_blake3::Blake3;
    const HASHER: Self::Hasher = p3_blake3::Blake3;
    const ID: &'static str = "blake3-v1";
    const TRANSCRIPT_DOMAIN: &'static [u8] = b"ziren-compact-shrink-blake3-transcript-v1";
    const ROOT_DOMAIN: &'static [u8] = b"ziren-compact-shrink-blake3-root-v1";
    const KEY_DOMAIN: &'static [u8] = b"ziren-compact-shrink-blake3-key-v1";
}
