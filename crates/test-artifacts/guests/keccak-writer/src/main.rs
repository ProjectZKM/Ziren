//! Hashes inputs of every length from 0 to four blocks with `Keccak256Writer`, given in
//! three pieces, and compares the digest with that of `keccak256` and with that of
//! tiny-keccak, which computes the permutation in software.
//!
//! `Keccak256Rehash` gets the input with 32 of its bytes changed and puts them back.
//!
//! The words the writer gets are not zero before, and the pieces start at every alignment.
//! Every length is hashed from each of the four byte offsets of a word, so the copy by
//! 32-byte calls, which a word-aligned input takes, sees every length.
#![no_std]
#![no_main]
zkm_zkvm::entrypoint!(main);

use core::mem::MaybeUninit;
use tiny_keccak::{Hasher, Keccak};
use zkm_zkvm::lib::keccak256::{keccak256, Keccak256Rehash, Keccak256Writer};

/// The most input bytes that four blocks take.
const CAPACITY: usize = 4 * 136 - 1;

fn software(input: &[u8]) -> [u8; 32] {
    let mut digest = [0; 32];
    let mut hasher = Keccak::v256();
    hasher.update(input);
    hasher.finalize(&mut digest);
    digest
}

pub fn main() {
    let mut data = [0u8; CAPACITY + 4];
    for (i, byte) in data.iter_mut().enumerate() {
        *byte = (i * 13 + (i >> 8) + 5) as u8;
    }
    for len in 0..=CAPACITY {
        for start in 0..4 {
            let input = &data[start..][..len];
            let expected = software(input);
            assert!(keccak256(input) == expected, "keccak256, len {len} from {start}");

            let (head, rest) = input.split_at(len * 7 % (len + 1));
            let (middle, tail) = rest.split_at(len * 11 % (rest.len() + 1));
            let mut words = [MaybeUninit::new(u32::MAX); Keccak256Writer::words_for(CAPACITY)];
            let mut writer = Keccak256Writer::new(&mut words);
            writer.update(head);
            writer.update(middle);
            writer.update(tail);
            assert!(writer.finalize() == expected, "Keccak256Writer, len {len} from {start}");

            if len >= 32 {
                let at = len * 29 % (len - 31);
                let mut old = data;
                old[start + at..][..32].fill(0xee);
                let mut words = [MaybeUninit::new(u32::MAX); Keccak256Writer::words_for(CAPACITY)];
                let mut rehash = Keccak256Rehash::new(&old[start..][..len], &mut words);
                rehash.set(at, input[at..at + 32].try_into().unwrap());
                assert!(rehash.finalize() == expected, "Keccak256Rehash, len {len} at {at}");
            }
        }
    }
}
