//! Allocates and frees more than the heap holds, which only recycling allows.
#![no_std]
#![no_main]
zkm_zkvm::entrypoint!(main);

extern crate alloc;

use alloc::vec::Vec;
use core::hint::black_box;

pub fn main() {
    // 3 GiB in all, in blocks of a size that is not a power of two.
    for round in 0..2048u32 {
        let mut block: Vec<u32> = Vec::with_capacity(3 << 17);
        block.push(round);
        assert_eq!(black_box(&block)[0], round);
    }
}
