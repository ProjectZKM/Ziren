#![no_std]
#![no_main]
zkm_zkvm::entrypoint!(main);

use zkm_zkvm::lib::keccak256::keccak256;

pub fn main() {
    for i in 0..25u8 {
        let state = [i; 100];
        keccak256(&state);
    }
    let long = [2u8; 300];
    keccak256(&long);
}
