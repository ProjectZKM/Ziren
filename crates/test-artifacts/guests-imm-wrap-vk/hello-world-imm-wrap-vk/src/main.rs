//! The BLAKE3 hello-world fixture is shared by STARK and legacy wrap tests.

#![no_std]
#![no_main]
zkm_zkvm::entrypoint!(main);

pub fn main() {
    let a = "hello world";
    zkm_zkvm::io::commit(&a);
}
