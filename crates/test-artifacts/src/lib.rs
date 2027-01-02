#![warn(clippy::pedantic)]

use zkm_build::include_elf;

pub const SHA2_RUST_ELF: &[u8] = include_elf!("sha2-rust");
pub const FIBONACCI_ELF: &[u8] = include_elf!("fibonacci");
pub const HELLO_WORLD_ELF: &[u8] = include_elf!("hello-world");
pub const HELLO_WORLD_IMM_WRAP_VK_ELF: &[u8] = include_elf!("hello-world-imm-wrap-vk");

pub const POSEIDON2_PERMUTE_ELF: &[u8] = include_elf!("poseidon2-permute-test");

pub const SHA2_ELF: &[u8] = include_elf!("sha2-test");
pub const SHA_EXTEND_ELF: &[u8] = include_elf!("sha-extend-test");
pub const SHA_COMPRESS_ELF: &[u8] = include_elf!("sha-compress-test");

pub const SHA3_CHAIN_ELF: &[u8] = include_elf!("sha3-chain");
pub const KECCAK_SPONGE_ELF: &[u8] = include_elf!("keccak-sponge-test");

pub const KECCAK_WRITER_ELF: &[u8] = include_elf!("keccak-writer-test");
pub const PANIC_ELF: &[u8] = include_elf!("panic-test");

pub const ED25519_ELF: &[u8] = include_elf!("ed25519");

pub const CYCLE_TRACKER_ELF: &[u8] = include_elf!("cycle-tracker-test");

pub const ED_ADD_ELF: &[u8] = include_elf!("ed-add-test");

pub const ED_DECOMPRESS_ELF: &[u8] = include_elf!("ed-decompress-test");

pub const SECP256K1_ADD_ELF: &[u8] = include_elf!("secp256k1-add-test");

pub const SECP256K1_DECOMPRESS_ELF: &[u8] = include_elf!("secp256k1-decompress-test");

pub const SECP256K1_DOUBLE_ELF: &[u8] = include_elf!("secp256k1-double-test");

pub const SECP256R1_ADD_ELF: &[u8] = include_elf!("secp256r1-add-test");

pub const SECP256R1_DECOMPRESS_ELF: &[u8] = include_elf!("secp256r1-decompress-test");

pub const SECP256R1_DOUBLE_ELF: &[u8] = include_elf!("secp256r1-double-test");

pub const BN254_ADD_ELF: &[u8] = include_elf!("bn254-add-test");

pub const BN254_DOUBLE_ELF: &[u8] = include_elf!("bn254-double-test");

pub const BN254_MUL_ELF: &[u8] = include_elf!("bn254-mul-test");

pub const SECP256K1_MUL_ELF: &[u8] = include_elf!("secp256k1-mul-test");

pub const BLS12381_ADD_ELF: &[u8] = include_elf!("bls12381-add-test");

pub const BLS12381_DOUBLE_ELF: &[u8] = include_elf!("bls12381-double-test");

pub const BLS12381_MUL_ELF: &[u8] = include_elf!("bls12381-mul-test");

pub const UINT256_MUL_ELF: &[u8] = include_elf!("biguint-mul-test");

pub const BLS12381_DECOMPRESS_ELF: &[u8] = include_elf!("bls-decompress-test");

pub const VERIFY_PROOF_ELF: &[u8] = include_elf!("verify-proof");

pub const BLS12381_FP_ELF: &[u8] = include_elf!("bls12381-fp-test");

pub const BLS12381_FP2_MUL_ELF: &[u8] = include_elf!("bls12381-fp2-mul-test");

pub const BLS12381_FP2_ADDSUB_ELF: &[u8] = include_elf!("bls12381-fp2-addsub-test");

pub const BN254_FP_ELF: &[u8] = include_elf!("bn254-fp-test");

pub const BN254_FP2_ADDSUB_ELF: &[u8] = include_elf!("bn254-fp2-addsub-test");

pub const BN254_FP2_MUL_ELF: &[u8] = include_elf!("bn254-fp2-mul-test");

//pub const TENDERMINT_BENCHMARK_ELF: &[u8] = include_elf!("tendermint-benchmark-program");

pub const U256XU2048_MUL_ELF: &[u8] = include_elf!("u256x2048-mul");

pub const UNCONSTRAINED_ELF: &[u8] = include_elf!("unconstrained");

pub const MAX_MEMORY_ELF: &[u8] = include_elf!("max_memory");

pub const MEM_ROUTINES_ELF: &[u8] = include_elf!("mem-routines-test");

pub const HEAP_ELF: &[u8] = include_elf!("heap-test");

/// The address of the data segment of [`zero_tail_elf`].
pub const ZERO_TAIL_DATA: u32 = 0x1000_0000;
/// The word the file of [`zero_tail_elf`] holds at [`ZERO_TAIL_DATA`].
pub const ZERO_TAIL_FILE_WORD: u32 = 0x1234_5678;

/// A stripped MIPS executable with a text segment and a data segment of one file word
/// followed by `tail_words` words that the file does not back, `p_memsz > p_filesz`.
///
/// The program reads the tail's second word and its last one before any write, stores 7
/// to the second and reads it back, reads the file word, commits sixteen zero digest words
/// and halts. Its exit code, in `$a0`, is zero only if the tail read as zero, the store read
/// back and the file word is [`ZERO_TAIL_FILE_WORD`].
///
/// # Panics
///
/// Panics if `tail_words` is below 2 or the segment would pass `0x3000_0000`.
#[must_use]
#[allow(clippy::cast_possible_truncation)]
pub fn zero_tail_elf(tail_words: u32) -> Vec<u8> {
    const TEXT: u32 = 0x0040_0000;
    const EHDR: u32 = 52;
    const PHDR: u32 = 32;
    const PF_RX: u32 = 5;
    const PF_RW: u32 = 6;
    const ZERO: u32 = 0;
    const V0: u32 = 2;
    const A0: u32 = 4;
    const A1: u32 = 5;
    const S0: u32 = 16;
    const COMMIT: u32 = 0x10;
    const COMMIT_DEFERRED_PROOFS: u32 = 0x1a;
    const SYSCALL: u32 = 0x0000_000c;
    const T: [u32; 6] = [8, 9, 10, 11, 12, 13];
    assert!((2..1 << 27).contains(&tail_words));

    let i_type = |op: u32, rs: u32, rt: u32, imm: u32| op << 26 | rs << 21 | rt << 16 | imm;
    let or = |rd: u32, rs: u32, rt: u32| rs << 21 | rt << 16 | rd << 11 | 0x25;
    let (lui, addiu, ori, xori, lw, sw) = (0x0f, 0x09, 0x0d, 0x0e, 0x23, 0x2b);
    let last = ZERO_TAIL_DATA + 4 * tail_words;
    let mut text = vec![
        i_type(lui, ZERO, T[0], ZERO_TAIL_DATA >> 16),
        i_type(lw, T[0], T[1], 8),
        i_type(lui, ZERO, T[2], last >> 16),
        i_type(ori, T[2], T[2], last & 0xffff),
        i_type(lw, T[2], T[3], 0),
        or(A0, T[1], T[3]),
        i_type(addiu, ZERO, T[4], 7),
        i_type(sw, T[0], T[4], 8),
        i_type(lw, T[0], T[5], 8),
        i_type(xori, T[5], T[5], 7),
        or(A0, A0, T[5]),
        i_type(lw, T[0], T[5], 0),
        i_type(lui, ZERO, T[4], ZERO_TAIL_FILE_WORD >> 16),
        i_type(ori, T[4], T[4], ZERO_TAIL_FILE_WORD & 0xffff),
        T[5] << 21 | T[4] << 16 | T[5] << 11 | 0x26,
        or(A0, A0, T[5]),
        or(S0, A0, ZERO),
        i_type(addiu, ZERO, A1, 0),
    ];
    for code in [COMMIT, COMMIT_DEFERRED_PROOFS] {
        for index in 0..8 {
            text.extend([i_type(addiu, ZERO, V0, code), i_type(addiu, ZERO, A0, index), SYSCALL]);
        }
    }
    text.extend([or(A0, S0, ZERO), i_type(addiu, ZERO, V0, 0), SYSCALL]);
    let text_bytes = 4 * text.len() as u32;
    let text_off = EHDR + 2 * PHDR;

    let mut elf = vec![0x7f, b'E', b'L', b'F', 1, 1, 1];
    elf.resize(16, 0);
    for half in [2u16, 8] {
        elf.extend_from_slice(&half.to_le_bytes());
    }
    for word in [1, TEXT, EHDR, 0, 0] {
        elf.extend_from_slice(&word.to_le_bytes());
    }
    for half in [EHDR as u16, PHDR as u16, 2, 0, 0, 0] {
        elf.extend_from_slice(&half.to_le_bytes());
    }
    for (offset, vaddr, file_size, mem_size, flags) in [
        (text_off, TEXT, text_bytes, text_bytes, PF_RX),
        (text_off + text_bytes, ZERO_TAIL_DATA, 4, 4 + 4 * tail_words, PF_RW),
    ] {
        for word in [1, offset, vaddr, vaddr, file_size, mem_size, flags, 4] {
            elf.extend_from_slice(&word.to_le_bytes());
        }
    }
    for word in text.into_iter().chain([ZERO_TAIL_FILE_WORD]) {
        elf.extend_from_slice(&word.to_le_bytes());
    }
    elf
}
