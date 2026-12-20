cfg_if::cfg_if! {
    if #[cfg(target_os = "zkvm")] {
        use core::arch::asm;
        use crate::zkvm;
        use crate::{PV_DIGEST_NUM_WORDS, POSEIDON_NUM_WORDS};
    }
}

// `blake3::Hasher::finalize` is an inherent method; `Sha256`'s comes from this trait.
#[cfg(all(target_os = "zkvm", not(feature = "blake3-public-values")))]
use sha2::Digest;

cfg_if::cfg_if! {
    if #[cfg(all(target_os = "zkvm", feature = "verify"))] {
        use p3_field::PrimeField32;
        use p3_field::PrimeCharacteristicRing;
    }
}

/// Halts the program with the given exit code.
///
/// Before halting, the syscall will commit to the public values.
#[allow(unused_variables)]
pub extern "C" fn syscall_halt(exit_code: u8) -> ! {
    #[cfg(target_os = "zkvm")]
    unsafe {
        let hasher =
            core::mem::take(&mut *core::ptr::addr_of_mut!(zkvm::PUBLIC_VALUES_HASHER)).unwrap();
        cfg_if::cfg_if! {
            if #[cfg(feature = "blake3-public-values")] {
                let pv_digest_bytes: [u8; 32] = *hasher.finalize().as_bytes();
            } else {
                let pv_digest_bytes = hasher.finalize();
            }
        }

        for i in 0..PV_DIGEST_NUM_WORDS {
            let word = u32::from_le_bytes(pv_digest_bytes[i * 4..(i + 1) * 4].try_into().unwrap());
            asm!("syscall", in("$2") crate::syscalls::COMMIT, in("$4") i, in("$5") word);
        }

        cfg_if::cfg_if! {
            if #[cfg(feature = "verify")] {
                let deferred_proofs_digest = zkvm::DEFERRED_PROOFS_DIGEST.as_mut().unwrap();

                for i in 0..POSEIDON_NUM_WORDS {
                    let word = deferred_proofs_digest[i].as_canonical_u32();
                    asm!("syscall", in("$2") crate::syscalls::COMMIT_DEFERRED_PROOFS, in("$4") i, in("$5") word);
                }
            } else {
                for i in 0..POSEIDON_NUM_WORDS {
                    asm!("syscall", in("$2") crate::syscalls::COMMIT_DEFERRED_PROOFS, in("$4") i, in("$5") 0);
                }
            }
        }

        asm!(
            "syscall",
            in("$2") crate::syscalls::HALT,
            in("$4") exit_code
        );
        unreachable!()
    }

    #[cfg(not(target_os = "zkvm"))]
    unreachable!()
}
