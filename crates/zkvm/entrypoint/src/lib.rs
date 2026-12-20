//! Ported from Entrypoint for Ziren zkVM.
#![feature(asm_experimental_arch)]
#[cfg(all(target_os = "zkvm", feature = "embedded"))]
pub use syscalls::MAX_MEMORY;

pub mod syscalls;
pub mod io {
    pub use zkm_lib::io::*;
}
pub mod lib {
    pub use zkm_lib::*;
}

#[cfg(target_os = "zkvm")]
use syscalls::{syscall_hint_len, syscall_hint_read};

extern crate alloc;

#[cfg(target_os = "zkvm")]
pub mod allocators;

/// The next free address of the input region, `[INPUT_FLOOR, STACK_FLOOR)`.
#[cfg(target_os = "zkvm")]
static mut INPUT_PTR: usize = syscalls::INPUT_FLOOR;

/// The longest input `read_vec_raw` accepts: the input region's size. The host
/// chooses each input's length, and the guest copies that many bytes.
#[cfg(target_os = "zkvm")]
pub const MAX_INPUT_LEN: usize = syscalls::INPUT_REGION_SIZE;

#[repr(C)]
pub struct ReadVecResult {
    pub ptr: *mut u8,
    pub len: usize,
    pub capacity: usize,
}

/// Read a buffer from the input stream.
///
/// The buffer is read into the input region, the one place a proof allows a
/// nonzero first value, after the inputs read before it. The region is never
/// freed: both allocators ignore a free of a pointer into it.
///
/// If the input stream is exhausted, the failed flag is returned as true. In this case, the other outputs from the function are likely incorrect, which is fine as `zkm-lib` always panics in the case that the input stream is exhausted.
///
/// The `unsafe` accesses are sound because the VM is single threaded.
#[no_mangle]
pub extern "C" fn read_vec_raw() -> ReadVecResult {
    #[cfg(not(target_os = "zkvm"))]
    unreachable!("read_vec_raw should only be called on the zkvm target.");

    #[cfg(target_os = "zkvm")]
    {
        let len = syscall_hint_len();

        if len == usize::MAX {
            return ReadVecResult { ptr: std::ptr::null_mut(), len: 0, capacity: 0 };
        }
        if len > MAX_INPUT_LEN {
            panic!("input of {len} bytes is over the {MAX_INPUT_LEN}-byte limit");
        }

        let capacity = len.next_multiple_of(4);
        let ptr = unsafe { INPUT_PTR };
        if capacity > syscalls::STACK_FLOOR - ptr {
            panic!("Input region overflowed.")
        }
        unsafe { INPUT_PTR = ptr + capacity };

        syscall_hint_read(ptr as *mut u8, len);

        ReadVecResult { ptr: ptr as *mut u8, len, capacity }
    }
}

#[cfg(all(target_os = "zkvm", not(any(feature = "bump", feature = "embedded"))))]
compile_error!("There is no allocator selected. Please enable the `bump` or `embedded` feature.");

#[macro_export]
macro_rules! entrypoint {
    ($path:path) => {
        const ZKVM_ENTRY: fn() = $path;

        mod zkvm_generated_main {

            #[no_mangle]
            fn start() {
                super::ZKVM_ENTRY()
            }
        }
    };
}

#[cfg(all(target_os = "zkvm", feature = "libm"))]
mod libm;

/// The number of 32 bit words that the public values digest is composed of.
pub const PV_DIGEST_NUM_WORDS: usize = 8;
pub const POSEIDON_NUM_WORDS: usize = 8;

#[cfg(target_os = "zkvm")]
mod zkvm {
    use crate::syscalls::syscall_halt;

    use cfg_if::cfg_if;
    use getrandom::{register_custom_getrandom, Error};

    cfg_if! {
        if #[cfg(feature = "verify")] {
            use p3_koala_bear::KoalaBear;
            use p3_field::PrimeCharacteristicRing;

            pub static mut DEFERRED_PROOFS_DIGEST: Option<[KoalaBear; 8]> = None;
        }
    }

    // In `blake3-public-values` mode, the public values are hashed with BLAKE3 instead of SHA256
    cfg_if! {
        if #[cfg(feature = "blake3-public-values")] {
            pub static mut PUBLIC_VALUES_HASHER: Option<blake3::Hasher> = None;
        } else {
            use sha2::{Digest, Sha256};

            pub static mut PUBLIC_VALUES_HASHER: Option<Sha256> = None;
        }
    }

    #[no_mangle]
    fn _main() {
        #[cfg(all(target_os = "zkvm", feature = "embedded"))]
        crate::allocators::init();

        unsafe {
            cfg_if! {
                if #[cfg(feature = "blake3-public-values")] {
                    PUBLIC_VALUES_HASHER = Some(blake3::Hasher::new());
                } else {
                    PUBLIC_VALUES_HASHER = Some(Sha256::new());
                }
            }
            #[cfg(feature = "verify")]
            {
                DEFERRED_PROOFS_DIGEST = Some([KoalaBear::ZERO; 8]);
            }
            extern "C" {
                fn start();
            }
            start()
        }

        syscall_halt(0);
    }

    core::arch::global_asm!(include_str!("memset.s"));
    core::arch::global_asm!(include_str!("memcpy.s"));
    core::arch::global_asm!(include_str!("memcmp.s"));

    core::arch::global_asm!(
        r#"
    .section .text.main;
    .globl main;
    main:
        li  $sp, 0x7f000000
        jal _main;
    "#
    );
    fn zkvm_getrandom(s: &mut [u8]) -> Result<(), Error> {
        unsafe {
            crate::syscalls::sys_rand(s.as_mut_ptr(), s.len());
        }

        Ok(())
    }

    register_custom_getrandom!(zkvm_getrandom);
}
