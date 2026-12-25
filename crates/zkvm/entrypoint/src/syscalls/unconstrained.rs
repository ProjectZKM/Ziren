#[cfg(target_os = "zkvm")]
use core::arch::asm;

/// Nonzero while an unconstrained block runs. The guest's `memcpy` and `memset` read it: the
/// block may make no syscall but `WRITE`, so there they copy and fill without the 256-bit
/// word calls. It is set before the block is entered and cleared when the entry returns
/// `false`, which the run does after the block, its memory restored to the state at the
/// entry.
#[no_mangle]
pub static mut ZKM_UNCONSTRAINED: u32 = 0;

#[no_mangle]
pub fn syscall_enter_unconstrained() -> bool {
    #[allow(unused_mut)]
    let mut continue_unconstrained: u32;
    #[cfg(target_os = "zkvm")]
    unsafe {
        core::ptr::write_volatile(&raw mut ZKM_UNCONSTRAINED, 1);
        asm!(
            "syscall",
            in("$2") crate::syscalls::ENTER_UNCONSTRAINED,
            lateout("$2") continue_unconstrained,
        );
        if continue_unconstrained != 1 {
            core::ptr::write_volatile(&raw mut ZKM_UNCONSTRAINED, 0);
        }
    }

    #[cfg(not(target_os = "zkvm"))]
    {
        println!("Entering unconstrained execution block");
        continue_unconstrained = 1;
    }

    continue_unconstrained == 1
}

#[no_mangle]
pub fn syscall_exit_unconstrained() {
    #[cfg(target_os = "zkvm")]
    unsafe {
        asm!(
            "syscall",
            in("$2") crate::syscalls::EXIT_UNCONSTRAINED,
        );
        unreachable!()
    }

    #[cfg(not(target_os = "zkvm"))]
    println!("Exiting unconstrained execution block");
}
