// Copyright 2023 RISC Zero, Inc.
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at
//
//     http://www.apache.org/licenses/LICENSE-2.0
//
// Unless required by applicable law or agreed to in writing, software
// distributed under the License is distributed on an "AS IS" BASIS,
// WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
// See the License for the specific language governing permissions and
// limitations under the License.

// Memory addresses must be lower than KoalaBear prime.
pub const MAX_MEMORY: usize = 0x7f000000;

/// Size of the region below `MAX_MEMORY` that belongs to the stack: `main`
/// starts the stack at `MAX_MEMORY`, and it grows down. The heap and the
/// embedded allocator's input region stay below this region.
pub const STACK_RESERVE: usize = 0x0400_0000;

/// The lowest address of the stack's reserved region.
pub const STACK_FLOOR: usize = MAX_MEMORY - STACK_RESERVE;

/// Size of the guard band directly below the stack's region. A proof refuses
/// any run that touches it, so a stack that grows past `STACK_FLOOR` stops
/// there instead of running on into the input region and the heap.
pub const STACK_GUARD_SIZE: usize = 0x1_0000;

/// The lowest address of the guard band, `[STACK_GUARD_FLOOR, STACK_FLOOR)`.
pub const STACK_GUARD_FLOOR: usize = STACK_FLOOR - STACK_GUARD_SIZE;

/// Size of the region input is read into, just below the guard band. The proof
/// allows a nonzero first value only there, so every other word the program
/// touches, the heap's among them, starts at zero.
pub const INPUT_REGION_SIZE: usize = 0x1000_0000 - STACK_GUARD_SIZE;

/// The lowest address of the input region, and the ceiling of the heap.
pub const INPUT_FLOOR: usize = STACK_GUARD_FLOOR - INPUT_REGION_SIZE;

/// The live stack pointer, `$sp`.
#[cfg(not(feature = "embedded"))]
#[inline(always)]
fn stack_pointer() -> usize {
    #[cfg(target_os = "zkvm")]
    {
        let sp: usize;
        unsafe { core::arch::asm!("move {0}, $sp", out(reg) sp, options(nomem, nostack)) };
        sp
    }
    #[cfg(not(target_os = "zkvm"))]
    usize::MAX
}

/// Bump-allocates `bytes` bytes aligned to `align` above `_end`, below
/// `INPUT_FLOOR` and below the live stack pointer, so no allocation reaches
/// the input region or a stack frame.
///
/// # Safety
///
/// `align` must be a power of two, and calls must not run concurrently: the
/// heap cursor `HEAP_POS` is unsynchronized (the guest is single-threaded).
///
/// The function does not exist with the `embedded` allocator, whose heap is
/// the same range above `_end`: memory handed out here would lie inside that
/// heap, and both owners would write it. A guest that calls it under that
/// feature does not link. That includes calls from std, whose `System`
/// allocator is this function: std allocates its thread handles there, so
/// `std::thread::current()`, `std::thread::scope` and a blocking `recv()` of
/// `std::sync::mpsc` do not link either.
#[cfg(not(feature = "embedded"))]
#[allow(clippy::missing_safety_doc)]
#[no_mangle]
pub unsafe extern "C" fn sys_alloc_aligned(bytes: usize, align: usize) -> *mut u8 {
    extern "C" {
        static _end: u8;
    }

    static mut HEAP_POS: usize = 0;

    let mut heap_pos = unsafe { HEAP_POS };

    if heap_pos == 0 {
        heap_pos = unsafe { (&_end) as *const u8 as usize };
    }

    let offset = heap_pos & (align - 1);
    let start = if offset != 0 { heap_pos.checked_add(align - offset) } else { Some(heap_pos) };
    let end = start.and_then(|start| start.checked_add(bytes));
    let sp = stack_pointer();

    let (Some(start), Some(heap_pos)) = (start, end) else {
        panic!("Memory limit exceeded ({INPUT_FLOOR:#x})");
    };
    if heap_pos > INPUT_FLOOR || heap_pos > sp {
        panic!("Memory limit exceeded ({INPUT_FLOOR:#x})");
    }
    let ptr = start as *mut u8;

    unsafe { HEAP_POS = heap_pos };
    ptr
}
