use crate::syscalls::{sys_alloc_aligned, INPUT_FLOOR};
use core::alloc::{GlobalAlloc, Layout};
use core::cell::UnsafeCell;

/// Smallest size class, `2^MIN_CLASS_LOG` bytes: room for the free-list link.
const MIN_CLASS_LOG: u32 = 3;
/// Largest recycled size class, `2^MAX_CLASS_LOG` bytes; bigger blocks bump. The
/// larger it is, the more heap addresses rounding to a power of two can take.
const MAX_CLASS_LOG: u32 = 21;
/// The most a fresh class block is aligned to; a request asking for more bumps.
const MAX_CLASS_ALIGN: usize = 4096;
const CLASSES: usize = (MAX_CLASS_LOG - MIN_CLASS_LOG + 1) as usize;

/// A heap allocator that bumps from left to right and recycles freed
/// blocks.
///
/// Every block of at most `2^MAX_CLASS_LOG` bytes is rounded up to a power of
/// two (its class), and a freed block goes on its class's free list for the
/// next allocation of that class to take.  A zkVM shard pays for every
/// distinct memory word it touches: a word costs a local memory event and two
/// global interactions in each shard that touches it, and one memory
/// initialize and finalize event over the whole execution.  A pure bump
/// allocator hands every allocation fresh words, so the short-lived buffers a
/// program allocates and frees over and over keep touching new memory; reusing
/// them keeps the working set, and with it those events, small.
///
/// A recycled block keeps its old contents, as `GlobalAlloc::alloc` allows;
/// `alloc_zeroed` zeroes.  Input is read into the input region, above the heap,
/// and a free of a pointer there is ignored.
///
/// A fresh class block is aligned to its class size, capped at
/// `MAX_CLASS_ALIGN`, so any block of a class satisfies every alignment up to
/// that cap that a request of the class can ask for.  The guest is
/// single-threaded, so the free lists need no synchronisation.
struct SimpleAlloc {
    free: UnsafeCell<[usize; CLASSES]>,
}

unsafe impl Sync for SimpleAlloc {}

/// The size class of `layout`, if it is recycled.
fn class_of(layout: Layout) -> Option<u32> {
    if layout.align() > MAX_CLASS_ALIGN {
        return None;
    }
    let need = layout.size().max(layout.align()).max(1 << MIN_CLASS_LOG);
    let log = usize::BITS - (need - 1).leading_zeros();
    (log <= MAX_CLASS_LOG).then_some(log)
}

unsafe impl GlobalAlloc for SimpleAlloc {
    unsafe fn alloc(&self, layout: Layout) -> *mut u8 {
        let Some(log) = class_of(layout) else {
            return sys_alloc_aligned(layout.size(), layout.align());
        };
        let head = &mut (*self.free.get())[(log - MIN_CLASS_LOG) as usize];
        if *head != 0 {
            let block = *head as *mut usize;
            *head = *block;
            return block as *mut u8;
        }
        let size = 1usize << log;
        sys_alloc_aligned(size, size.min(MAX_CLASS_ALIGN))
    }

    unsafe fn dealloc(&self, ptr: *mut u8, layout: Layout) {
        if ptr as usize >= INPUT_FLOOR {
            return;
        }
        if let Some(log) = class_of(layout) {
            let head = &mut (*self.free.get())[(log - MIN_CLASS_LOG) as usize];
            *(ptr as *mut usize) = *head;
            *head = ptr as usize;
        }
    }
}

#[cfg(all(feature = "bump", not(feature = "embedded")))]
#[global_allocator]
static HEAP: SimpleAlloc = SimpleAlloc { free: UnsafeCell::new([0; CLASSES]) };
