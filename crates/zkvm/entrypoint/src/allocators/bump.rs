use crate::syscalls::{sys_alloc_aligned, INPUT_FLOOR};
use core::alloc::{GlobalAlloc, Layout};
use core::cell::UnsafeCell;

/// Smallest size class, `2^MIN_CLASS_LOG` bytes: room for the free-list link.
const MIN_CLASS_LOG: u32 = 3;
/// Up to `2^FINE_CLASS_LOG` bytes the size classes are the powers of two. Above,
/// there are four to a doubling, so that a large block wastes little of the heap.
const FINE_CLASS_LOG: u32 = 16;
/// Largest recycled size class, `2^MAX_CLASS_LOG` bytes; bigger blocks bump.
const MAX_CLASS_LOG: u32 = 26;
/// The most a fresh class block is aligned to; a request asking for more bumps.
const MAX_CLASS_ALIGN: usize = 4096;
/// The number of power-of-two classes.
const COARSE_CLASSES: usize = (FINE_CLASS_LOG - MIN_CLASS_LOG + 1) as usize;
const CLASSES: usize = COARSE_CLASSES + 4 * (MAX_CLASS_LOG - FINE_CLASS_LOG) as usize;

/// A heap allocator that bumps from left to right and recycles freed blocks.
///
/// Every block of at most `2^MAX_CLASS_LOG` bytes is rounded up to the size of
/// its class, and a freed block goes on its class's free list for the next
/// allocation of that class to take.  A zkVM shard pays for every
/// distinct memory word it touches: a word costs a local memory event and two
/// global interactions in each shard that touches it, and one memory
/// initialize and finalize event over the whole execution.  A pure bump
/// allocator hands every allocation fresh words, so the short-lived buffers a
/// program allocates and frees over and over keep touching new memory; reusing
/// them keeps the working set, and with it those events, small.  Large buffers
/// matter most: one that is allocated and freed for every block of a batch
/// touches as many new words each time as it holds.
///
/// The words that rounding adds to a block cost nothing unless the program
/// writes them, but they take heap addresses: at most a fifth of a block above
/// `2^FINE_CLASS_LOG` bytes.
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

/// The power-of-two class of `layout`, if it has one.
fn class_of(layout: Layout) -> Option<u32> {
    if layout.align() > MAX_CLASS_ALIGN {
        return None;
    }
    let need = layout.size().max(layout.align()).max(1 << MIN_CLASS_LOG);
    let log = usize::BITS - (need - 1).leading_zeros();
    (log <= FINE_CLASS_LOG).then_some(log)
}

/// The class of a `layout` that [`class_of`] has none for, if it is recycled: the
/// index of its free list and the size of its blocks.
fn large_class_of(layout: Layout) -> Option<(usize, usize)> {
    let need = layout.size();
    if layout.align() > MAX_CLASS_ALIGN || need > 1 << MAX_CLASS_LOG {
        return None;
    }
    // `2^log < need <= 2^(log + 1)`, and `need` rounds up to 5, 6, 7 or 8
    // quarters of `2^log`.
    let log = usize::BITS - 1 - (need - 1).leading_zeros();
    let quarters = ((need - 1) >> (log - 2)) + 1;
    let index = COARSE_CLASSES + 4 * (log - FINE_CLASS_LOG) as usize + (quarters - 5);
    Some((index, quarters << (log - 2)))
}

impl SimpleAlloc {
    /// A block of `size` bytes from free list `class`, or else a fresh one.
    #[inline(always)]
    unsafe fn take(&self, class: usize, size: usize) -> *mut u8 {
        let head = &mut (*self.free.get())[class];
        if *head != 0 {
            let block = *head as *mut usize;
            *head = *block;
            return block as *mut u8;
        }
        sys_alloc_aligned(size, size.min(MAX_CLASS_ALIGN))
    }

    #[inline(always)]
    unsafe fn put(&self, class: usize, ptr: *mut u8) {
        let head = &mut (*self.free.get())[class];
        *(ptr as *mut usize) = *head;
        *head = ptr as usize;
    }

    /// `alloc` without a power-of-two class.  Not in line, and `dealloc_large`
    /// neither: a program makes many more small blocks, which would otherwise pay
    /// for the registers this path needs.
    #[cold]
    #[inline(never)]
    unsafe fn alloc_large(&self, layout: Layout) -> *mut u8 {
        match large_class_of(layout) {
            Some((class, size)) => self.take(class, size),
            None => sys_alloc_aligned(layout.size(), layout.align()),
        }
    }

    #[cold]
    #[inline(never)]
    unsafe fn dealloc_large(&self, ptr: *mut u8, layout: Layout) {
        if let Some((class, _)) = large_class_of(layout) {
            self.put(class, ptr);
        }
    }
}

unsafe impl GlobalAlloc for SimpleAlloc {
    unsafe fn alloc(&self, layout: Layout) -> *mut u8 {
        match class_of(layout) {
            Some(log) => self.take((log - MIN_CLASS_LOG) as usize, 1 << log),
            None => self.alloc_large(layout),
        }
    }

    unsafe fn dealloc(&self, ptr: *mut u8, layout: Layout) {
        if ptr as usize >= INPUT_FLOOR {
            return;
        }
        match class_of(layout) {
            Some(log) => self.put((log - MIN_CLASS_LOG) as usize, ptr),
            None => self.dealloc_large(ptr, layout),
        }
    }
}

#[cfg(all(feature = "bump", not(feature = "embedded")))]
#[global_allocator]
static HEAP: SimpleAlloc = SimpleAlloc { free: UnsafeCell::new([0; CLASSES]) };
