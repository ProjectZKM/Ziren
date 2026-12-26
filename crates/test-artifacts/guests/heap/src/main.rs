//! Checks the guest's heap at the edges of its size classes: every block is aligned, no two
//! live blocks overlap, and a freed block of at most 64 MiB is handed out again. Then it
//! allocates and frees more than the heap holds, which only recycling allows.
//!
//! Only the first and the last word of a block are written: the executor and the proof pay
//! for every word a program touches.
#![no_std]
#![no_main]
zkm_zkvm::entrypoint!(main);

extern crate alloc;

use alloc::{
    alloc::{alloc, dealloc},
    vec::Vec,
};
use core::{alloc::Layout, hint::black_box};

const LARGEST: usize = 64 << 20;

struct Block {
    at: usize,
    layout: Layout,
    mark: u32,
}

impl Block {
    fn new(size: usize, align: usize, mark: u32) -> Self {
        let layout = Layout::from_size_align(size, align).unwrap();
        let at = unsafe { alloc(black_box(layout)) } as usize;
        assert!(at != 0 && at % align == 0, "{size} bytes at {at:#x}, aligned to {align}");
        let block = Self { at, layout, mark };
        for word in block.ends() {
            unsafe { word.write_unaligned(mark) };
        }
        block
    }

    /// The first and the last word, which are apart: no block is below eight bytes.
    fn ends(&self) -> [*mut u32; 2] {
        [self.at as *mut u32, (self.at + self.layout.size() - 4) as *mut u32]
    }

    /// Checks that no other block was written over this one, and frees it.
    fn free(self) {
        for word in self.ends() {
            let mark = unsafe { word.read_unaligned() };
            assert!(mark == self.mark, "a block of {} bytes changed", self.layout.size());
        }
        unsafe { dealloc(self.at as *mut u8, self.layout) };
    }
}

pub fn main() {
    // One byte below, at and one byte above every quarter between two powers of two: the
    // edges of all classes, whatever their number.
    let mut sizes = Vec::new();
    for log in 3..=26 {
        for quarters in 4..8 {
            let edge = (quarters << log) >> 2;
            sizes.extend([edge - 1, edge, edge + 1].map(|size: usize| size.clamp(8, LARGEST)));
        }
    }

    for (i, &size) in sizes.iter().enumerate() {
        let align = 1 << (i % 13);
        let mark = 0x1000_0000 + i as u32 * 4;
        let first = Block::new(size, align, mark);
        let second = Block::new(size, align, mark + 1);
        let (low, high) = (first.at.min(second.at), first.at.max(second.at));
        assert!(low + size <= high, "two blocks of {size} bytes overlap");
        let was = [first.at, second.at];
        first.free();
        second.free();

        let first = Block::new(size, align, mark + 2);
        let second = Block::new(size, align, mark + 3);
        assert!(
            first.at != second.at && was.contains(&first.at) && was.contains(&second.at),
            "two freed blocks of {size} bytes are taken again"
        );
        first.free();
        second.free();
    }

    // Blocks of neighbouring sizes, all live at once: a recycled one is large enough.
    let small: Vec<usize> = sizes.iter().copied().filter(|&size| size <= 1 << 20).collect();
    let blocks: Vec<Block> =
        small.iter().enumerate().map(|(i, &size)| Block::new(size, 4, i as u32)).collect();
    let mut ranges: Vec<_> = blocks.iter().map(|b| (b.at, b.at + b.layout.size())).collect();
    ranges.sort_unstable();
    assert!(ranges.windows(2).all(|w| w[0].1 <= w[1].0), "live blocks overlap");
    blocks.into_iter().for_each(Block::free);

    // 3 GiB in all, more than the guest can address.
    for round in 0..64 {
        Block::new(48 << 20, 8, round).free();
    }
}
