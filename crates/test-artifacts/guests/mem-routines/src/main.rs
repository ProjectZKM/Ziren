//! Calls the guest's `memcpy` and `memset` with every length from 0 to 600 and every
//! alignment of the pointers, and compares the destination, with the eight bytes on either
//! side of the range, against what a byte loop leaves there.
//!
//! The routines are called through pointers the compiler cannot see through: it knows that
//! both return their first argument, and would otherwise drop the check of the return value.
#![no_std]
#![no_main]
zkm_zkvm::entrypoint!(main);

use core::hint::black_box;

extern "C" {
    fn memcpy(dst: *mut u8, src: *const u8, n: usize) -> *mut u8;
    fn memset(dst: *mut u8, byte: i32, n: usize) -> *mut u8;
}

type Memcpy = unsafe extern "C" fn(*mut u8, *const u8, usize) -> *mut u8;
type Memset = unsafe extern "C" fn(*mut u8, i32, usize) -> *mut u8;

const MAX_LEN: usize = 600;
const GUARD: usize = 8;
const SIZE: usize = 4 + MAX_LEN + 2 * GUARD;

#[repr(align(4))]
struct Buffer([u8; SIZE]);

fn before(i: usize) -> u8 {
    (i * 7 + 3) as u8
}

fn source(i: usize) -> u8 {
    (i * 13 + 5) as u8
}

fn reset(dst: &mut Buffer, end: usize) {
    for (i, byte) in dst.0[..end].iter_mut().enumerate() {
        *byte = before(i);
    }
}

pub fn main() {
    let copy: Memcpy = black_box(memcpy);
    let set: Memset = black_box(memset);
    let mut dst = Buffer([0; SIZE]);
    let mut src = Buffer([0; SIZE]);
    for (i, byte) in src.0.iter_mut().enumerate() {
        *byte = source(i);
    }
    for len in 0..=MAX_LEN {
        for to in 0..4 {
            let at = GUARD + to;
            let end = at + len + GUARD;
            for from in 0..4 {
                reset(&mut dst, end);
                let start = dst.0.as_mut_ptr().wrapping_add(at);
                let out = unsafe {
                    copy(black_box(start), black_box(src.0.as_ptr().add(from)), black_box(len))
                };
                assert!(out == start, "memcpy returns dst");
                for (i, &byte) in dst.0[..end].iter().enumerate() {
                    let want =
                        if i >= at && i < at + len { source(i - at + from) } else { before(i) };
                    assert!(byte == want, "memcpy len {len} dst {to} src {from} byte {i}");
                }
            }
            for fill in [0i32, 0xa5, 0x1ff, -128] {
                reset(&mut dst, end);
                let start = dst.0.as_mut_ptr().wrapping_add(at);
                let out = unsafe { set(black_box(start), black_box(fill), black_box(len)) };
                assert!(out == start, "memset returns dst");
                for (i, &byte) in dst.0[..end].iter().enumerate() {
                    let want = if i >= at && i < at + len { fill as u8 } else { before(i) };
                    assert!(byte == want, "memset len {len} dst {to} byte {i}");
                }
            }
        }
    }
    for (i, &byte) in src.0.iter().enumerate() {
        assert!(byte == source(i), "memcpy leaves src as it was");
    }
}
