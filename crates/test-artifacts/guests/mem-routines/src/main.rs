//! Calls the guest's `memcpy` and `memset` with every length from 0 to 600 and every
//! alignment of the pointers, and compares the destination, with the eight bytes on either
//! side of the range, against what a byte loop leaves there. `memcpy` also copies each range
//! onto itself, which the compiler may ask for. Both run as in an unconstrained block too,
//! where they make no syscall.
//!
//! Calls its `memcmp` and `bcmp` with the same lengths and alignments, on equal ranges and
//! on ranges that first differ at the start, in the middle and at the end, and compares the
//! sign of the result with that of the first differing bytes.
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
    fn memcmp(a: *const u8, b: *const u8, n: usize) -> i32;
    fn bcmp(a: *const u8, b: *const u8, n: usize) -> i32;

    static mut ZKM_UNCONSTRAINED: u32;
}

type Memcpy = unsafe extern "C" fn(*mut u8, *const u8, usize) -> *mut u8;
type Memset = unsafe extern "C" fn(*mut u8, i32, usize) -> *mut u8;
type Memcmp = unsafe extern "C" fn(*const u8, *const u8, usize) -> i32;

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
    for unconstrained in [0, 1] {
        unsafe { (&raw mut ZKM_UNCONSTRAINED).write_volatile(unconstrained) };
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
                reset(&mut dst, end);
                let start = dst.0.as_mut_ptr().wrapping_add(at);
                let out = unsafe { copy(black_box(start), black_box(start), black_box(len)) };
                assert!(out == start, "memcpy onto itself returns dst");
                for (i, &byte) in dst.0[..end].iter().enumerate() {
                    assert!(byte == before(i), "memcpy onto itself len {len} at {to} byte {i}");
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
    }
    unsafe { (&raw mut ZKM_UNCONSTRAINED).write_volatile(0) };
    for (i, &byte) in src.0.iter().enumerate() {
        assert!(byte == source(i), "memcpy leaves src as it was");
    }

    compare("memcmp", black_box(memcmp), &mut dst, &mut src);
    compare("bcmp", black_box(bcmp), &mut dst, &mut src);
}

/// Puts the same `len` bytes in `left` and `right` at every pair of alignments. Every byte
/// outside the two ranges differs, so a comparison that reads past either is caught.
fn compare(name: &str, cmp: Memcmp, left: &mut Buffer, right: &mut Buffer) {
    for len in 0..=MAX_LEN {
        for a in 0..4 {
            for b in 0..4 {
                let (at, bt) = (GUARD + a, GUARD + b);
                left.0.fill(0x00);
                right.0.fill(0xff);
                for i in 0..len {
                    left.0[at + i] = source(i);
                    right.0[bt + i] = source(i);
                }

                let call = |left: &Buffer, right: &Buffer| unsafe {
                    cmp(
                        black_box(left.0.as_ptr().add(at)),
                        black_box(right.0.as_ptr().add(bt)),
                        black_box(len),
                    )
                };
                assert!(call(left, right) == 0, "{name} len {len} a {a} b {b} equal");
                if len == 0 {
                    continue;
                }

                let last = bt + len - 1;
                for first in [bt, bt + len / 2, last] {
                    for step in [1, u8::MAX] {
                        let (was, end) = (right.0[first], right.0[last]);
                        let byte = was.wrapping_add(step);
                        right.0[first] = byte;

                        // A later difference of the other sign must not decide.
                        if first != last {
                            right.0[last] = if was < byte { 0x00 } else { 0xff };
                        }

                        let got = call(left, right);
                        assert!(
                            got != 0 && (got < 0) == (was < byte),
                            "{name} len {len} a {a} b {b} first {}",
                            first - bt
                        );
                        right.0[first] = was;
                        right.0[last] = end;
                    }
                }
            }
        }
    }
}
