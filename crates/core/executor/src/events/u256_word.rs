use serde::{Deserialize, Serialize};

use super::MemoryWriteRecord;
use crate::syscalls::SyscallCode;

/// The 256-bit word operations (`U256_*` syscalls).
///
/// They are proved in the shard of the `syscall` instruction, by the chip of
/// [`U256WordOp::chip`].
#[derive(Debug, Copy, Clone, PartialEq, Eq, Hash, Serialize, Deserialize, Default)]
#[repr(u8)]
pub enum U256WordOp {
    #[default]
    Copy = 0,
    Swap = 1,
    Set = 2,
    RevCopy = 3,
    Add = 4,
    Sub = 5,
    And = 6,
    Or = 7,
    Xor = 8,
    Not = 9,
    Lt = 10,
    Gt = 11,
    Slt = 12,
    Sgt = 13,
    Eq = 14,
    IsZero = 15,
    Shl = 16,
    Shr = 17,
    Sar = 18,
}

/// The chip that proves a [`U256WordOp`].
#[derive(Debug, Copy, Clone, PartialEq, Eq, Hash)]
pub enum U256WordChipKind {
    Copy,
    Swap,
    RevCopy,
    Set,
    AddSub,
    Bitwise,
    Compare,
    Shl,
    Shr,
}

impl U256WordOp {
    /// All operations, in syscall-id order.
    pub const ALL: [U256WordOp; 19] = [
        U256WordOp::Copy,
        U256WordOp::Swap,
        U256WordOp::Set,
        U256WordOp::RevCopy,
        U256WordOp::Add,
        U256WordOp::Sub,
        U256WordOp::And,
        U256WordOp::Or,
        U256WordOp::Xor,
        U256WordOp::Not,
        U256WordOp::Lt,
        U256WordOp::Gt,
        U256WordOp::Slt,
        U256WordOp::Sgt,
        U256WordOp::Eq,
        U256WordOp::IsZero,
        U256WordOp::Shl,
        U256WordOp::Shr,
        U256WordOp::Sar,
    ];

    /// The operation of a syscall, if it is one of the `U256_*` calls.
    #[must_use]
    pub fn from_code(code: SyscallCode) -> Option<Self> {
        use SyscallCode as C;
        Some(match code {
            C::U256_COPY => Self::Copy,
            C::U256_SWAP => Self::Swap,
            C::U256_SET => Self::Set,
            C::U256_REVCOPY => Self::RevCopy,
            C::U256_ADD => Self::Add,
            C::U256_SUB => Self::Sub,
            C::U256_AND => Self::And,
            C::U256_OR => Self::Or,
            C::U256_XOR => Self::Xor,
            C::U256_NOT => Self::Not,
            C::U256_LT => Self::Lt,
            C::U256_GT => Self::Gt,
            C::U256_SLT => Self::Slt,
            C::U256_SGT => Self::Sgt,
            C::U256_EQ => Self::Eq,
            C::U256_ISZERO => Self::IsZero,
            C::U256_SHL => Self::Shl,
            C::U256_SHR => Self::Shr,
            C::U256_SAR => Self::Sar,
            _ => return None,
        })
    }

    /// The syscall of the operation.
    #[must_use]
    pub fn code(self) -> SyscallCode {
        use SyscallCode as C;
        match self {
            Self::Copy => C::U256_COPY,
            Self::Swap => C::U256_SWAP,
            Self::Set => C::U256_SET,
            Self::RevCopy => C::U256_REVCOPY,
            Self::Add => C::U256_ADD,
            Self::Sub => C::U256_SUB,
            Self::And => C::U256_AND,
            Self::Or => C::U256_OR,
            Self::Xor => C::U256_XOR,
            Self::Not => C::U256_NOT,
            Self::Lt => C::U256_LT,
            Self::Gt => C::U256_GT,
            Self::Slt => C::U256_SLT,
            Self::Sgt => C::U256_SGT,
            Self::Eq => C::U256_EQ,
            Self::IsZero => C::U256_ISZERO,
            Self::Shl => C::U256_SHL,
            Self::Shr => C::U256_SHR,
            Self::Sar => C::U256_SAR,
        }
    }

    /// The chip that proves the operation.
    #[must_use]
    pub fn chip(self) -> U256WordChipKind {
        match self {
            Self::Copy => U256WordChipKind::Copy,
            Self::Swap => U256WordChipKind::Swap,
            Self::RevCopy => U256WordChipKind::RevCopy,
            Self::Set => U256WordChipKind::Set,
            Self::Add | Self::Sub => U256WordChipKind::AddSub,
            Self::And | Self::Or | Self::Xor | Self::Not => U256WordChipKind::Bitwise,
            Self::Lt | Self::Gt | Self::Slt | Self::Sgt | Self::Eq | Self::IsZero => {
                U256WordChipKind::Compare
            }
            Self::Shl => U256WordChipKind::Shl,
            Self::Shr | Self::Sar => U256WordChipKind::Shr,
        }
    }

    /// Whether the operation reads the slot at `y` (the second argument).
    #[must_use]
    pub fn reads_y(self) -> bool {
        !matches!(self, Self::Set | Self::Not | Self::IsZero)
    }

    /// Whether the operation reads the previous value of the slot at `x`.
    #[must_use]
    pub fn reads_x(self) -> bool {
        !matches!(self, Self::Copy | Self::Set | Self::RevCopy)
    }
}

/// One `U256_*` call.
///
/// Every word of `x` is written and every word of `y` that the operation reads
/// is accessed once, all at `clk`.  A read of `y` is recorded as a write of its
/// own value; only `U256_SWAP` changes `y`.
#[derive(Debug, Clone, Copy, Default, Serialize, Deserialize)]
#[repr(C)]
pub struct U256WordEvent {
    /// The shard of the call.
    pub shard: u32,
    /// The clock cycle of the call.
    pub clk: u32,
    /// The operation.
    pub op: U256WordOp,
    /// The first argument, the address of the slot `x`.
    pub x_ptr: u32,
    /// The second argument: the address of the slot `y`, or the value of `U256_SET`.
    pub arg2: u32,
    /// The accesses of the eight words of `x`.
    pub x_records: [MemoryWriteRecord; 8],
    /// The accesses of the eight words of `y` (default when the operation does not read `y`).
    pub y_records: [MemoryWriteRecord; 8],
}

/// The value of `op(y, x)` on 256-bit words as eight little-endian limbs.
#[must_use]
pub fn u256_word_result(op: U256WordOp, x: &[u32; 8], y: &[u32; 8], arg2: u32) -> [u32; 8] {
    let flag = |b: bool| {
        let mut r = [0u32; 8];
        r[0] = u32::from(b);
        r
    };
    match op {
        U256WordOp::Copy | U256WordOp::Swap => *y,
        U256WordOp::Set => {
            let mut r = [0u32; 8];
            r[0] = arg2;
            r
        }
        U256WordOp::RevCopy => core::array::from_fn(|i| y[7 - i].swap_bytes()),
        U256WordOp::Add => add(y, x),
        U256WordOp::Sub => sub(y, x),
        U256WordOp::And => core::array::from_fn(|i| y[i] & x[i]),
        U256WordOp::Or => core::array::from_fn(|i| y[i] | x[i]),
        U256WordOp::Xor => core::array::from_fn(|i| y[i] ^ x[i]),
        U256WordOp::Not => core::array::from_fn(|i| !x[i]),
        U256WordOp::Lt => flag(lt(y, x)),
        U256WordOp::Gt => flag(lt(x, y)),
        U256WordOp::Slt => flag(slt(y, x)),
        U256WordOp::Sgt => flag(slt(x, y)),
        U256WordOp::Eq => flag(x == y),
        U256WordOp::IsZero => flag(x.iter().all(|w| *w == 0)),
        U256WordOp::Shl => shift(x, y, false, false),
        U256WordOp::Shr => shift(x, y, true, false),
        U256WordOp::Sar => shift(x, y, true, true),
    }
}

/// `x` shifted by the amount `y` (left, or right with zero or sign fill); an amount of 256 or
/// more shifts every bit out.
fn shift(x: &[u32; 8], y: &[u32; 8], right: bool, signed: bool) -> [u32; 8] {
    let fill = if signed && x[7] >> 31 == 1 { u32::MAX } else { 0 };
    if y[1..].iter().any(|w| *w != 0) || y[0] >= 256 {
        return [fill; 8];
    }
    let (words, bits) = ((y[0] / 32) as usize, y[0] % 32);
    let get = |i: isize| {
        if (0..8).contains(&i) {
            x[i as usize]
        } else if i < 0 {
            0
        } else {
            fill
        }
    };
    core::array::from_fn(|i| {
        let i = i as isize;
        let w = words as isize;
        let (near, far) =
            if right { (get(i + w), get(i + w + 1)) } else { (get(i - w), get(i - w - 1)) };
        match (bits, right) {
            (0, _) => near,
            (b, true) => (near >> b) | (far << (32 - b)),
            (b, false) => (near << b) | (far >> (32 - b)),
        }
    })
}

fn add(a: &[u32; 8], b: &[u32; 8]) -> [u32; 8] {
    let mut r = [0u32; 8];
    let mut c = 0u64;
    for i in 0..8 {
        let s = u64::from(a[i]) + u64::from(b[i]) + c;
        r[i] = s as u32;
        c = s >> 32;
    }
    r
}

fn sub(a: &[u32; 8], b: &[u32; 8]) -> [u32; 8] {
    let mut r = [0u32; 8];
    let mut borrow = 0i64;
    for i in 0..8 {
        let d = i64::from(a[i]) - i64::from(b[i]) - borrow;
        r[i] = d as u32;
        borrow = i64::from(d < 0);
    }
    r
}

fn lt(a: &[u32; 8], b: &[u32; 8]) -> bool {
    for i in (0..8).rev() {
        if a[i] != b[i] {
            return a[i] < b[i];
        }
    }
    false
}

fn slt(a: &[u32; 8], b: &[u32; 8]) -> bool {
    let (na, nb) = (a[7] >> 31 == 1, b[7] >> 31 == 1);
    if na == nb {
        lt(a, b)
    } else {
        na
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use num::{BigUint, One, Zero};

    fn big(w: &[u32; 8]) -> BigUint {
        BigUint::from_slice(w)
    }

    fn word(b: &BigUint) -> [u32; 8] {
        let mut d = b.to_u32_digits();
        d.resize(8, 0);
        d[..8].try_into().unwrap()
    }

    fn signed(w: &[u32; 8]) -> num::BigInt {
        let v = num::BigInt::from(big(w));
        if w[7] >> 31 == 1 {
            v - (num::BigInt::one() << 256)
        } else {
            v
        }
    }

    #[test]
    fn word_results_match_big_integers() {
        let m = BigUint::one() << 256;
        let mut s = 0x9e37_79b9_7f4a_7c15u64;
        let mut next = || {
            s ^= s << 13;
            s ^= s >> 7;
            s ^= s << 17;
            s
        };
        let edges: [[u32; 8]; 4] =
            [[0; 8], [u32::MAX; 8], [0, 0, 0, 0, 0, 0, 0, 1 << 31], [1, 0, 0, 0, 0, 0, 0, 0]];
        for round in 0..4000 {
            let mut x: [u32; 8] = core::array::from_fn(|_| next() as u32);
            let mut y: [u32; 8] = core::array::from_fn(|_| next() as u32);
            if round < 16 {
                x = edges[round % 4];
                y = edges[round / 4];
            } else if round % 5 == 0 {
                y = x;
            } else if round % 7 == 0 {
                x[3..].fill(0);
            }
            let r = |op| u256_word_result(op, &x, &y, 0);
            assert_eq!(r(U256WordOp::Add), word(&((big(&y) + big(&x)) % &m)));
            assert_eq!(r(U256WordOp::Sub), word(&((big(&y) + &m - big(&x)) % &m)));
            assert_eq!(r(U256WordOp::Lt)[0] == 1, big(&y) < big(&x));
            assert_eq!(r(U256WordOp::Gt)[0] == 1, big(&y) > big(&x));
            assert_eq!(r(U256WordOp::Slt)[0] == 1, signed(&y) < signed(&x));
            assert_eq!(r(U256WordOp::Sgt)[0] == 1, signed(&y) > signed(&x));
            assert_eq!(r(U256WordOp::Eq)[0] == 1, big(&y) == big(&x));
            assert_eq!(r(U256WordOp::IsZero)[0] == 1, big(&x).is_zero());
            let amount = if round % 3 == 0 { (next() % 300) as u32 } else { y[0] };
            let mut sy = y;
            if round % 3 == 0 {
                sy = [amount, 0, 0, 0, 0, 0, 0, 0];
            }
            let sh = |op| u256_word_result(op, &x, &sy, 0);
            let small = sy[1..].iter().all(|w| *w == 0) && sy[0] < 256;
            let n = if small { sy[0] as usize } else { 256 };
            assert_eq!(sh(U256WordOp::Shl), word(&((big(&x) << n) % &m)));
            assert_eq!(sh(U256WordOp::Shr), word(&(big(&x) >> n)));
            let sar = signed(&x) >> n;
            let sar =
                if sar < num::BigInt::from(0) { sar + (num::BigInt::one() << 256) } else { sar };
            assert_eq!(sh(U256WordOp::Sar), word(&sar.to_biguint().unwrap()));
            let rev = r(U256WordOp::RevCopy);
            let y_bytes: Vec<u8> = y.iter().flat_map(|w| w.to_le_bytes()).collect();
            let rev_bytes: Vec<u8> = rev.iter().flat_map(|w| w.to_le_bytes()).collect();
            assert!(y_bytes.iter().rev().eq(rev_bytes.iter()));
        }
    }
}
