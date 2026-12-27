use core::mem::MaybeUninit;

use crate::syscall_keccak_sponge;

/// The sponge rate of keccak-256: 136 bytes per block.
const RATE: usize = 136;
const RATE_WORDS: usize = RATE / 4;
/// Words the precompile reads per block: the rate and two zero words.
const STRIDE: usize = RATE_WORDS + 2;
/// Inputs of up to this many blocks are laid out on the stack.
const STACK_BLOCKS: usize = 4;

pub fn keccak256(data: &[u8]) -> [u8; 32] {
    if data.is_empty() {
        return [
            0xC5, 0xD2, 0x46, 0x01, 0x86, 0xF7, 0x23, 0x3C, 0x92, 0x7E, 0x7D, 0xB2, 0xDC, 0xC7,
            0x03, 0xC0, 0xE5, 0, 0xB6, 0x53, 0xCA, 0x82, 0x27, 0x3B, 0x7B, 0xFA, 0xD8, 0x04, 0x5D,
            0x85, 0xA4, 0x70,
        ];
    }

    let blocks = data.len() / RATE + 1;
    if blocks <= STACK_BLOCKS {
        let mut words = [MaybeUninit::<u32>::uninit(); STACK_BLOCKS * STRIDE];
        let words = &mut words[..blocks * STRIDE];
        fill_sponge_words(data, words);
        sponge(words.as_ptr().cast(), words.len())
    } else {
        let words = keccak_sponge_words(data);
        sponge(words.as_ptr(), words.len())
    }
}

/// Keccak-256 of an input that arrives in pieces.
///
/// Every piece is copied once, to its place in the sponge words the caller
/// provides.  A caller that assembles its input (a trie node from the
/// references of its children) would otherwise write it to a buffer that
/// [`keccak256`] then copies into the sponge layout.
///
/// ```ignore
/// let mut words = [MaybeUninit::<u32>::uninit(); Keccak256Writer::words_for(532)];
/// let mut writer = Keccak256Writer::new(&mut words);
/// writer.update(head);
/// writer.update(tail);
/// let digest = writer.finalize();
/// ```
pub struct Keccak256Writer<'a> {
    words: &'a mut [MaybeUninit<u32>],
    /// Byte offset in `words` of the next input byte.
    pos: usize,
    /// Input bytes the current block still takes.
    room: usize,
}

impl<'a> Keccak256Writer<'a> {
    /// Sponge words an input of up to `len` bytes needs.
    pub const fn words_for(len: usize) -> usize {
        (len / RATE + 1) * STRIDE
    }

    /// A writer over `words`, which takes `136 * (words.len() / 36) - 1`
    /// input bytes: the last block keeps one byte for the padding.
    ///
    /// # Panics
    /// Panics if `words` is shorter than one block of 36 words.
    #[inline]
    pub fn new(words: &'a mut [MaybeUninit<u32>]) -> Self {
        assert!(words.len() >= STRIDE, "keccak writer capacity");
        Self { words, pos: 0, room: RATE }
    }

    /// Opens the next block: the two zero words of the stride, then the rate.
    ///
    /// # Panics
    /// Panics if `words` has no room for another block.
    #[inline]
    fn next_block(&mut self) {
        let word = self.pos / 4;
        assert!(word + 2 + STRIDE <= self.words.len(), "keccak writer capacity");
        self.words[word].write(0);
        self.words[word + 1].write(0);
        self.pos += 8;
        self.room = RATE;
    }

    /// Appends `bytes` to the input.
    ///
    /// # Panics
    /// Panics if the input becomes longer than `words` takes. An input that fills the last
    /// block, one byte too long, is noticed by [`Self::finalize`] only.
    #[inline]
    pub fn update(&mut self, mut bytes: &[u8]) {
        while !bytes.is_empty() {
            if self.room == 0 {
                self.next_block();
            }
            let n = bytes.len().min(self.room);
            let (head, rest) = bytes.split_at(n);
            let base = self.words.as_mut_ptr().cast::<u8>();
            unsafe { core::ptr::copy_nonoverlapping(head.as_ptr(), base.add(self.pos), n) };
            self.pos += n;
            self.room -= n;
            bytes = rest;
        }
    }

    /// Pads the last block and returns how many sponge words the input fills.
    /// All of them are written: the input, the stride words of every block,
    /// and here the padding and the zeros after it.
    fn pad(&mut self) -> usize {
        if self.room == 0 {
            self.next_block();
        }
        let rate_end = self.pos + self.room;
        let base = self.words.as_mut_ptr().cast::<u8>();
        unsafe {
            base.add(self.pos).write(1);
            let mut at = self.pos + 1;
            while !at.is_multiple_of(4) {
                base.add(at).write(0);
                at += 1;
            }
            while at < rate_end + 8 {
                base.add(at).cast::<u32>().write(0);
                at += 4;
            }
            *base.add(rate_end - 1) |= 0x80;
        }
        (rate_end + 8) / 4
    }

    /// The digest of the input.
    ///
    /// # Panics
    /// Panics if the input leaves no room for the padding in `words`.
    #[inline]
    pub fn finalize(mut self) -> [u8; 32] {
        let len = self.pad();
        sponge(self.words.as_ptr().cast(), len)
    }
}

/// The keccak-256 digest of the `len` sponge words at `input`.  The
/// precompile reads only word 16 of the result buffer (the input length) and
/// writes words 0..16, so the rest starts uninitialized.
fn sponge(input: *const u32, len: usize) -> [u8; 32] {
    let mut general_result = MaybeUninit::<[u32; 17]>::uninit();
    let result = general_result.as_mut_ptr();
    unsafe {
        (*result)[16] = len as u32;
        syscall_keccak_sponge(input, result);
    }
    let state = unsafe { &*result };
    let mut keccak256_result = [0u8; 32];
    for (out, word) in keccak256_result.chunks_exact_mut(4).zip(&state[..8]) {
        out.copy_from_slice(&word.to_le_bytes());
    }
    keccak256_result
}

/// Precompile input for absorbing `data` into keccak-f[1600].
///
/// ```text
///   R = 136 bytes = 34 words   (rate)        S = 36 words   (state stride)
///   blocks = ⌊len/R⌋ + 1                     total  = blocks · S
///   block b  ->  words [b·S, b·S + 34)  then two zero words
/// ```
///
/// Padding is keccak's `10*1` over the last block: bit 0 of byte `len mod R`,
/// bit 7 of byte `R-1`.  Both land in word 33 when `len mod R ∈ [132, 136)`.
/// The uninitialized buffer is sound because all `total` words are written
/// (data, two stride words per block, and the last block's tail, padding and zeros).
pub fn keccak_sponge_words(data: &[u8]) -> Vec<u32> {
    let total = (data.len() / RATE + 1) * STRIDE;
    let mut out_vec: Vec<u32> = Vec::with_capacity(total);
    fill_sponge_words(data, &mut out_vec.spare_capacity_mut()[..total]);
    unsafe { out_vec.set_len(total) };
    out_vec
}

/// Writes the sponge layout of `data` into `words`, which must hold exactly
/// `(⌊len/R⌋ + 1) · S` words; every one of them is written.
///
/// Sponge words are little-endian, the guest's byte order, so the bytes of
/// `data` are the bytes of the words:
///
/// ```text
///   data word-aligned           ->  `fill_from_words`
///   full block, otherwise       ->  34 unaligned word loads
///   last block, ⌊rem/4⌋ words   ->  one `memcpy`
/// ```
fn fill_sponge_words(data: &[u8], words: &mut [MaybeUninit<u32>]) {
    assert!(words.len() == (data.len() / RATE + 1) * STRIDE);
    if cfg!(target_endian = "little") && (data.as_ptr() as usize).is_multiple_of(4) {
        unsafe { fill_from_words(data.as_ptr().cast(), data.len(), words.as_mut_ptr().cast()) };
        return;
    }
    let mut full = data.chunks_exact(RATE);
    let mut base = 0;
    for block in &mut full {
        let out = &mut words[base..base + STRIDE];
        for (w, chunk) in block.chunks_exact(4).enumerate() {
            out[w].write(u32::from_le_bytes([chunk[0], chunk[1], chunk[2], chunk[3]]));
        }
        out[RATE_WORDS].write(0);
        out[RATE_WORDS + 1].write(0);
        base += STRIDE;
    }

    let rem = full.remainder();
    let out = &mut words[base..base + STRIDE];
    let w = rem.len() / 4;
    if cfg!(target_endian = "little") {
        unsafe {
            core::ptr::copy_nonoverlapping(rem.as_ptr(), out.as_mut_ptr().cast::<u8>(), 4 * w);
        }
    } else {
        for (slot, chunk) in out.iter_mut().zip(rem.chunks_exact(4)) {
            slot.write(u32::from_le_bytes([chunk[0], chunk[1], chunk[2], chunk[3]]));
        }
    }
    let mut last = 0u32;
    for (k, &byte) in rem[4 * w..].iter().enumerate() {
        last |= (byte as u32) << (8 * k);
    }
    last |= 1u32 << (8 * (rem.len() % 4));
    if w == RATE_WORDS - 1 {
        last |= 0x80u32 << 24;
    }
    out[w].write(last);
    for slot in out[w + 1..].iter_mut() {
        slot.write(0);
    }
    if w < RATE_WORDS - 1 {
        out[RATE_WORDS - 1].write(0x80u32 << 24);
    }
}

/// [`fill_sponge_words`] for a word-aligned input of `len` bytes.
///
/// ```text
///   full block                  ->  4 copies of 8 words, 2 words, the 2 stride words
///   last block, w whole words   ->  ⌊w/8⌋ copies of 8 words and, for w ≥ 8, one that ends at
///                                   the last word and may overlap the one before
///   the last word, the padding  ->  the word with the bytes past the input cleared, zeros
/// ```
///
/// The last zeros, fewer than eight, are volatile writes: the compiler makes a call of `memset`
/// of a plain loop.
///
/// # Safety
/// `src` points at `len` readable bytes and `dst` at `(⌊len/136⌋ + 1) · 36` writable words.
unsafe fn fill_from_words(mut src: *const u32, len: usize, mut dst: *mut u32) {
    let mut left = len;
    while left >= RATE {
        copy_4x8(dst, src);
        dst.add(32).write(src.add(32).read());
        dst.add(33).write(src.add(33).read());
        dst.add(34).write(0);
        dst.add(35).write(0);
        src = src.add(RATE_WORDS);
        dst = dst.add(STRIDE);
        left -= RATE;
    }

    let w = left / 4;
    if w >= 8 {
        let mut i = 0;
        while i + 8 <= w {
            copy_8(dst.add(i), src.add(i));
            i += 8;
        }
        if i < w {
            copy_8(dst.add(w - 8), src.add(w - 8));
        }
    } else {
        let mut i = 0;
        while i < w {
            dst.add(i).write(src.add(i).read());
            i += 1;
        }
    }
    let mut last = 1u32 << (8 * (left % 4));
    let mut k = 0;
    while k < left % 4 {
        last |= (src.add(w).cast::<u8>().add(k).read() as u32) << (8 * k);
        k += 1;
    }
    dst.add(w).write(last);
    let mut i = w + 1;
    while i + 8 <= STRIDE {
        zero_8(dst.add(i));
        i += 8;
    }
    while i < STRIDE {
        dst.add(i).write_volatile(0);
        i += 1;
    }
    let end = dst.add(RATE_WORDS - 1);
    end.write(end.read() | 0x80 << 24);
}

/// Copies eight words.
///
/// # Safety
/// `src` points at eight readable words and `dst` at eight writable ones, apart from them.
#[inline(always)]
unsafe fn copy_8(dst: *mut u32, src: *const u32) {
    #[cfg(target_os = "zkvm")]
    core::arch::asm!(
        "syscall",
        inlateout("$2") U256_COPY => _,
        in("$4") dst,
        in("$5") src,
        options(nostack),
    );
    #[cfg(not(target_os = "zkvm"))]
    core::ptr::copy_nonoverlapping(src, dst, 8);
}

/// Copies 32 words; each call leaves its code in `$2` for the next.
///
/// # Safety
/// `src` points at 32 readable words and `dst` at 32 writable ones, apart from them.
#[inline(always)]
unsafe fn copy_4x8(dst: *mut u32, src: *const u32) {
    #[cfg(target_os = "zkvm")]
    core::arch::asm!(
        "syscall",
        "addiu $4, $4, 32",
        "addiu $5, $5, 32",
        "syscall",
        "addiu $4, $4, 32",
        "addiu $5, $5, 32",
        "syscall",
        "addiu $4, $4, 32",
        "addiu $5, $5, 32",
        "syscall",
        inlateout("$2") U256_COPY => _,
        inlateout("$4") dst => _,
        inlateout("$5") src => _,
        options(nostack),
    );
    #[cfg(not(target_os = "zkvm"))]
    core::ptr::copy_nonoverlapping(src, dst, 32);
}

/// Zeroes eight words.
///
/// # Safety
/// `dst` points at eight writable words.
#[inline(always)]
unsafe fn zero_8(dst: *mut u32) {
    #[cfg(target_os = "zkvm")]
    core::arch::asm!(
        "syscall",
        inlateout("$2") U256_SET => _,
        in("$4") dst,
        in("$5") 0,
        options(nostack),
    );
    #[cfg(not(target_os = "zkvm"))]
    core::ptr::write_bytes(dst, 0, 8);
}

/// The call that copies the 32 bytes at `$5` to `$4`.
#[cfg(target_os = "zkvm")]
const U256_COPY: u32 = 0x01_01_00_40;

/// The call that sets the 32 bytes at `$4` to the word in `$5`, zero extended.
#[cfg(target_os = "zkvm")]
const U256_SET: u32 = 0x01_01_00_42;

/// Keccak-256 of an input that differs from bytes already in memory in a few places.
///
/// The bytes go into the sponge layout once and the differing pieces are written over them,
/// so a caller that changes some bytes of a long value (a digest in a trie node) does not
/// build the new value first.
///
/// ```ignore
/// let mut words = [MaybeUninit::<u32>::uninit(); Keccak256Writer::words_for(532)];
/// let mut rehash = Keccak256Rehash::new(node, &mut words);
/// rehash.set(4, &digest);
/// let hash = rehash.finalize();
/// ```
pub struct Keccak256Rehash<'a> {
    words: &'a mut [MaybeUninit<u32>],
    len: usize,
}

impl<'a> Keccak256Rehash<'a> {
    /// The input `data`, laid out in `words`.
    ///
    /// # Panics
    /// Panics if `words` is shorter than [`Keccak256Writer::words_for`]`(data.len())`.
    #[inline]
    pub fn new(data: &[u8], words: &'a mut [MaybeUninit<u32>]) -> Self {
        let words = &mut words[..Keccak256Writer::words_for(data.len())];
        fill_sponge_words(data, words);
        Self { words, len: data.len() }
    }

    /// Writes `bytes` over the input from its byte `at`.
    ///
    /// # Panics
    /// Panics if the bytes reach past the end of the input.
    #[inline]
    pub fn set(&mut self, at: usize, bytes: &[u8; 32]) {
        assert!(at <= self.len && self.len - at >= 32, "the 32 bytes reach past the input");
        let (block, offset) = (at / RATE, at % RATE);
        let base = unsafe { self.words.as_mut_ptr().cast::<u8>().add(block * STRIDE * 4 + offset) };
        let room = RATE - offset;
        unsafe {
            if room >= 32 {
                core::ptr::copy_nonoverlapping(bytes.as_ptr(), base, 32);
            } else {
                core::ptr::copy_nonoverlapping(bytes.as_ptr(), base, room);
                core::ptr::copy_nonoverlapping(
                    bytes.as_ptr().add(room),
                    base.add(room + 8),
                    32 - room,
                );
            }
        }
    }

    /// The digest of the input.
    #[inline]
    pub fn finalize(self) -> [u8; 32] {
        sponge(self.words.as_ptr().cast(), self.words.len())
    }
}

#[cfg(test)]
mod tests {
    use super::keccak_sponge_words;

    /// Independent construction of the same layout: pad into a byte buffer, then
    /// emit 34 words + 2 zero words per block.
    fn reference(data: &[u8]) -> Vec<u32> {
        let len = data.len();
        let final_block_len = len % 136;
        let padded_len = len - final_block_len + 136;
        let mut padded_data = Vec::with_capacity(padded_len);
        padded_data.extend_from_slice(data);
        padded_data.resize(padded_len, 0);
        if len % 136 == 135 {
            padded_data[padded_len - 1] = 0b10000001;
        } else {
            padded_data[len] = 1;
            padded_data[padded_len - 1] = 0b10000000;
        }
        let mut u32_array = Vec::new();
        let mut count = 0;
        for chunk in padded_data.chunks_exact(4) {
            u32_array.push(u32::from_be_bytes([chunk[3], chunk[2], chunk[1], chunk[0]]));
            count += 1;
            if count == 34 {
                u32_array.extend_from_slice(&[0, 0]);
                count = 0;
            }
        }
        u32_array
    }

    /// The writer lays out an input given in pieces as `keccak_sponge_words`
    /// lays out the whole: every length up to the capacity, cut at two points.
    #[test]
    fn writer_words_match_the_whole_input_layout() {
        use super::Keccak256Writer;
        use core::mem::MaybeUninit;
        const CAPACITY: usize = 4 * 136 - 1;
        let mut state = 0x2545f491u32;
        let mut next = || {
            state ^= state << 13;
            state ^= state >> 17;
            state ^= state << 5;
            state
        };
        let data: Vec<u8> = (0..CAPACITY).map(|_| next() as u8).collect();
        for len in 0..=CAPACITY {
            let input = &data[..len];
            let a = next() as usize % (len + 1);
            let b = a + next() as usize % (len - a + 1);
            let mut words =
                [MaybeUninit::<u32>::new(0xdead_beef); Keccak256Writer::words_for(CAPACITY)];
            let mut writer = Keccak256Writer::new(&mut words);
            writer.update(&input[..a]);
            writer.update(&input[a..b]);
            writer.update(&input[b..]);
            let filled = writer.pad();
            let got: Vec<u32> =
                words[..filled].iter().map(|w| unsafe { w.assume_init() }).collect();
            assert_eq!(got, keccak_sponge_words(input), "len {len} cut at {a} and {b}");
        }
    }

    #[test]
    #[should_panic(expected = "keccak writer capacity")]
    fn writer_rejects_an_input_past_its_capacity() {
        use super::Keccak256Writer;
        use core::mem::MaybeUninit;
        let mut words = [MaybeUninit::<u32>::uninit(); Keccak256Writer::words_for(135)];
        let mut writer = Keccak256Writer::new(&mut words);
        writer.update(&[0u8; 136]);
        writer.pad();
    }

    /// An input with 32 bytes written over it has the layout of the changed input, for every
    /// length up to four blocks and every offset of the shorter ones.
    #[test]
    fn rehash_words_match_the_layout_of_the_changed_input() {
        use super::{Keccak256Rehash, Keccak256Writer};
        use core::mem::MaybeUninit;
        const CAPACITY: usize = 4 * 136 - 1;
        let data: Vec<u8> = (0..CAPACITY).map(|i| (i * 7 + 1) as u8).collect();
        let new: [u8; 32] = core::array::from_fn(|i| 0xc0 + i as u8);
        for len in (32..=CAPACITY).step_by(5).chain([CAPACITY, 532]) {
            for at in 0..=len - 32 {
                let mut words =
                    [MaybeUninit::<u32>::new(0xdead_beef); Keccak256Writer::words_for(CAPACITY)];
                let mut rehash = Keccak256Rehash::new(&data[..len], &mut words);
                rehash.set(at, &new);
                let got: Vec<u32> =
                    rehash.words.iter().map(|w| unsafe { w.assume_init() }).collect();
                let mut changed = data[..len].to_vec();
                changed[at..at + 32].copy_from_slice(&new);
                assert_eq!(got, keccak_sponge_words(&changed), "len {len} at {at}");
            }
        }
    }

    /// An offset so large that `at + 32` wraps is refused by the range check, not by the
    /// overflow check of a debug build.
    #[test]
    #[should_panic(expected = "reach past the input")]
    fn a_rehash_offset_that_wraps_is_refused() {
        use super::{Keccak256Rehash, Keccak256Writer};
        use core::mem::MaybeUninit;
        let data = [0u8; 64];
        let mut words = [MaybeUninit::<u32>::uninit(); Keccak256Writer::words_for(64)];
        let mut rehash = Keccak256Rehash::new(&data, &mut words);
        rehash.set(usize::MAX - 15, &[0; 32]);
    }

    #[test]
    fn sponge_words_match_the_reference_layout() {
        let mut state = 0x9e3779b9u32;
        let data: Vec<u8> = (0..1000)
            .map(|_| {
                state ^= state << 13;
                state ^= state >> 17;
                state ^= state << 5;
                state as u8
            })
            .collect();
        for offset in 0..4 {
            for len in 0..=600 {
                let input = &data[offset..offset + len];
                assert_eq!(
                    keccak_sponge_words(input),
                    reference(input),
                    "offset {offset} len {len}"
                );
            }
        }
        assert_eq!(keccak_sponge_words(&data), reference(&data));
    }
}
