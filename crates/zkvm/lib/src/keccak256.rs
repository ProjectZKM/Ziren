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
///   full block, data word-aligned   ->  34 word loads and stores
///   full block, otherwise           ->  34 unaligned word loads
///   last block, ⌊rem/4⌋ whole words ->  one `memcpy`
/// ```
///
/// The aligned copy is split into runs of at most 16 words, which the
/// compiler expands in line; a single 34-word copy becomes a `memcpy` call.
fn fill_sponge_words(data: &[u8], words: &mut [MaybeUninit<u32>]) {
    const RUN: usize = 16;
    let aligned = cfg!(target_endian = "little") && (data.as_ptr() as usize).is_multiple_of(4);
    let mut full = data.chunks_exact(RATE);
    let mut base = 0;
    for block in &mut full {
        let out = &mut words[base..base + STRIDE];
        if aligned {
            let src = block.as_ptr().cast::<u32>();
            let dst = out.as_mut_ptr().cast::<u32>();
            unsafe {
                core::ptr::copy_nonoverlapping(src, dst, RUN);
                core::ptr::copy_nonoverlapping(src.add(RUN), dst.add(RUN), RUN);
                core::ptr::copy_nonoverlapping(
                    src.add(2 * RUN),
                    dst.add(2 * RUN),
                    RATE_WORDS - 2 * RUN,
                );
            }
        } else {
            for (w, chunk) in block.chunks_exact(4).enumerate() {
                out[w].write(u32::from_le_bytes([chunk[0], chunk[1], chunk[2], chunk[3]]));
            }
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
