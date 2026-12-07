//! Tweakable-hash layer for SLH-DSA-128s, two interchangeable backends behind one trait.
//!
//! Both backends hash the same byte strings as FIPS 205's SHA2 instantiation for category 1:
//!
//! ```text
//! F / H / T_l(PK.seed, ADRS, M) = Trunc_16(Hash(PK.seed || 0^48 || ADRSc || M))
//! ```
//!
//! where `ADRSc` is the 22-byte compressed address. The first 64-byte block
//! (`PK.seed || 0^48`) is the same for every call, so it is compressed once per signature
//! ([`TweakableHash::init`]) and every call resumes from that midstate.
//!
//! - [`Sha2Backend`]: SHA-256 through the `sha256_process_block` syscall. This is the
//!   standard FIPS 205 SLH-DSA-SHA2-128s hash.
//! - [`Blake2sBackend`]: BLAKE2s-256 through the `core::blake` builtin, hashing exactly the
//!   same bytes. This is NOT a standardized SLH-DSA instantiation.
//!
//! An n = 16 byte value ([`Hash`]) is held as four `u32` words in the backend's native word
//! order: big-endian words for SHA-256, little-endian words for BLAKE2s. Values are never
//! converted between the two orders inside the hot loops.

use core::blake::{blake2s_compress, blake2s_finalize};
use corelib_imports::bounded_int::{
    AddHelper, BoundedInt, DivRemHelper, MulHelper, UnitInt, bounded_int_div_rem, upcast,
};
use starknet::SyscallResultTrait;

/// A 16-byte hash value as four `u32` words in the backend's native word order.
pub type Hash = [u32; 4];

/// The SLH-DSA address fields that vary inside one XMSS / FORS tree, plus the three
/// precomputed native words that encode the layer and tree address.
///
/// Every field of the 128s parameter set fits the 22-byte `ADRSc` encoding with
/// `keypair`, `w2` and `w3` below 2^16 (keypair < 512, chain < 35, height <= 12,
/// tree index < 14 * 4096), which the encoders rely on.
#[derive(Copy, Drop)]
pub struct Adrs {
    /// Native words for ADRSc bytes 0..3, 4..7, and the tree-address byte at 8.
    pub p0: u32,
    pub p1: u32,
    pub p2: u32,
    /// Address type (FIPS 205 Table 1).
    pub typ: u32,
    /// Key pair address.
    pub keypair: u32,
    /// Chain address (WOTS+) or tree height (Merkle / FORS).
    pub w2: u32,
    /// Hash address (WOTS+) or tree index (Merkle / FORS).
    pub w3: u32,
}

/// The tweakable-hash interface shared by both backends. `T` is a marker type naming the
/// backend; all SLH-DSA logic is generic over it.
pub trait TweakableHash<T> {
    /// Midstate after compressing the first block `PK.seed || 0^48`.
    fn init(pk_seed: Hash) -> Box<[u32; 8]>;
    /// Native words for the layer / tree-address prefix of ADRSc (bytes 0..8).
    fn adrs_prefix(layer: u32, tree: u64) -> (u32, u32, u32);
    /// `F(PK.seed, ADRS, m)`.
    fn f(ctx: Box<[u32; 8]>, adrs: @Adrs, m: Hash) -> Hash;
    /// `H(PK.seed, ADRS, left || right)`.
    fn h(ctx: Box<[u32; 8]>, adrs: @Adrs, left: Hash, right: Hash) -> Hash;
    /// `T_l(PK.seed, ADRS, values[0] || ... || values[l-1])`.
    fn t(ctx: Box<[u32; 8]>, adrs: @Adrs, values: Span<Hash>) -> Hash;
    /// WOTS+ chain (FIPS 205 Algorithm 5) from hash address `start` up to w - 1 = 15:
    /// applies `F` with hash addresses `start, ..., 14`. `adrs` carries the layer, tree,
    /// key pair and chain address; its hash address is ignored.
    fn chain(ctx: Box<[u32; 8]>, adrs: @Adrs, v: Hash, start: u32) -> Hash;
    /// The plain 32-byte hash of an arbitrary byte string (used by `H_msg` / MGF1).
    fn hash_bytes(data: Span<u8>) -> [u32; 8];
    /// Appends the bytes encoded by native words `words` to `out`.
    fn append_bytes(words: Span<u32>, ref out: Array<u8>);
}

const POW8: u32 = 0x100;
const POW16: u32 = 0x10000;
const POW24: u32 = 0x1000000;

// ---------------------------------------------------------------------------------------------
// SHA-256 backend (standard).
// ---------------------------------------------------------------------------------------------

/// Marker for the standard SHA-256 backend.
#[derive(Copy, Drop)]
pub struct Sha2Backend {}

extern type Sha256StateHandle;
impl Sha256StateHandleCopy of Copy<Sha256StateHandle>;
impl Sha256StateHandleDrop of Drop<Sha256StateHandle>;
extern fn sha256_state_handle_init(state: Box<[u32; 8]>) -> Sha256StateHandle nopanic;
extern fn sha256_state_handle_digest(state: Sha256StateHandle) -> Box<[u32; 8]> nopanic;
extern fn sha256_process_block_syscall(
    state: Sha256StateHandle, input: Box<[u32; 16]>,
) -> starknet::SyscallResult<
    Sha256StateHandle,
> implicits(core::gas::GasBuiltin, starknet::System) nopanic;

/// SHA-256 initial hash value (FIPS 180-4).
const SHA256_IV: [u32; 8] = [
    0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a, 0x510e527f, 0x9b05688c, 0x1f83d9ab, 0x5be0cd19,
];

/// One SHA-256 compression of `block` on top of `state`, via the syscall.
#[inline(always)]
fn sha256_compress(state: [u32; 8], block: [u32; 16]) -> [u32; 8] {
    let handle = sha256_state_handle_init(BoxTrait::new(state));
    let handle = sha256_process_block_syscall(handle, BoxTrait::new(block)).unwrap_syscall();
    sha256_state_handle_digest(handle).unbox()
}

/// One SHA-256 compression of `block` on top of an already boxed `state`.
#[inline(always)]
fn sha256_compress_boxed(state: Box<[u32; 8]>, block: [u32; 16]) -> [u32; 8] {
    let handle = sha256_state_handle_init(state);
    let handle = sha256_process_block_syscall(handle, BoxTrait::new(block)).unwrap_syscall();
    sha256_state_handle_digest(handle).unbox()
}

/// One WOTS+ chain step for SHA-256: `F` with hash address `addr` (below 2^16), given the
/// precomputed big-endian ADRSc words 0..4.
#[inline(always)]
fn sha_chain_step(
    ctx: Box<[u32; 8]>, w0: u32, w1: u32, w2: u32, w3: u32, w4: u32, addr: u32, m: Hash,
) -> Hash {
    let [a, b, c, d] = m;
    let (ah, al) = split16(a);
    let (bh, bl) = split16(b);
    let (ch, cl) = split16(c);
    let (dh, dl) = split16(d);
    let out = sha256_compress_boxed(
        ctx,
        [
            w0, w1, w2, w3, w4, addr * POW16 + ah, al * POW16 + bh, bl * POW16 + ch,
            cl * POW16 + dh, dl * POW16 + 0x8000, 0, 0, 0, 0, 0, 816,
        ],
    );
    let [o0, o1, o2, o3, _, _, _, _] = out;
    [o0, o1, o2, o3]
}

type B16 = BoundedInt<0, 0xffff>;
type Shl16 = BoundedInt<0, 0xffff0000>;
type U32B = BoundedInt<0, 0xffffffff>;
type Pow16 = UnitInt<0x10000>;
const POW16_NZ: NonZero<Pow16> = 0x10000;
const POW16_U: Pow16 = 0x10000;

impl DivRemU32ByPow16 of DivRemHelper<u32, Pow16> {
    type DivT = B16;
    type RemT = B16;
}
impl MulB16ByPow16 of MulHelper<B16, Pow16> {
    type Result = Shl16;
}
impl AddShl16B16 of AddHelper<Shl16, B16> {
    type Result = U32B;
}
extern fn bounded_int_add<Lhs, Rhs, impl H: AddHelper<Lhs, Rhs>>(
    lhs: Lhs, rhs: Rhs,
) -> H::Result nopanic;
extern fn bounded_int_mul<Lhs, Rhs, impl H: MulHelper<Lhs, Rhs>>(
    lhs: Lhs, rhs: Rhs,
) -> H::Result nopanic;

/// Splits a word into bounded high and low 16-bit halves (one range-checked division).
#[inline(always)]
fn split16b(w: u32) -> (B16, B16) {
    bounded_int_div_rem(w, POW16_NZ)
}

/// `hi * 2^16 + lo` without overflow checks (the bounds prove it fits a `u32`).
#[inline(always)]
fn join16(hi: B16, lo: B16) -> u32 {
    upcast(bounded_int_add(bounded_int_mul(hi, POW16_U), lo))
}

/// Splits a word into its high and low 16-bit halves.
#[inline(always)]
fn split16(w: u32) -> (u32, u32) {
    DivRem::div_rem(w, 0x10000_u32.try_into().unwrap())
}

/// ADRSc bytes 0..21 as big-endian words; the last two bytes (the tree index / hash
/// address) are returned pre-shifted into the high half of word 5.
#[inline(always)]
fn sha_adrs_words(a: @Adrs) -> (u32, u32, u32, u32, u32, u32) {
    let w2 = *a.p2 + *a.typ * POW16;
    let w3 = *a.keypair * POW16;
    let w4 = *a.w2 * POW16;
    let w5hi = *a.w3 * POW16;
    (*a.p0, *a.p1, w2, w3, w4, w5hi)
}

/// Appends `values` to `words` at a 2-byte offset (big-endian words): `cur` holds the
/// pending high half of the next word. Returns the pending word.
fn sha_push_shifted(ref words: Array<u32>, mut cur: u32, mut values: Span<Hash>) -> u32 {
    while let Some(v) = values.pop_front() {
        let [a, b, c, d] = *v;
        let (ah, al) = split16(a);
        let (bh, bl) = split16(b);
        let (ch, cl) = split16(c);
        let (dh, dl) = split16(d);
        words.append(cur + ah);
        words.append(al * POW16 + bh);
        words.append(bl * POW16 + ch);
        words.append(cl * POW16 + dh);
        cur = dl * POW16;
    }
    cur
}

pub impl Sha2Hash of TweakableHash<Sha2Backend> {
    fn init(pk_seed: Hash) -> Box<[u32; 8]> {
        let [s0, s1, s2, s3] = pk_seed;
        BoxTrait::new(
            sha256_compress(SHA256_IV, [s0, s1, s2, s3, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0]),
        )
    }

    fn adrs_prefix(layer: u32, tree: u64) -> (u32, u32, u32) {
        // ADRSc: layer (1 byte) || tree address (8 bytes, big-endian) || type || ...
        let (thi, tlo) = DivRem::div_rem(tree, 0x100000000_u64.try_into().unwrap());
        let thi: u32 = thi.try_into().unwrap();
        let tlo: u32 = tlo.try_into().unwrap();
        let (thi_top, thi_low8) = DivRem::div_rem(thi, 0x100_u32.try_into().unwrap());
        let (tlo_top, tlo_low8) = DivRem::div_rem(tlo, 0x100_u32.try_into().unwrap());
        (layer * POW24 + thi_top, thi_low8 * POW24 + tlo_top, tlo_low8 * POW24)
    }

    fn f(ctx: Box<[u32; 8]>, adrs: @Adrs, m: Hash) -> Hash {
        let (w0, w1, w2, w3, w4, w5hi) = sha_adrs_words(adrs);
        let [a, b, c, d] = m;
        let (ah, al) = split16(a);
        let (bh, bl) = split16(b);
        let (ch, cl) = split16(c);
        let (dh, dl) = split16(d);
        // 38 message bytes after the seed block; 0x80 pad at byte 38; bit length 816.
        let out = sha256_compress_boxed(
            ctx,
            [
                w0, w1, w2, w3, w4, w5hi + ah, al * POW16 + bh, bl * POW16 + ch, cl * POW16 + dh,
                dl * POW16 + 0x8000, 0, 0, 0, 0, 0, 816,
            ],
        );
        let [o0, o1, o2, o3, _, _, _, _] = out;
        [o0, o1, o2, o3]
    }

    fn h(ctx: Box<[u32; 8]>, adrs: @Adrs, left: Hash, right: Hash) -> Hash {
        let (w0, w1, w2, w3, w4, w5hi) = sha_adrs_words(adrs);
        let [a, b, c, d] = left;
        let [e, f, g, h] = right;
        let (ah, al) = split16(a);
        let (bh, bl) = split16(b);
        let (ch, cl) = split16(c);
        let (dh, dl) = split16(d);
        let (eh, el) = split16(e);
        let (fh, fl) = split16(f);
        let (gh, gl) = split16(g);
        let (hh, hl) = split16(h);
        // 54 message bytes after the seed block; 0x80 pad at byte 54; bit length 944.
        let out = sha256_compress_boxed(
            ctx,
            [
                w0, w1, w2, w3, w4, w5hi + ah, al * POW16 + bh, bl * POW16 + ch, cl * POW16 + dh,
                dl * POW16 + eh, el * POW16 + fh, fl * POW16 + gh, gl * POW16 + hh,
                hl * POW16 + 0x8000, 0, 944,
            ],
        );
        let [o0, o1, o2, o3, _, _, _, _] = out;
        [o0, o1, o2, o3]
    }

    fn t(ctx: Box<[u32; 8]>, adrs: @Adrs, values: Span<Hash>) -> Hash {
        let (w0, w1, w2, w3, w4, w5hi) = sha_adrs_words(adrs);
        let mut words = array![w0, w1, w2, w3, w4];
        let last = sha_push_shifted(ref words, w5hi, values);
        // The message is 22 + 16 l bytes, always 2 mod 4: the last word is half full.
        words.append(last + 0x8000);
        while words.len() % 16 != 14 {
            words.append(0);
        }
        words.append(0);
        words.append((64 + 22 + 16 * values.len()) * 8);
        let mut state = ctx.unbox();
        let mut s = words.span();
        while let Some(block) = s.multi_pop_front::<16>() {
            state = sha256_compress(state, (*block).unbox());
        }
        let [o0, o1, o2, o3, _, _, _, _] = state;
        [o0, o1, o2, o3]
    }

    fn chain(ctx: Box<[u32; 8]>, adrs: @Adrs, v: Hash, start: u32) -> Hash {
        let (w0, w1, w2, w3, w4, _) = sha_adrs_words(adrs);
        let mut v = v;
        let mut a = start;
        while a != 15 {
            v = sha_chain_step(ctx, w0, w1, w2, w3, w4, a, v);
            a += 1;
        }
        v
    }

    fn hash_bytes(data: Span<u8>) -> [u32; 8] {
        let mut words: Array<u32> = array![];
        let mut acc: u32 = 0;
        let mut n: u32 = 0;
        for b in data {
            acc = acc * POW8 + (*b).into();
            n += 1;
            if n == 4 {
                words.append(acc);
                acc = 0;
                n = 0;
            }
        }
        core::sha256::compute_sha256_u32_array(words, acc, n)
    }

    fn append_bytes(words: Span<u32>, ref out: Array<u8>) {
        for w in words {
            let (r, b3) = DivRem::div_rem(*w, 0x100_u32.try_into().unwrap());
            let (r, b2) = DivRem::div_rem(r, 0x100_u32.try_into().unwrap());
            let (b0, b1) = DivRem::div_rem(r, 0x100_u32.try_into().unwrap());
            out.append(b0.try_into().unwrap());
            out.append(b1.try_into().unwrap());
            out.append(b2.try_into().unwrap());
            out.append(b3.try_into().unwrap());
        }
    }
}

// ---------------------------------------------------------------------------------------------
// BLAKE2s backend (non-standard).
// ---------------------------------------------------------------------------------------------

/// Marker for the non-standard BLAKE2s backend.
#[derive(Copy, Drop)]
pub struct Blake2sBackend {}

/// BLAKE2s-256 initial state: the IV with the parameter word (digest 32, unkeyed,
/// fanout 1, depth 1) XORed into h[0].
const BLAKE2S_256_INIT: [u32; 8] = [
    0x6B08E647, 0xBB67AE85, 0x3C6EF372, 0xA54FF53A, 0x510E527F, 0x9B05688C, 0x1F83D9AB, 0x5BE0CD19,
];

/// Byte-swaps a value below 2^16 into the little-endian layout of two big-endian bytes.
#[inline(always)]
fn swap16(v: u32) -> u32 {
    let (hi, lo) = DivRem::div_rem(v, 0x100_u32.try_into().unwrap());
    lo * POW8 + hi
}

/// ADRSc bytes 0..21 as little-endian words; the last two bytes are returned in the low
/// half of word 5.
#[inline(always)]
fn blake_adrs_words(a: @Adrs) -> (u32, u32, u32, u32, u32, u32) {
    let w2 = *a.p2 + *a.typ * POW8;
    // Chain address and tree height are below 256: their little-endian half-word is v << 8.
    (*a.p0, *a.p1, w2, swap16(*a.keypair), *a.w2 * POW8, swap16(*a.w3))
}

/// One WOTS+ chain step for BLAKE2s: `F` with hash address `addr` (below 256), given the
/// precomputed little-endian ADRSc words 0..4.
#[inline(always)]
fn blake_chain_step(
    ctx: Box<[u32; 8]>, w0: u32, w1: u32, w2: u32, w3: u32, w4: u32, addr: u32, m: Hash,
) -> Hash {
    let [a, b, c, d] = m;
    let (ah, al) = split16b(a);
    let (bh, bl) = split16b(b);
    let (ch, cl) = split16b(c);
    let (dh, dl) = split16b(d);
    let out = blake2s_finalize(
        ctx,
        64 + 38,
        BoxTrait::new(
            [
                w0, w1, w2, w3, w4,
                upcast::<Shl16, u32>(bounded_int_mul(al, POW16_U)) + addr * POW8, join16(bl, ah),
                join16(cl, bh), join16(dl, ch), upcast(dh), 0, 0, 0, 0, 0, 0,
            ],
        ),
    )
        .unbox();
    let [o0, o1, o2, o3, _, _, _, _] = out;
    [o0, o1, o2, o3]
}

/// Appends `values` to `words` at a 2-byte offset (little-endian words): `cur` holds the
/// pending low half of the next word. Returns the pending word.
fn blake_push_shifted(ref words: Array<u32>, mut cur: u32, mut values: Span<Hash>) -> u32 {
    while let Some(v) = values.pop_front() {
        let [a, b, c, d] = *v;
        let (ah, al) = split16b(a);
        let (bh, bl) = split16b(b);
        let (ch, cl) = split16b(c);
        let (dh, dl) = split16b(d);
        words.append(cur + upcast::<Shl16, u32>(bounded_int_mul(al, POW16_U)));
        words.append(join16(bl, ah));
        words.append(join16(cl, bh));
        words.append(join16(dl, ch));
        cur = upcast(dh);
    }
    cur
}

/// BLAKE2s over a native little-endian word stream of `total_bytes` bytes (after any
/// bytes already absorbed into `state`, counted by `prior_bytes`). The final block is
/// zero-padded.
fn blake_absorb(
    mut state: [u32; 8], prior_bytes: u32, words: Span<u32>, total_bytes: u32,
) -> [u32; 8] {
    let mut s = words;
    let mut count = prior_bytes;
    let end = prior_bytes + total_bytes;
    while s.len() > 16 {
        let block = (*s.multi_pop_front::<16>().unwrap()).unbox();
        count += 64;
        state = blake2s_compress(BoxTrait::new(state), count, BoxTrait::new(block)).unbox();
    }
    let mut tail: Array<u32> = array![];
    for w in s {
        tail.append(*w);
    }
    while tail.len() != 16 {
        tail.append(0);
    }
    let block = (*tail.span().multi_pop_front::<16>().unwrap()).unbox();
    blake2s_finalize(BoxTrait::new(state), end, BoxTrait::new(block)).unbox()
}

pub impl Blake2sHash of TweakableHash<Blake2sBackend> {
    fn init(pk_seed: Hash) -> Box<[u32; 8]> {
        let [s0, s1, s2, s3] = pk_seed;
        blake2s_compress(
            BoxTrait::new(BLAKE2S_256_INIT),
            64,
            BoxTrait::new([s0, s1, s2, s3, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0]),
        )
    }

    fn adrs_prefix(layer: u32, tree: u64) -> (u32, u32, u32) {
        // Tree address bytes t0 (most significant) .. t7, laid out little-endian per word.
        let (thi, tlo) = DivRem::div_rem(tree, 0x100000000_u64.try_into().unwrap());
        let thi: u32 = thi.try_into().unwrap();
        let tlo: u32 = tlo.try_into().unwrap();
        let nz8: NonZero<u32> = 0x100_u32.try_into().unwrap();
        let (r, t3) = DivRem::div_rem(thi, nz8);
        let (r, t2) = DivRem::div_rem(r, nz8);
        let (t0, t1) = DivRem::div_rem(r, nz8);
        let (r, t7) = DivRem::div_rem(tlo, nz8);
        let (r, t6) = DivRem::div_rem(r, nz8);
        let (t4, t5) = DivRem::div_rem(r, nz8);
        (layer + t0 * POW8 + t1 * POW16 + t2 * POW24, t3 + t4 * POW8 + t5 * POW16 + t6 * POW24, t7)
    }

    fn f(ctx: Box<[u32; 8]>, adrs: @Adrs, m: Hash) -> Hash {
        let (w0, w1, w2, w3, w4, w5lo) = blake_adrs_words(adrs);
        let [a, b, c, d] = m;
        let (ah, al) = split16b(a);
        let (bh, bl) = split16b(b);
        let (ch, cl) = split16b(c);
        let (dh, dl) = split16b(d);
        let out = blake2s_finalize(
            ctx,
            64 + 38,
            BoxTrait::new(
                [
                    w0, w1, w2, w3, w4, upcast::<Shl16, u32>(bounded_int_mul(al, POW16_U)) + w5lo,
                    join16(bl, ah), join16(cl, bh), join16(dl, ch), upcast(dh), 0, 0, 0, 0, 0, 0,
                ],
            ),
        )
            .unbox();
        let [o0, o1, o2, o3, _, _, _, _] = out;
        [o0, o1, o2, o3]
    }

    fn h(ctx: Box<[u32; 8]>, adrs: @Adrs, left: Hash, right: Hash) -> Hash {
        let (w0, w1, w2, w3, w4, w5lo) = blake_adrs_words(adrs);
        let [a, b, c, d] = left;
        let [e, f, g, h] = right;
        let (ah, al) = split16b(a);
        let (bh, bl) = split16b(b);
        let (ch, cl) = split16b(c);
        let (dh, dl) = split16b(d);
        let (eh, el) = split16b(e);
        let (fh, fl) = split16b(f);
        let (gh, gl) = split16b(g);
        let (hh, hl) = split16b(h);
        let out = blake2s_finalize(
            ctx,
            64 + 54,
            BoxTrait::new(
                [
                    w0, w1, w2, w3, w4, upcast::<Shl16, u32>(bounded_int_mul(al, POW16_U)) + w5lo,
                    join16(bl, ah), join16(cl, bh), join16(dl, ch), join16(el, dh), join16(fl, eh),
                    join16(gl, fh), join16(hl, gh), upcast(hh), 0, 0,
                ],
            ),
        )
            .unbox();
        let [o0, o1, o2, o3, _, _, _, _] = out;
        [o0, o1, o2, o3]
    }

    fn t(ctx: Box<[u32; 8]>, adrs: @Adrs, values: Span<Hash>) -> Hash {
        let (w0, w1, w2, w3, w4, w5lo) = blake_adrs_words(adrs);
        let mut words = array![w0, w1, w2, w3, w4];
        let last = blake_push_shifted(ref words, w5lo, values);
        words.append(last);
        let out = blake_absorb(ctx.unbox(), 64, words.span(), 22 + 16 * values.len());
        let [o0, o1, o2, o3, _, _, _, _] = out;
        [o0, o1, o2, o3]
    }

    fn chain(ctx: Box<[u32; 8]>, adrs: @Adrs, v: Hash, start: u32) -> Hash {
        let (w0, w1, w2, w3, w4, _) = blake_adrs_words(adrs);
        let mut v = v;
        let mut a = start;
        while a != 15 {
            v = blake_chain_step(ctx, w0, w1, w2, w3, w4, a, v);
            a += 1;
        }
        v
    }

    fn hash_bytes(data: Span<u8>) -> [u32; 8] {
        let mut words: Array<u32> = array![];
        let mut acc: u32 = 0;
        let mut mul: u32 = 1;
        for b in data {
            acc += (*b).into() * mul;
            if mul == POW24 {
                words.append(acc);
                acc = 0;
                mul = 1;
            } else {
                mul *= POW8;
            }
        }
        if mul != 1 {
            words.append(acc);
        }
        blake_absorb(BLAKE2S_256_INIT, 0, words.span(), data.len())
    }

    fn append_bytes(words: Span<u32>, ref out: Array<u8>) {
        for w in words {
            let (r, b0) = DivRem::div_rem(*w, 0x100_u32.try_into().unwrap());
            let (r, b1) = DivRem::div_rem(r, 0x100_u32.try_into().unwrap());
            let (b3, b2) = DivRem::div_rem(r, 0x100_u32.try_into().unwrap());
            out.append(b0.try_into().unwrap());
            out.append(b1.try_into().unwrap());
            out.append(b2.try_into().unwrap());
            out.append(b3.try_into().unwrap());
        }
    }
}
