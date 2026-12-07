//! LMS verification (RFC 8554 Algorithms 4b and 6) with BLAKE2s-256 truncated to n = 16
//! bytes, generic over the one-time-signature encoding ([`crate::params::HssParams`]).
//!
//! Byte strings hashed (RFC 8554 Sections 4.5, 4.6 and 5.4.1; `u32`/`u16`/`u8` are
//! big-endian):
//!
//! ```text
//! chain step   I || u32(q) || u16(i) || u8(j) || tmp                 39 bytes
//! OTS key      I || u32(q) || u16(D_PBLC) || z[0] || ... || z[p-1]    22 + 16 p bytes
//! message      I || u32(q) || u16(D_MESG) || C || message
//! leaf         I || u32(r) || u16(D_LEAF) || K                       38 bytes
//! interior     I || u32(r) || u16(D_INTR) || left || right           54 bytes
//! ```
//!
//! A 16-byte value ([`Hash`]) is held as four little-endian `u32` words, BLAKE2s's native
//! order, and encoded in a felt as the 128-bit integer whose 32-bit limbs, most significant
//! first, are those four words. A felt at or above 2^128 is rejected.
//!
//! The account's message is the transaction hash as the 32 bytes whose eight little-endian
//! words are its 32-bit limbs, most significant limb first.

use core::blake::blake2s_finalize;
use corelib_imports::bounded_int::{
    AddHelper, BoundedInt, DivRemHelper, MulHelper, UnitInt, bounded_int_div_rem, downcast, upcast,
};
use corelib_imports::integer::{U128sFromFelt252Result, u128s_from_felt252};
use crate::params::HssParams;

/// A 16-byte value as four little-endian `u32` words.
pub type Hash = [u32; 4];

/// RFC 8554 domain separators (`D_PBLC`, `D_MESG`). Each is two equal bytes, so its
/// little-endian half-word equals its big-endian one. `D_LEAF` (0x8282) and `D_INTR`
/// (0x8383) are inlined in [`leaf`] and [`interior`].
const D_PBLC: B16 = 0x8080;
const D_MESG: B16 = 0x8181;

/// BLAKE2s-256 initial state: the IV with the parameter word (digest 32, unkeyed, fanout 1,
/// depth 1) XORed into h[0].
const BLAKE2S_256_INIT: [u32; 8] = [
    0x6B08E647, 0xBB67AE85, 0x3C6EF372, 0xA54FF53A, 0x510E527F, 0x9B05688C, 0x1F83D9AB, 0x5BE0CD19,
];

type W32 = BoundedInt<0, 0xffffffff>;
type B8 = BoundedInt<0, 0xff>;
type B16 = BoundedInt<0, 0xffff>;
type B24 = BoundedInt<0, 0xffffff>;
type Shl16 = BoundedInt<0, 0xffff0000>;
type Shl24 = BoundedInt<0, 0xff000000>;
type Pow8 = UnitInt<0x100>;
type Pow16 = UnitInt<0x10000>;
type Pow24 = UnitInt<0x1000000>;
type Pow32 = UnitInt<0x100000000>;
type Q96 = BoundedInt<0, 0xffffffffffffffffffffffff>;
type Q64 = BoundedInt<0, 0xffffffffffffffff>;
const POW8_NZ: NonZero<Pow8> = 0x100;
const POW16_NZ: NonZero<Pow16> = 0x10000;
const POW32_NZ: NonZero<Pow32> = 0x100000000;
const POW16_U: Pow16 = 0x10000;
const POW24_U: Pow24 = 0x1000000;

impl DivRemU32ByPow8 of DivRemHelper<u32, Pow8> {
    type DivT = B24;
    type RemT = B8;
}
impl DivRemU32ByPow16 of DivRemHelper<u32, Pow16> {
    type DivT = B16;
    type RemT = B16;
}
impl MulB8ByPow24 of MulHelper<B8, Pow24> {
    type Result = Shl24;
}
impl MulB16ByPow16 of MulHelper<B16, Pow16> {
    type Result = Shl16;
}
impl AddShl24B24 of AddHelper<Shl24, B24> {
    type Result = W32;
}
impl AddShl16B16 of AddHelper<Shl16, B16> {
    type Result = W32;
}
impl DivRemU128ByPow32 of DivRemHelper<u128, Pow32> {
    type DivT = Q96;
    type RemT = W32;
}
impl DivRemQ96ByPow32 of DivRemHelper<Q96, Pow32> {
    type DivT = Q64;
    type RemT = W32;
}
impl DivRemQ64ByPow32 of DivRemHelper<Q64, Pow32> {
    type DivT = W32;
    type RemT = W32;
}
extern fn bounded_int_add<Lhs, Rhs, impl H: AddHelper<Lhs, Rhs>>(
    lhs: Lhs, rhs: Rhs,
) -> H::Result nopanic;
extern fn bounded_int_mul<Lhs, Rhs, impl H: MulHelper<Lhs, Rhs>>(
    lhs: Lhs, rhs: Rhs,
) -> H::Result nopanic;

/// `hi * 2^24 + lo` (the bounds prove it fits a `u32`).
#[inline(always)]
fn join8(hi: B8, lo: B24) -> u32 {
    upcast(bounded_int_add(bounded_int_mul(hi, POW24_U), lo))
}

/// `hi * 2^16 + lo` (the bounds prove it fits a `u32`).
#[inline(always)]
fn join16(hi: B16, lo: B16) -> u32 {
    upcast(bounded_int_add(bounded_int_mul(hi, POW16_U), lo))
}

/// Decodes one felt into a 16-byte value; `None` if the felt is not below 2^128.
#[inline(always)]
pub fn decode(f: felt252) -> Option<Hash> {
    let v = match u128s_from_felt252(f) {
        U128sFromFelt252Result::Narrow(v) => v,
        U128sFromFelt252Result::Wide(_) => { return None; },
    };
    let (q, w3) = bounded_int_div_rem(v, POW32_NZ);
    let (q, w2) = bounded_int_div_rem(q, POW32_NZ);
    let (w0, w1) = bounded_int_div_rem(q, POW32_NZ);
    Some([upcast(w0), upcast(w1), upcast(w2), upcast(w3)])
}

/// The eight message words of a 252-bit transaction hash: its 32-bit limbs, most
/// significant first (see the module documentation).
pub fn message_words(message_hash: felt252) -> [u32; 8] {
    let v: u256 = message_hash.into();
    let (a, b, c, d) = limbs(v.high);
    let (e, f, g, h) = limbs(v.low);
    [a, b, c, d, e, f, g, h]
}

#[inline(always)]
fn limbs(v: u128) -> (u32, u32, u32, u32) {
    let (q, w3) = bounded_int_div_rem(v, POW32_NZ);
    let (q, w2) = bounded_int_div_rem(q, POW32_NZ);
    let (w0, w1) = bounded_int_div_rem(q, POW32_NZ);
    (upcast(w0), upcast(w1), upcast(w2), upcast(w3))
}

/// The little-endian word holding the big-endian bytes of `x`: `u32(x)` as BLAKE2s reads it.
pub fn bswap(x: u32) -> u32 {
    let (r, b3) = bounded_int_div_rem(x, POW8_NZ);
    let r: u32 = upcast(r);
    let (r, b2) = bounded_int_div_rem(r, POW8_NZ);
    let r: u32 = upcast(r);
    let (b0, b1) = bounded_int_div_rem(r, POW8_NZ);
    let b0: u32 = upcast(b0);
    let b1: u32 = upcast(b1);
    let b2: u32 = upcast(b2);
    let b3: u32 = upcast(b3);
    b0 + b1 * 0x100 + b2 * 0x10000 + b3 * 0x1000000
}

/// The identifier `I` and the `u32(q)` word: the 20-byte prefix of every hash of one key.
#[derive(Copy, Drop)]
pub struct Prefix {
    pub i0: u32,
    pub i1: u32,
    pub i2: u32,
    pub i3: u32,
    /// `u32(q)` (or `u32(r)`) as a little-endian word.
    pub q: u32,
    /// The BLAKE2s-256 initial state, boxed once per signature.
    pub init: Box<[u32; 8]>,
}

/// Bytes 20..22 of a chain step as a little-endian word: `i * 2^8 + j * 2^16`.
type W5 = BoundedInt<0, 0xfeff00>;
type I8 = BoundedInt<0, 0xff00>;
type J16 = BoundedInt<0, 0xfe0000>;
type W5Word = BoundedInt<0, 0xfffeff00>;
impl AddI8J16 of AddHelper<I8, J16> {
    type Result = W5;
}
impl AddShl24W5 of AddHelper<Shl24, W5> {
    type Result = W5Word;
}
impl MulB8ByPow8 of MulHelper<B8, Pow8> {
    type Result = I8;
}
const POW8_U: Pow8 = 0x100;

/// One chain step `H(I || u32(q) || u16(i) || u8(j) || tmp)`. `w5` holds bytes 20..22:
/// `i * 2^8 + j * 2^16` for a chain index `i` below 256.
#[inline(always)]
fn chain_step(pre: @Prefix, w5: W5, t: Hash) -> Hash {
    let [t0, t1, t2, t3] = t;
    let (h0, l0) = bounded_int_div_rem(t0, POW8_NZ);
    let (h1, l1) = bounded_int_div_rem(t1, POW8_NZ);
    let (h2, l2) = bounded_int_div_rem(t2, POW8_NZ);
    let (h3, l3) = bounded_int_div_rem(t3, POW8_NZ);
    let out = blake2s_finalize(
        *pre.init,
        39,
        BoxTrait::new(
            [
                *pre.i0, *pre.i1, *pre.i2, *pre.i3, *pre.q,
                upcast(bounded_int_add(bounded_int_mul(l0, POW24_U), w5)), join8(l1, h0),
                join8(l2, h1), join8(l3, h2), upcast(h3), 0, 0, 0, 0, 0, 0,
            ],
        ),
    )
        .unbox();
    let [o0, o1, o2, o3, _, _, _, _] = out;
    [o0, o1, o2, o3]
}

/// `j * 2^16` for every chain position j below 15: the byte-22 part of a chain step's
/// fifth word.
const STEP_J: [J16; 15] = [
    0x000000, 0x010000, 0x020000, 0x030000, 0x040000, 0x050000, 0x060000, 0x070000, 0x080000,
    0x090000, 0x0a0000, 0x0b0000, 0x0c0000, 0x0d0000, 0x0e0000,
];

/// Completes chain `i` (below 256) from position `start` to `top` (RFC 8554 Algorithm 4b,
/// step 3).
fn chain(pre: @Prefix, steps: Span<J16>, i: u32, v: Hash, start: u32, top: u32) -> Hash {
    let i8: B8 = downcast(i).unwrap();
    let base: I8 = bounded_int_mul(i8, POW8_U);
    let mut t = v;
    if top < 16 {
        let mut js = steps.slice(start, top - start);
        while let Some(pair) = js.multi_pop_front::<2>() {
            let [ja, jb] = pair.unbox();
            t = chain_step(pre, bounded_int_add(base, ja), t);
            t = chain_step(pre, bounded_int_add(base, jb), t);
        }
        if let Some(j) = js.pop_front() {
            t = chain_step(pre, bounded_int_add(base, *j), t);
        }
    } else {
        let mut j = start;
        while j != top {
            let j16: J16 = downcast(j * 0x10000).unwrap();
            t = chain_step(pre, bounded_int_add(base, j16), t);
            j += 1;
        }
    }
    t
}

/// The leaf hash `H(I || u32(r) || u16(D_LEAF) || K)`; `r` is the little-endian `u32(r)`.
#[inline(always)]
fn leaf(pre: @Prefix, r: u32, k: Hash) -> Hash {
    let [a, b, c, d] = k;
    let (ah, al) = bounded_int_div_rem(a, POW16_NZ);
    let (bh, bl) = bounded_int_div_rem(b, POW16_NZ);
    let (ch, cl) = bounded_int_div_rem(c, POW16_NZ);
    let (dh, dl) = bounded_int_div_rem(d, POW16_NZ);
    let d16: B16 = 0x8282;
    let out = blake2s_finalize(
        *pre.init,
        38,
        BoxTrait::new(
            [
                *pre.i0, *pre.i1, *pre.i2, *pre.i3, r, join16(al, d16), join16(bl, ah),
                join16(cl, bh), join16(dl, ch), upcast(dh), 0, 0, 0, 0, 0, 0,
            ],
        ),
    )
        .unbox();
    let [o0, o1, o2, o3, _, _, _, _] = out;
    [o0, o1, o2, o3]
}

/// The interior hash `H(I || u32(r) || u16(D_INTR) || left || right)`.
#[inline(always)]
fn interior(pre: @Prefix, r: u32, left: Hash, right: Hash) -> Hash {
    let [a, b, c, d] = left;
    let [e, f, g, h] = right;
    let (ah, al) = bounded_int_div_rem(a, POW16_NZ);
    let (bh, bl) = bounded_int_div_rem(b, POW16_NZ);
    let (ch, cl) = bounded_int_div_rem(c, POW16_NZ);
    let (dh, dl) = bounded_int_div_rem(d, POW16_NZ);
    let (eh, el) = bounded_int_div_rem(e, POW16_NZ);
    let (fh, fl) = bounded_int_div_rem(f, POW16_NZ);
    let (gh, gl) = bounded_int_div_rem(g, POW16_NZ);
    let (hh, hl) = bounded_int_div_rem(h, POW16_NZ);
    let d16: B16 = 0x8383;
    let out = blake2s_finalize(
        *pre.init,
        54,
        BoxTrait::new(
            [
                *pre.i0, *pre.i1, *pre.i2, *pre.i3, r, join16(al, d16), join16(bl, ah),
                join16(cl, bh), join16(dl, ch), join16(el, dh), join16(fl, eh), join16(gl, fh),
                join16(hl, gh), upcast(hh), 0, 0,
            ],
        ),
    )
        .unbox();
    let [o0, o1, o2, o3, _, _, _, _] = out;
    [o0, o1, o2, o3]
}

/// BLAKE2s-256 of `I || u32(q) || u16(d) || payload`, where `payload` is given as
/// little-endian words (its byte length is `4 * payload.len()`), truncated to 16 bytes.
fn hash_prefixed(pre: @Prefix, d: B16, payload: Span<u32>) -> Hash {
    let mut words: Array<u32> = array![*pre.i0, *pre.i1, *pre.i2, *pre.i3, *pre.q];
    let mut cur: B16 = d;
    for w in payload {
        let (hi, lo) = bounded_int_div_rem(*w, POW16_NZ);
        words.append(join16(lo, cur));
        cur = hi;
    }
    words.append(upcast(cur));
    absorb(pre, words.span(), 22 + 4 * payload.len())
}

/// Appends a 16-byte value to a word stream that sits 2 bytes past a word boundary: `cur`
/// holds the pending low half of the next word.
#[inline(always)]
fn push_value_shifted(ref words: Array<u32>, ref cur: B16, v: Hash) {
    let [a, b, c, d] = v;
    let (ah, al) = bounded_int_div_rem(a, POW16_NZ);
    let (bh, bl) = bounded_int_div_rem(b, POW16_NZ);
    let (ch, cl) = bounded_int_div_rem(c, POW16_NZ);
    let (dh, dl) = bounded_int_div_rem(d, POW16_NZ);
    words.append(join16(al, cur));
    words.append(join16(bl, ah));
    words.append(join16(cl, bh));
    words.append(join16(dl, ch));
    cur = dh;
}

/// BLAKE2s-256 of the little-endian word stream `words` holding `total` bytes (the last
/// word may be partly used), truncated to 16 bytes.
fn absorb(pre: @Prefix, words: Span<u32>, total: u32) -> Hash {
    let mut state = *pre.init;
    let mut s = words;
    let mut count: u32 = 0;
    while s.len() > 16 {
        let block = *s.multi_pop_front::<16>().unwrap();
        count += 64;
        state = core::blake::blake2s_compress(state, count, block);
    }
    let mut tail: Array<u32> = array![];
    for w in s {
        tail.append(*w);
    }
    while tail.len() != 16 {
        tail.append(0);
    }
    let block = *tail.span().multi_pop_front::<16>().unwrap();
    let out = blake2s_finalize(state, total, block).unbox();
    let [o0, o1, o2, o3, _, _, _, _] = out;
    [o0, o1, o2, o3]
}

/// Appends the digits of one byte, most significant first, for `W`-bit digits.
fn push_byte_digits<P, impl PP: HssParams<P>>(byte: u32, ref out: Array<u32>, ref sum: u32) {
    if PP::W == 4 {
        let (h, l) = DivRem::div_rem(byte, 16_u32.try_into().unwrap());
        out.append(h);
        out.append(l);
        sum += h + l;
    } else if PP::W == 2 {
        let (a, r) = DivRem::div_rem(byte, 64_u32.try_into().unwrap());
        let (b, r) = DivRem::div_rem(r, 16_u32.try_into().unwrap());
        let (c, d) = DivRem::div_rem(r, 4_u32.try_into().unwrap());
        out.append(a);
        out.append(b);
        out.append(c);
        out.append(d);
        sum += a + b + c + d;
    } else {
        out.append(byte);
        sum += byte;
    }
}

/// The `U` message digits of `Q` (RFC 8554 `coef`), and their sum.
fn q_digits<P, impl PP: HssParams<P>>(q: Hash) -> (Array<u32>, u32) {
    let mut out: Array<u32> = array![];
    let mut sum: u32 = 0;
    for w in q.span() {
        let (r, b0) = bounded_int_div_rem(*w, POW8_NZ);
        let r: u32 = upcast(r);
        let (r, b1) = bounded_int_div_rem(r, POW8_NZ);
        let r: u32 = upcast(r);
        let (b3, b2) = bounded_int_div_rem(r, POW8_NZ);
        push_byte_digits::<P>(upcast(b0), ref out, ref sum);
        push_byte_digits::<P>(upcast(b1), ref out, ref sum);
        push_byte_digits::<P>(upcast(b2), ref out, ref sum);
        push_byte_digits::<P>(upcast(b3), ref out, ref sum);
    }
    (out, sum)
}

/// The chain positions a signature reveals for `Q`, or `None` if `Q` violates the WOTS+C
/// encoding (digit sum other than `S`, or a nonzero digit among the last `Z`).
fn ots_digits<P, impl PP: HssParams<P>>(q: Hash) -> Option<Array<u32>> {
    let (digits, sum) = q_digits::<P>(q);
    if PP::WOTSC {
        if PP::Z == 0 {
            if sum != PP::S {
                return None;
            }
            return Some(digits);
        }
        let mut s = digits.span();
        let mut kept: Array<u32> = array![];
        let mut i: u32 = 0;
        while i != PP::P {
            kept.append(*s.pop_front().unwrap());
            i += 1;
        }
        // All of the sum must come from the kept digits, so the dropped ones are zero.
        let mut kept_sum: u32 = 0;
        for d in kept.span() {
            kept_sum += *d;
        }
        if kept_sum != PP::S || sum != kept_sum {
            return None;
        }
        return Some(kept);
    }
    // RFC 8554 checksum: Cksm = sum(top - a) << ls, read as two big-endian bytes.
    let cksm = (PP::U * PP::TOP - sum) * PP::LS_POW;
    let (c_hi, c_lo) = DivRem::div_rem(cksm, 256_u32.try_into().unwrap());
    let mut extra: Array<u32> = array![];
    let mut unused: u32 = 0;
    push_byte_digits::<P>(c_hi, ref extra, ref unused);
    push_byte_digits::<P>(c_lo, ref extra, ref unused);
    let mut digits = digits;
    let mut e = extra.span();
    let mut i: u32 = 0;
    while i != PP::V {
        digits.append(*e.pop_front().unwrap());
        i += 1;
    }
    Some(digits)
}

/// One LMS signature in felts, as read from a signature span: `C`, the `P` chain values
/// and the `h` authentication-path nodes. The leaf index travels separately.
#[derive(Drop)]
pub struct LmsSig {
    pub c: Hash,
    pub y: Span<felt252>,
    pub path: Span<felt252>,
}

/// Reads one LMS signature of tree height `h` from the front of `sig`:
/// `[C, y[0..P], path[0..h]]`. `None` if the span is too short or `C` is malformed.
pub fn read_sig<P, impl PP: HssParams<P>>(ref sig: Span<felt252>, h: u32) -> Option<LmsSig> {
    let c = decode(*sig.pop_front()?)?;
    if sig.len() < PP::P + h {
        return None;
    }
    let y = sig.slice(0, PP::P);
    let path = sig.slice(PP::P, h);
    sig = sig.slice(PP::P + h, sig.len() - PP::P - h);
    Some(LmsSig { c, y, path })
}

/// The LMS root a signature commits to (RFC 8554 Algorithm 6a, steps 3-4, and 4b) for
/// identifier `id`, leaf `local_q` of a tree with `pow_h` = 2^h leaves, and message words
/// `msg`. `None`
/// if a value is malformed or `Q` violates the encoding. The caller compares the result
/// with the trusted root.
pub fn lms_root<P, impl PP: HssParams<P>>(
    id: Hash, local_q: u32, pow_h: u32, s: @LmsSig, msg: Span<u32>,
) -> Option<Hash> {
    let [i0, i1, i2, i3] = id;
    let pre = Prefix { i0, i1, i2, i3, q: bswap(local_q), init: BoxTrait::new(BLAKE2S_256_INIT) };

    // Q = H(I || u32(q) || u16(D_MESG) || C || message).
    let [c0, c1, c2, c3] = *s.c;
    let mut payload: Array<u32> = array![c0, c1, c2, c3];
    for w in msg {
        payload.append(*w);
    }
    let q_hash = hash_prefixed(@pre, D_MESG, payload.span());
    let digits = ots_digits::<P>(q_hash)?;

    // Candidate OTS public key (Algorithm 4b): complete every chain and stream its end
    // straight into the shifted word stream of `I || u32(q) || u16(D_PBLC) || z[0..P]`.
    let mut words: Array<u32> = array![i0, i1, i2, i3, pre.q];
    let mut cur: B16 = D_PBLC;
    let mut ys = *s.y;
    let steps = STEP_J.span();
    let mut i: u32 = 0;
    for a in digits {
        let v = decode(*ys.pop_front().unwrap())?;
        push_value_shifted(ref words, ref cur, chain(@pre, steps, i, v, a, PP::TOP));
        i += 1;
    }
    words.append(upcast(cur));
    let k = absorb(@pre, words.span(), 22 + 16 * PP::P);

    // Leaf and authentication path (Algorithm 6a, step 4).
    let mut r: u32 = local_q + pow_h;
    let mut node = leaf(@pre, bswap(r), k);
    let mut path = *s.path;
    while let Some(p) = path.pop_front() {
        let sib = decode(*p)?;
        let (parent, bit) = DivRem::div_rem(r, 2_u32.try_into().unwrap());
        node =
            if bit == 1 {
                interior(@pre, bswap(parent), sib, node)
            } else {
                interior(@pre, bswap(parent), node, sib)
            };
        r = parent;
    }
    Some(node)
}

/// The message words of a child LMS public key `u32(type) || u32(otstype) || I || T[1]`
/// (40 bytes), which a parent signs in HSS (RFC 8554 Section 6.2).
pub fn child_pub_words<P, impl PP: HssParams<P>>(id: Hash, root: Hash) -> Array<u32> {
    let [i0, i1, i2, i3] = id;
    let [t0, t1, t2, t3] = root;
    array![PP::LMS_TYPE_BOT_LE, PP::OTS_TYPE_LE, i0, i1, i2, i3, t0, t1, t2, t3]
}
