//! LMS signature verification (RFC 8554 Algorithms 4b and 6a) for the NIST SP 800-208
//! SHAKE256/192 parameter sets in [`crate::params`], with the RFC 8554 checksum encoding.
//!
//! Every hash is SHAKE256/192 ([`crate::shake`]) of the RFC 8554 byte string (`u32`/`u16`/`u8`
//! big-endian):
//!
//! ```text
//! chain step   I || u32(q) || u16(i) || u8(j) || tmp                 47 bytes
//! OTS key      I || u32(q) || u16(D_PBLC) || z[0] || ... || z[p-1]    22 + 24 p bytes
//! message      I || u32(q) || u16(D_MESG) || C || message
//! leaf         I || u32(r) || u16(D_LEAF) || K                       46 bytes
//! interior     I || u32(r) || u16(D_INTR) || left || right           70 bytes
//! ```
//!
//! Felt transport. A Starknet signature is a list of felts, so each RFC 8554 field travels in
//! its own felt and the account rebuilds the exact byte string from them:
//!
//! - `q` and the two typecodes: the `u32` value;
//! - a 24-byte value (`C`, `y[i]`, a path node, a root): the integer `L0 * 2^128 + L1 * 2^64
//!   + L2`, where `Lk` is bytes `8k..8k+8` read little-endian (the Keccak lane order);
//! - the 16-byte identifier `I`: `L0 * 2^64 + L1` in the same way.
//!
//! The mapping between bytes and felts is one-to-one; a felt outside the range of its field is
//! rejected. The message is the 32-byte big-endian encoding of the transaction hash, followed
//! by any further bytes the account signs (given as whole lanes).

use corelib_imports::bounded_int::{
    AddHelper, BoundedInt, DivRemHelper, MulHelper, UnitInt, bounded_int_div_rem, downcast, upcast,
};
use corelib_imports::integer::{U128sFromFelt252Result, u128s_from_felt252};
use crate::params::LmsSet;
use crate::shake::{Hash, PAD_END, first24, shake192_padded, sponge};

/// The 16-byte LMS key pair identifier `I` as two little-endian lanes.
#[derive(Copy, Drop, PartialEq, Debug)]
pub struct Id {
    pub i0: u64,
    pub i1: u64,
}

/// `u16(D)` for the RFC 8554 domain separators, placed at bytes 4..6 of the third lane of a
/// hash input (both bytes equal, so the byte order does not matter).
pub(crate) const D_PBLC: u64 = 0x808000000000;
pub(crate) const D_MESG: u64 = 0x818100000000;
const D_LEAF: u64 = 0x828200000000;
const D_INTR: u64 = 0x838300000000;

type B8 = BoundedInt<0, 0xff>;
type B16 = BoundedInt<0, 0xffff>;
pub(crate) type B48 = BoundedInt<0, 0xffffffffffff>;
type B56 = BoundedInt<0, 0xffffffffffffff>;
type B64 = BoundedInt<0, 0xffffffffffffffff>;
type Pow8 = UnitInt<0x100>;
type Pow16 = UnitInt<0x10000>;
type Pow48 = UnitInt<0x1000000000000>;
type Pow56 = UnitInt<0x100000000000000>;
type Pow64 = UnitInt<0x10000000000000000>;
type Shl48 = BoundedInt<0, 0xffff000000000000>;
type Shl56 = BoundedInt<0, 0xff00000000000000>;
const POW8_NZ: NonZero<Pow8> = 0x100;
const POW16_NZ: NonZero<Pow16> = 0x10000;
const POW64_NZ: NonZero<Pow64> = 0x10000000000000000;
const POW48_U: Pow48 = 0x1000000000000;
const POW56_U: Pow56 = 0x100000000000000;

impl DivRemU64ByPow8 of DivRemHelper<u64, Pow8> {
    type DivT = B56;
    type RemT = B8;
}
impl DivRemU64ByPow16 of DivRemHelper<u64, Pow16> {
    type DivT = B48;
    type RemT = B16;
}
impl DivRemU128ByPow64 of DivRemHelper<u128, Pow64> {
    type DivT = B64;
    type RemT = B64;
}
impl MulB16ByPow48 of MulHelper<B16, Pow48> {
    type Result = Shl48;
}
impl MulB8ByPow56 of MulHelper<B8, Pow56> {
    type Result = Shl56;
}
impl AddShl48B48 of AddHelper<B48, Shl48> {
    type Result = B64;
}
impl AddShl56B56 of AddHelper<B56, Shl56> {
    type Result = B64;
}
extern fn bounded_int_add<Lhs, Rhs, impl H: AddHelper<Lhs, Rhs>>(
    lhs: Lhs, rhs: Rhs,
) -> H::Result nopanic;
extern fn bounded_int_mul<Lhs, Rhs, impl H: MulHelper<Lhs, Rhs>>(
    lhs: Lhs, rhs: Rhs,
) -> H::Result nopanic;

/// `lo + hi * 2^56` for a low part below 2^56 and a byte `hi`.
#[inline(always)]
fn join56(lo: B56, hi: B8) -> u64 {
    upcast(bounded_int_add(lo, bounded_int_mul(hi, POW56_U)))
}

/// `lo + hi * 2^48` for a low part below 2^48 and a 16-bit `hi`.
#[inline(always)]
fn join48(lo: B48, hi: B16) -> u64 {
    upcast(bounded_int_add(lo, bounded_int_mul(hi, POW48_U)))
}

/// Decodes a 24-byte value felt (`L0 * 2^128 + L1 * 2^64 + L2`). Panics with "invalid value
/// encoding" if the felt is not below 2^192.
pub fn decode(f: felt252) -> Hash {
    match u128s_from_felt252(f) {
        U128sFromFelt252Result::Narrow(lo) => {
            let (l1, l2) = bounded_int_div_rem(lo, POW64_NZ);
            [0, upcast(l1), upcast(l2)]
        },
        U128sFromFelt252Result::Wide((
            hi, lo,
        )) => {
            let l0: u64 = match hi.try_into() {
                Some(v) => v,
                None => panic!("invalid value encoding"),
            };
            let (l1, l2) = bounded_int_div_rem(lo, POW64_NZ);
            [l0, upcast(l1), upcast(l2)]
        },
    }
}

/// Encodes a 24-byte value as its felt (the inverse of [`decode`]).
pub fn encode(h: Hash) -> felt252 {
    let [l0, l1, l2] = h;
    let l0: felt252 = l0.into();
    let l1: felt252 = l1.into();
    let l2: felt252 = l2.into();
    l0 * 0x100000000000000000000000000000000 + l1 * 0x10000000000000000 + l2
}

/// Decodes a 16-byte identifier felt (`L0 * 2^64 + L1`). Panics with "invalid value
/// encoding" if the felt is not below 2^128.
pub fn decode_id(f: felt252) -> Id {
    match u128s_from_felt252(f) {
        U128sFromFelt252Result::Narrow(v) => {
            let (i0, i1) = bounded_int_div_rem(v, POW64_NZ);
            Id { i0: upcast(i0), i1: upcast(i1) }
        },
        U128sFromFelt252Result::Wide(_) => panic!("invalid value encoding"),
    }
}

/// The little-endian lane holding the big-endian bytes of `x` in its low four bytes:
/// `u32(x)` as Keccak reads it.
pub fn bswap32(x: u32) -> u64 {
    let (r, b3) = DivRem::div_rem(x, 0x100_u32.try_into().unwrap());
    let (r, b2) = DivRem::div_rem(r, 0x100_u32.try_into().unwrap());
    let (b0, b1) = DivRem::div_rem(r, 0x100_u32.try_into().unwrap());
    let v = b0 + b1 * 0x100 + b2 * 0x10000 + b3 * 0x1000000;
    v.into()
}

/// The little-endian lane of the eight big-endian bytes of `x`.
fn bswap64(x: u64) -> u64 {
    let mut v = x;
    let mut out: u64 = 0;
    let mut k = 0;
    while k != 8 {
        let (q, b) = DivRem::div_rem(v, 0x100_u64.try_into().unwrap());
        out = out * 0x100 + b;
        v = q;
        k += 1;
    }
    out
}

/// The four lanes of the 32-byte big-endian encoding of `tx_hash`.
pub fn tx_lanes(tx_hash: felt252) -> [u64; 4] {
    let v: u256 = tx_hash.into();
    let (a, b) = DivRem::div_rem(v.high, 0x10000000000000000_u128.try_into().unwrap());
    let (c, d) = DivRem::div_rem(v.low, 0x10000000000000000_u128.try_into().unwrap());
    [
        bswap64(a.try_into().unwrap()), bswap64(b.try_into().unwrap()),
        bswap64(c.try_into().unwrap()), bswap64(d.try_into().unwrap()),
    ]
}

/// The lane `u32(lms_type) || u32(ots_type)`.
pub fn typecode_lane(lms_type: u32, ots_type: u32) -> u64 {
    bswap32(lms_type) + bswap32(ots_type) * 0x100000000
}

/// Appends the 8-byte lane `v` to a stream that sits 6 bytes past a lane boundary; `cur`
/// holds those 6 pending bytes.
#[inline(always)]
pub(crate) fn push(ref out: Array<u64>, ref cur: B48, v: u64) {
    let (hi, lo) = bounded_int_div_rem(v, POW16_NZ);
    out.append(join48(cur, lo));
    cur = hi;
}

/// Appends a 24-byte value to a stream 6 bytes past a lane boundary.
#[inline(always)]
pub(crate) fn push_hash(ref out: Array<u64>, ref cur: B48, h: Hash) {
    let [a, b, c] = h;
    push(ref out, ref cur, a);
    push(ref out, ref cur, b);
    push(ref out, ref cur, c);
}

/// The first 22 bytes `I || u32(x) || u16(D)`: two whole lanes and 6 pending bytes.
#[inline(always)]
pub(crate) fn header(id: @Id, x_lane: u64, d: u64) -> (Array<u64>, B48) {
    let cur: B48 = downcast(x_lane + d).unwrap();
    (array![*id.i0, *id.i1], cur)
}

/// One chain step `H(I || u32(q) || u16(i) || u8(j) || tmp)` (47 bytes, one block). `base`
/// holds bytes 16..23 of the input, `u32(q) || u16(i) || u8(j)`, as a lane below 2^56.
#[inline(always)]
fn chain_step(id: @Id, base: B56, t: Hash) -> Hash {
    let [t0, t1, t2] = t;
    let (h0, l0) = bounded_int_div_rem(t0, POW8_NZ);
    let (h1, l1) = bounded_int_div_rem(t1, POW8_NZ);
    let (h2, l2) = bounded_int_div_rem(t2, POW8_NZ);
    let domain: B8 = 0x1f;
    let lanes = array![
        *id.i0, *id.i1, join56(base, l0), join56(h0, l1), join56(h1, l2), join56(h2, domain), 0, 0,
        0, 0, 0, 0, 0, 0, 0, 0, PAD_END,
    ];
    first24(sponge(lanes.span()))
}

/// Completes chain `i` from position `start` to `top` (RFC 8554 Algorithm 4b, step 3).
/// `q_lane` is `u32(q)` as a lane.
fn chain(id: @Id, q_lane: u64, i: u32, v: Hash, start: u32, top: u32) -> Hash {
    let i64: u64 = i.into();
    let base_i = q_lane + i64 * 0x10000000000;
    let mut t = v;
    let mut j = start;
    while j != top {
        let j64: u64 = j.into();
        let base: B56 = downcast(base_i + j64 * 0x1000000000000).unwrap();
        t = chain_step(id, base, t);
        j += 1;
    }
    t
}

/// Appends the digits of one byte, most significant first, for `w`-bit digits, and adds
/// `2^w - 1 - digit` for each to `cks`.
fn push_byte_digits<S, impl P: LmsSet<S>>(byte: u32, ref out: Array<u32>, ref cks: u32) {
    if P::W == 1 {
        let (d7, r) = DivRem::div_rem(byte, NZ128);
        let (d6, r) = DivRem::div_rem(r, NZ64);
        let (d5, r) = DivRem::div_rem(r, NZ32);
        let (d4, r) = DivRem::div_rem(r, NZ16);
        let (d3, r) = DivRem::div_rem(r, NZ8);
        let (d2, r) = DivRem::div_rem(r, NZ4);
        let (d1, d0) = DivRem::div_rem(r, NZ2);
        out.append(d7);
        out.append(d6);
        out.append(d5);
        out.append(d4);
        out.append(d3);
        out.append(d2);
        out.append(d1);
        out.append(d0);
        cks += 8 - d7 - d6 - d5 - d4 - d3 - d2 - d1 - d0;
    } else if P::W == 2 {
        let (a, r) = DivRem::div_rem(byte, NZ64);
        let (b, r) = DivRem::div_rem(r, NZ16);
        let (c, d) = DivRem::div_rem(r, NZ4);
        out.append(a);
        out.append(b);
        out.append(c);
        out.append(d);
        cks += 12 - a - b - c - d;
    } else {
        let (h, l) = DivRem::div_rem(byte, NZ16);
        out.append(h);
        out.append(l);
        cks += 30 - h - l;
    }
}

const NZ2: NonZero<u32> = 2;
const NZ4: NonZero<u32> = 4;
const NZ8: NonZero<u32> = 8;
const NZ16: NonZero<u32> = 16;
const NZ32: NonZero<u32> = 32;
const NZ64: NonZero<u32> = 64;
const NZ128: NonZero<u32> = 128;
const NZ256: NonZero<u32> = 256;
const NZ256_64: NonZero<u64> = 256;

/// The `p` chain positions a signature reveals for `Q`: `coef(Q || Cksm(Q), i, w)` for
/// `i < p` (RFC 8554 Algorithm 4b, step 3).
pub fn ots_digits<S, impl P: LmsSet<S>>(q: Hash) -> Array<u32> {
    let mut out: Array<u32> = array![];
    let mut cks: u32 = 0;
    for lane in q.span() {
        let mut v: u64 = *lane;
        let mut k = 0;
        while k != 8 {
            let (r, b) = DivRem::div_rem(v, NZ256_64);
            let b: u32 = b.try_into().unwrap();
            push_byte_digits::<S>(b, ref out, ref cks);
            v = r;
            k += 1;
        }
    }
    // Cksm(Q) << ls as two big-endian bytes; its first v digits.
    let c = cks * P::LS_POW;
    let (c_hi, c_lo) = DivRem::div_rem(c, NZ256);
    let mut extra: Array<u32> = array![];
    let mut unused: u32 = 0;
    push_byte_digits::<S>(c_hi, ref extra, ref unused);
    push_byte_digits::<S>(c_lo, ref extra, ref unused);
    let mut e = extra.span();
    let mut i = 0;
    while i != P::V {
        out.append(*e.pop_front().unwrap());
        i += 1;
    }
    out
}

/// One LMS signature as read from the felts `[q, ots_type, C, y[0..p], lms_type,
/// path[0..h]]`.
#[derive(Drop)]
pub struct LmsSig {
    /// The leaf index `q`.
    pub q: u32,
    /// The randomizer `C`.
    pub c: Hash,
    /// The `p` chain values, still felt-encoded.
    pub y: Span<felt252>,
    /// The `h` authentication path nodes, still felt-encoded.
    pub path: Span<felt252>,
}

/// Number of felts in one LMS signature of set `S`.
pub fn sig_felts<S, impl P: LmsSet<S>>() -> u32 {
    P::P + P::H + 4
}

/// Reads one LMS signature of set `S` from the front of `sig`. Panics with "wrong LM-OTS
/// typecode", "wrong LMS typecode", "leaf index out of range", "invalid value encoding" or
/// "invalid signature length".
pub fn read_sig<S, impl P: LmsSet<S>>(ref sig: Span<felt252>) -> LmsSig {
    assert!(sig.len() >= sig_felts::<S>(), "invalid signature length");
    let q: u32 = match (*sig.pop_front().unwrap()).try_into() {
        Some(q) => q,
        None => panic!("leaf index out of range"),
    };
    assert!(q < P::POW_H, "leaf index out of range");
    let ots_type = *sig.pop_front().unwrap();
    assert!(ots_type == P::OTS_TYPE.into(), "wrong LM-OTS typecode");
    let c = decode(*sig.pop_front().unwrap());
    let y = sig.slice(0, P::P);
    let lms_type = *sig.at(P::P);
    assert!(lms_type == P::LMS_TYPE.into(), "wrong LMS typecode");
    let path = sig.slice(P::P + 1, P::H);
    sig = sig.slice(P::P + 1 + P::H, sig.len() - P::P - 1 - P::H);
    LmsSig { q, c, y, path }
}

/// The root that `s` commits to under identifier `id` for the message given as whole lanes
/// (RFC 8554 Algorithm 6a steps 3-4 and Algorithm 4b). The caller compares it with the
/// trusted root `T[1]`. Panics with "invalid value encoding" on a malformed value felt.
pub fn lms_root<S, impl P: LmsSet<S>>(id: @Id, s: @LmsSig, msg: Span<u64>) -> Hash {
    let q_lane = bswap32(*s.q);

    // Q = H(I || u32(q) || u16(D_MESG) || C || message).
    let (mut lanes, mut cur) = header(id, q_lane, D_MESG);
    push_hash(ref lanes, ref cur, *s.c);
    for m in msg {
        push(ref lanes, ref cur, *m);
    }
    let q_hash = shake192_padded(lanes, upcast(cur), 6);
    let digits = ots_digits::<S>(q_hash);

    // Candidate OTS public key: complete every chain and stream its end into
    // I || u32(q) || u16(D_PBLC) || z[0] || ... || z[p-1].
    let (mut lanes, mut cur) = header(id, q_lane, D_PBLC);
    let mut ys = *s.y;
    let mut i: u32 = 0;
    for a in digits {
        let v = decode(*ys.pop_front().unwrap());
        let z = if a == P::TOP {
            v
        } else {
            chain(id, q_lane, i, v, a, P::TOP)
        };
        push_hash(ref lanes, ref cur, z);
        i += 1;
    }
    let k = shake192_padded(lanes, upcast(cur), 6);
    leaf_to_root::<S>(id, *s.q, k, *s.path)
}

/// The root from the OTS public key hash `k` of leaf `q` and its authentication path (RFC
/// 8554 Algorithm 6a, step 4).
pub(crate) fn leaf_to_root<S, impl P: LmsSet<S>>(
    id: @Id, q: u32, k: Hash, path: Span<felt252>,
) -> Hash {
    // Leaf and authentication path.
    let mut r: u32 = q + P::POW_H;
    let (mut lanes, mut cur) = header(id, node_lane::<S>(r), D_LEAF);
    push_hash(ref lanes, ref cur, k);
    let mut node = shake192_padded(lanes, upcast(cur), 6);
    let mut path = path;
    while let Some(p) = path.pop_front() {
        let sib = decode(*p);
        let (parent, bit) = DivRem::div_rem(r, 2_u32.try_into().unwrap());
        let (mut lanes, mut cur) = header(id, node_lane::<S>(parent), D_INTR);
        if bit == 1 {
            push_hash(ref lanes, ref cur, sib);
            push_hash(ref lanes, ref cur, node);
        } else {
            push_hash(ref lanes, ref cur, node);
            push_hash(ref lanes, ref cur, sib);
        }
        node = shake192_padded(lanes, upcast(cur), 6);
        r = parent;
    }
    node
}

/// `u32(r)` as a lane for a tree node `r`: a node below 256 is one byte, the fourth.
fn node_lane<S, impl P: LmsSet<S>>(r: u32) -> u64 {
    if P::H < 8 {
        let r: u64 = r.into();
        r * 0x1000000
    } else {
        bswap32(r)
    }
}

/// The six lanes of an LMS public key of set `S`, `u32(lms_type) || u32(ots_type) || I ||
/// T[1]` (48 bytes): the message a parent signs in HSS (RFC 8554 Section 6.2) and the
/// ratchet's committed next key.
pub fn pub_lanes<S, impl P: LmsSet<S>>(id: Id, root: Hash) -> [u64; 6] {
    let [t0, t1, t2] = root;
    [typecode_lane(P::LMS_TYPE, P::OTS_TYPE), id.i0, id.i1, t0, t1, t2]
}
