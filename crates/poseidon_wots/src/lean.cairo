//! Lean BLAKE2s key bank verification (NON-STANDARD). The same structure as the Poseidon
//! bank (`bank.cairo`): WOTS+C keys with 32 four-bit chains and digit sum 300, banks of 1,024
//! keys, a top tree. Every hash is one BLAKE2s-256 call on a 64-byte message, truncated to 16
//! bytes, so each chain step and tree node is a single BLAKE2s compression with no byte
//! shuffling. Reference signer: `reference/poseidon_bank/lbank_ref.py`.
//!
//! ```text
//! chain step j   BLAKE2s(v || seed || adrs || u32(j) || 0^12)
//! tree node      BLAKE2s(left || right || seed || adrs)
//! leaf           BLAKE2s(seed || adrs_pk || 0^32 || top_0 || ... || top_31)    9 blocks
//! pay message    BLAKE2s(TAG_PAY || seed || bank_root || u32(b) u32(q) 0^8 || tx_hash)
//! top message    BLAKE2s(TAG_TOP || seed || top_root || u32(b) 0^12 || bank_root)
//! digest         BLAKE2s(m || seed || u64(C) 0^8 || TAG_Q)
//! adrs           [layer << 24 | type << 16, tree, keypair or node index, chain or height]
//! ```
//!
//! A 16-byte value is four little-endian `u32` words; on the wire it is one felt, the integer
//! `w0 + w1 * 2^32 + w2 * 2^64 + w3 * 2^96`.

use core::blake::{blake2s_compress, blake2s_finalize};
use corelib_imports::bounded_int::{BoundedInt, DivRemHelper, UnitInt, bounded_int_div_rem, upcast};
use corelib_imports::integer::{U128sFromFelt252Result, u128s_from_felt252};

/// A 16-byte value as four little-endian words.
pub type V = [u32; 4];

/// BLAKE2s-256 initial state (IV with the parameter word for a 32-byte digest).
const INIT: [u32; 8] = [
    0x6B08E647, 0xBB67AE85, 0x3C6EF372, 0xA54FF53A, 0x510E527F, 0x9B05688C, 0x1F83D9AB, 0x5BE0CD19,
];
/// `"PQ-LeanBank-pay\0"`, `"PQ-LeanBank-top\0"` and `"PQ-LeanBank-dig\0"` as words.
const TAG_PAY: V = [0x4c2d5150, 0x426e6165, 0x2d6b6e61, 0x796170];
const TAG_TOP: V = [0x4c2d5150, 0x426e6165, 0x2d6b6e61, 0x706f74];
const TAG_Q: V = [0x4c2d5150, 0x426e6165, 0x2d6b6e61, 0x676964];
/// `layer << 24 | type << 16` for the address types used (type 0 chain, 1 key, 2 node).
const A0_BANK_HASH: u32 = 0x0;
const A0_BANK_PK: u32 = 0x10000;
const A0_BANK_TREE: u32 = 0x20000;
const A0_TOP_HASH: u32 = 0x1000000;
const A0_TOP_PK: u32 = 0x1010000;
const A0_TOP_TREE: u32 = 0x1020000;

type W32 = BoundedInt<0, 0xffffffff>;
type Q96 = BoundedInt<0, 0xffffffffffffffffffffffff>;
type Q64 = BoundedInt<0, 0xffffffffffffffff>;
type B8 = BoundedInt<0, 0xff>;
type B16 = BoundedInt<0, 0xffff>;
type B24 = BoundedInt<0, 0xffffff>;
type Nib = BoundedInt<0, 15>;
type Half = BoundedInt<0, 0x7fffffff>;
type Bit = BoundedInt<0, 1>;
type Quarter = BoundedInt<0, 0x3fffffff>;
type Two = BoundedInt<0, 3>;
const NZ_POW32: NonZero<UnitInt<0x100000000>> = 0x100000000;
const NZ_POW8: NonZero<UnitInt<0x100>> = 0x100;
const NZ_NIB: NonZero<UnitInt<16>> = 16;
const NZ2: NonZero<UnitInt<2>> = 2;
const NZ4: NonZero<UnitInt<4>> = 4;
impl DivRemU128ByPow32 of DivRemHelper<u128, UnitInt<0x100000000>> {
    type DivT = Q96;
    type RemT = W32;
}
impl DivRemQ96ByPow32 of DivRemHelper<Q96, UnitInt<0x100000000>> {
    type DivT = Q64;
    type RemT = W32;
}
impl DivRemQ64ByPow32 of DivRemHelper<Q64, UnitInt<0x100000000>> {
    type DivT = W32;
    type RemT = W32;
}
impl DivRemU32ByPow8 of DivRemHelper<u32, UnitInt<0x100>> {
    type DivT = B24;
    type RemT = B8;
}
impl DivRemB24ByPow8 of DivRemHelper<B24, UnitInt<0x100>> {
    type DivT = B16;
    type RemT = B8;
}
impl DivRemB16ByPow8 of DivRemHelper<B16, UnitInt<0x100>> {
    type DivT = B8;
    type RemT = B8;
}
impl DivRemB8By16 of DivRemHelper<B8, UnitInt<16>> {
    type DivT = Nib;
    type RemT = Nib;
}
impl DivRemU32By2 of DivRemHelper<u32, UnitInt<2>> {
    type DivT = Half;
    type RemT = Bit;
}
impl DivRemU32By4 of DivRemHelper<u32, UnitInt<4>> {
    type DivT = Quarter;
    type RemT = Two;
}

/// Splits a felt below 2^128 into four little-endian words; `None` otherwise.
pub fn decode(f: felt252) -> Option<V> {
    let v = match u128s_from_felt252(f) {
        U128sFromFelt252Result::Narrow(v) => v,
        U128sFromFelt252Result::Wide(_) => { return None; },
    };
    Some(split128(v))
}

#[inline(always)]
fn split128(v: u128) -> V {
    let (q, w0) = bounded_int_div_rem(v, NZ_POW32);
    let (q, w1) = bounded_int_div_rem(q, NZ_POW32);
    let (w3, w2) = bounded_int_div_rem(q, NZ_POW32);
    [upcast(w0), upcast(w1), upcast(w2), upcast(w3)]
}

/// The felt `w0 + w1 * 2^32 + w2 * 2^64 + w3 * 2^96` of a value.
pub fn encode(v: V) -> felt252 {
    let [w0, w1, w2, w3] = v;
    w0.into()
        + w1.into() * 0x100000000
        + w2.into() * 0x10000000000000000
        + w3.into() * 0x1000000000000000000000000
}

/// BLAKE2s-256 of one 64-byte block, first 16 bytes.
#[inline(always)]
fn h64(b: [u32; 16]) -> V {
    let [o0, o1, o2, o3, _, _, _, _] = blake2s_finalize(BoxTrait::new(INIT), 64, BoxTrait::new(b))
        .unbox();
    [o0, o1, o2, o3]
}

/// Chain step `j` of the chain whose address is `a`.
#[inline(always)]
fn f(v: V, s: @V, a: @V, j: u32) -> V {
    let [v0, v1, v2, v3] = v;
    let [s0, s1, s2, s3] = *s;
    let [a0, a1, a2, a3] = *a;
    h64([v0, v1, v2, v3, s0, s1, s2, s3, a0, a1, a2, a3, j, 0, 0, 0])
}

/// Completes a chain from position `d` to the top (15): one compression per step.
#[inline(always)]
fn walk(v: V, s: @V, a: @V, d: u32) -> V {
    match d {
        0 => {
            let v = f(v, s, a, 0);
            let v = f(v, s, a, 1);
            let v = f(v, s, a, 2);
            let v = f(v, s, a, 3);
            let v = f(v, s, a, 4);
            let v = f(v, s, a, 5);
            let v = f(v, s, a, 6);
            let v = f(v, s, a, 7);
            let v = f(v, s, a, 8);
            let v = f(v, s, a, 9);
            let v = f(v, s, a, 10);
            let v = f(v, s, a, 11);
            let v = f(v, s, a, 12);
            let v = f(v, s, a, 13);
            let v = f(v, s, a, 14);
            v
        },
        1 => {
            let v = f(v, s, a, 1);
            let v = f(v, s, a, 2);
            let v = f(v, s, a, 3);
            let v = f(v, s, a, 4);
            let v = f(v, s, a, 5);
            let v = f(v, s, a, 6);
            let v = f(v, s, a, 7);
            let v = f(v, s, a, 8);
            let v = f(v, s, a, 9);
            let v = f(v, s, a, 10);
            let v = f(v, s, a, 11);
            let v = f(v, s, a, 12);
            let v = f(v, s, a, 13);
            let v = f(v, s, a, 14);
            v
        },
        2 => {
            let v = f(v, s, a, 2);
            let v = f(v, s, a, 3);
            let v = f(v, s, a, 4);
            let v = f(v, s, a, 5);
            let v = f(v, s, a, 6);
            let v = f(v, s, a, 7);
            let v = f(v, s, a, 8);
            let v = f(v, s, a, 9);
            let v = f(v, s, a, 10);
            let v = f(v, s, a, 11);
            let v = f(v, s, a, 12);
            let v = f(v, s, a, 13);
            let v = f(v, s, a, 14);
            v
        },
        3 => {
            let v = f(v, s, a, 3);
            let v = f(v, s, a, 4);
            let v = f(v, s, a, 5);
            let v = f(v, s, a, 6);
            let v = f(v, s, a, 7);
            let v = f(v, s, a, 8);
            let v = f(v, s, a, 9);
            let v = f(v, s, a, 10);
            let v = f(v, s, a, 11);
            let v = f(v, s, a, 12);
            let v = f(v, s, a, 13);
            let v = f(v, s, a, 14);
            v
        },
        4 => {
            let v = f(v, s, a, 4);
            let v = f(v, s, a, 5);
            let v = f(v, s, a, 6);
            let v = f(v, s, a, 7);
            let v = f(v, s, a, 8);
            let v = f(v, s, a, 9);
            let v = f(v, s, a, 10);
            let v = f(v, s, a, 11);
            let v = f(v, s, a, 12);
            let v = f(v, s, a, 13);
            let v = f(v, s, a, 14);
            v
        },
        5 => {
            let v = f(v, s, a, 5);
            let v = f(v, s, a, 6);
            let v = f(v, s, a, 7);
            let v = f(v, s, a, 8);
            let v = f(v, s, a, 9);
            let v = f(v, s, a, 10);
            let v = f(v, s, a, 11);
            let v = f(v, s, a, 12);
            let v = f(v, s, a, 13);
            let v = f(v, s, a, 14);
            v
        },
        6 => {
            let v = f(v, s, a, 6);
            let v = f(v, s, a, 7);
            let v = f(v, s, a, 8);
            let v = f(v, s, a, 9);
            let v = f(v, s, a, 10);
            let v = f(v, s, a, 11);
            let v = f(v, s, a, 12);
            let v = f(v, s, a, 13);
            let v = f(v, s, a, 14);
            v
        },
        7 => {
            let v = f(v, s, a, 7);
            let v = f(v, s, a, 8);
            let v = f(v, s, a, 9);
            let v = f(v, s, a, 10);
            let v = f(v, s, a, 11);
            let v = f(v, s, a, 12);
            let v = f(v, s, a, 13);
            let v = f(v, s, a, 14);
            v
        },
        8 => {
            let v = f(v, s, a, 8);
            let v = f(v, s, a, 9);
            let v = f(v, s, a, 10);
            let v = f(v, s, a, 11);
            let v = f(v, s, a, 12);
            let v = f(v, s, a, 13);
            let v = f(v, s, a, 14);
            v
        },
        9 => {
            let v = f(v, s, a, 9);
            let v = f(v, s, a, 10);
            let v = f(v, s, a, 11);
            let v = f(v, s, a, 12);
            let v = f(v, s, a, 13);
            let v = f(v, s, a, 14);
            v
        },
        10 => {
            let v = f(v, s, a, 10);
            let v = f(v, s, a, 11);
            let v = f(v, s, a, 12);
            let v = f(v, s, a, 13);
            let v = f(v, s, a, 14);
            v
        },
        11 => {
            let v = f(v, s, a, 11);
            let v = f(v, s, a, 12);
            let v = f(v, s, a, 13);
            let v = f(v, s, a, 14);
            v
        },
        12 => {
            let v = f(v, s, a, 12);
            let v = f(v, s, a, 13);
            let v = f(v, s, a, 14);
            v
        },
        13 => {
            let v = f(v, s, a, 13);
            let v = f(v, s, a, 14);
            v
        },
        14 => {
            let v = f(v, s, a, 14);
            v
        },
        15 => v,
        _ => panic!("digit out of range"),
    }
}

/// The two chains of digest byte `byte` (low nibble first). Returns their tops.
#[inline(always)]
fn byte_chains(
    byte: B8,
    ref ys: Span<felt252>,
    s: @V,
    a0: u32,
    tree: u32,
    q: u32,
    ref i: u32,
    ref sum: felt252,
) -> Option<(V, V)> {
    let (hi, lo) = bounded_int_div_rem(byte, NZ_NIB);
    sum += upcast::<_, felt252>(lo) + upcast(hi);
    let ya = decode(*ys.pop_front()?)?;
    let ta = walk(ya, s, @[a0, tree, q, i], upcast(lo));
    let yb = decode(*ys.pop_front()?)?;
    let tb = walk(yb, s, @[a0, tree, q, i + 1], upcast(hi));
    i += 2;
    Some((ta, tb))
}

/// Chains `8t .. 8t + 8` for digest word `w`, absorbed as two blocks of four tops.
#[inline(always)]
fn word_chains(
    w: u32,
    ref ys: Span<felt252>,
    s: @V,
    a0: u32,
    tree: u32,
    q: u32,
    ref i: u32,
    ref sum: felt252,
    ref st: Box<[u32; 8]>,
    ref count: u32,
    last: bool,
) -> Option<()> {
    let (q1, b0) = bounded_int_div_rem(w, NZ_POW8);
    let (q2, b1) = bounded_int_div_rem(q1, NZ_POW8);
    let (b3, b2) = bounded_int_div_rem(q2, NZ_POW8);
    let (t0, t1) = byte_chains(b0, ref ys, s, a0, tree, q, ref i, ref sum)?;
    let (t2, t3) = byte_chains(b1, ref ys, s, a0, tree, q, ref i, ref sum)?;
    let [x0, x1, x2, x3] = t0;
    let [x4, x5, x6, x7] = t1;
    let [x8, x9, x10, x11] = t2;
    let [x12, x13, x14, x15] = t3;
    count += 64;
    st =
        blake2s_compress(
            st,
            count,
            BoxTrait::new([x0, x1, x2, x3, x4, x5, x6, x7, x8, x9, x10, x11, x12, x13, x14, x15]),
        );
    let (t4, t5) = byte_chains(b2, ref ys, s, a0, tree, q, ref i, ref sum)?;
    let (t6, t7) = byte_chains(b3, ref ys, s, a0, tree, q, ref i, ref sum)?;
    let [x0, x1, x2, x3] = t4;
    let [x4, x5, x6, x7] = t5;
    let [x8, x9, x10, x11] = t6;
    let [x12, x13, x14, x15] = t7;
    count += 64;
    let block = BoxTrait::new(
        [x0, x1, x2, x3, x4, x5, x6, x7, x8, x9, x10, x11, x12, x13, x14, x15],
    );
    st = if last {
        blake2s_finalize(st, count, block)
    } else {
        blake2s_compress(st, count, block)
    };
    Some(())
}

/// Rebuilds a key's leaf from its 32 chain values (consumed from `ys`) for digest `qd`.
/// `None` if a value is not below 2^128 or the digits do not sum to 300.
fn leaf(
    s: @V, a0_hash: u32, a0_pk: u32, tree: u32, q: u32, qd: V, ref ys: Span<felt252>,
) -> Option<V> {
    let [s0, s1, s2, s3] = *s;
    let mut st = blake2s_compress(
        BoxTrait::new(INIT),
        64,
        BoxTrait::new([s0, s1, s2, s3, a0_pk, tree, q, 0, 0, 0, 0, 0, 0, 0, 0, 0]),
    );
    let mut count: u32 = 64;
    let mut i: u32 = 0;
    let mut sum: felt252 = 0;
    let [w0, w1, w2, w3] = qd;
    let mut words = array![w0, w1, w2, w3].span();
    while let Some(w) = words.pop_front() {
        let last = words.len() == 0;
        word_chains(*w, ref ys, s, a0_hash, tree, q, ref i, ref sum, ref st, ref count, last)?;
    }
    if sum != 300 {
        return None;
    }
    let [o0, o1, o2, o3, _, _, _, _] = st.unbox();
    Some([o0, o1, o2, o3])
}

/// Climbs `height` levels from leaf `q` (path nodes consumed from `path`).
fn climb(
    s: @V, a0_tree: u32, tree: u32, q: u32, leaf: V, height: u32, ref path: Span<felt252>,
) -> Option<V> {
    let [s0, s1, s2, s3] = *s;
    let mut node = leaf;
    let mut idx = q;
    let mut h: u32 = 1;
    while h != height + 1 {
        let sib = decode(*path.pop_front()?)?;
        let (parent, bit) = bounded_int_div_rem(idx, NZ2);
        let parent: u32 = upcast(parent);
        let (l, r) = if upcast::<_, felt252>(bit) == 0 {
            (node, sib)
        } else {
            (sib, node)
        };
        let [l0, l1, l2, l3] = l;
        let [r0, r1, r2, r3] = r;
        node = h64([l0, l1, l2, l3, r0, r1, r2, r3, s0, s1, s2, s3, a0_tree, tree, parent, h]);
        idx = parent;
        h += 1;
    }
    Some(node)
}

/// The tx hash as eight little-endian words (its 32 little-endian bytes).
#[inline(always)]
fn msg_words(msg: felt252) -> (V, V) {
    let v: u256 = msg.into();
    (split128(v.low), split128(v.high))
}

/// The digest of message hash `m` with grind counter `c` (below 2^64; returns `None` above).
fn digest(m: V, s: @V, c: felt252) -> Option<V> {
    let c: u64 = c.try_into()?;
    let (c_hi, c_lo) = DivRem::div_rem(c, 0x100000000_u64.try_into().unwrap());
    let [m0, m1, m2, m3] = m;
    let [s0, s1, s2, s3] = *s;
    let [t0, t1, t2, t3] = TAG_Q;
    Some(
        h64(
            [
                m0, m1, m2, m3, s0, s1, s2, s3, c_lo.try_into().unwrap(), c_hi.try_into().unwrap(),
                0, 0, t0, t1, t2, t3,
            ],
        ),
    )
}

/// The root a payment signature `[C, y[0..32], path[0..10]]` (consumed from `sig`) implies
/// for key `q` of bank `b` under `bank_root`, signing `msg`. `None` if malformed.
pub fn pay_root(
    s: @V, bank_root: V, b: u32, q: u32, msg: felt252, c: felt252, ref sig: Span<felt252>,
) -> Option<V> {
    let [s0, s1, s2, s3] = *s;
    let [p0, p1, p2, p3] = TAG_PAY;
    let [r0, r1, r2, r3] = bank_root;
    let st = blake2s_compress(
        BoxTrait::new(INIT),
        64,
        BoxTrait::new([p0, p1, p2, p3, s0, s1, s2, s3, r0, r1, r2, r3, b, q, 0, 0]),
    );
    let ([m0, m1, m2, m3], [m4, m5, m6, m7]) = msg_words(msg);
    let [o0, o1, o2, o3, _, _, _, _] = blake2s_finalize(
        st, 96, BoxTrait::new([m0, m1, m2, m3, m4, m5, m6, m7, 0, 0, 0, 0, 0, 0, 0, 0]),
    )
        .unbox();
    let qd = digest([o0, o1, o2, o3], s, c)?;
    let lf = leaf(s, A0_BANK_HASH, A0_BANK_PK, b, q, qd, ref sig)?;
    climb(s, A0_BANK_TREE, b, q, lf, 10, ref sig)
}

/// Checks a top-tree signature `[bank_root, C, y[0..32], path[0..10]]` (consumed from `sig`)
/// for bank `b` (below 1,024) under `top_root`. Returns the signed bank root as a felt.
pub fn top_bank_root(s: @V, top_root: V, b: u32, ref sig: Span<felt252>) -> Option<felt252> {
    if b >= 1024 {
        return None;
    }
    let root_f = *sig.pop_front()?;
    let root = decode(root_f)?;
    let c = *sig.pop_front()?;
    let [s0, s1, s2, s3] = *s;
    let [p0, p1, p2, p3] = TAG_TOP;
    let [t0, t1, t2, t3] = top_root;
    let st = blake2s_compress(
        BoxTrait::new(INIT),
        64,
        BoxTrait::new([p0, p1, p2, p3, s0, s1, s2, s3, t0, t1, t2, t3, b, 0, 0, 0]),
    );
    let [r0, r1, r2, r3] = root;
    let [o0, o1, o2, o3, _, _, _, _] = blake2s_finalize(
        st, 96, BoxTrait::new([r0, r1, r2, r3, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0]),
    )
        .unbox();
    let qd = digest([o0, o1, o2, o3], s, c)?;
    let lf = leaf(s, A0_TOP_HASH, A0_TOP_PK, 0, b, qd, ref sig)?;
    if climb(s, A0_TOP_TREE, 0, b, lf, 10, ref sig)? == top_root {
        Some(root_f)
    } else {
        None
    }
}

/// The spare-key index `C mod 4` (`C` below 2^64).
pub fn spare_index(c: felt252) -> Option<u32> {
    let c: u64 = c.try_into()?;
    let (_, j) = DivRem::div_rem(c, 4_u64.try_into().unwrap());
    j.try_into()
}
