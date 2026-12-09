//! Poseidon key bank verification (NON-STANDARD): one-time WOTS+C keys in Merkle trees over
//! Starknet's Poseidon, with the felt-native tweakable hash of the Poseidon SLH-DSA backend
//! (`reference/slh_dsa/POSEIDON_CONSTRUCTION.md`): same tweak layout, same F, H and T.
//!
//! ```text
//! tweak        seed * 2^123 + layer * 2^119 + tree * 2^63 + (type + 1) * 2^60
//!              + keypair * 2^36 + w2 * 2^28 + w3
//! chain step   v' = P(v, 0, tweak(layer, tree, WOTS_HASH, q, i, j))[0]
//! key (leaf)   sponge of the P chain tops, capacity tweak(layer, tree, WOTS_PK, q, 0, 0)
//! node         P(left, right, tweak(layer, tree, TREE, 0, height, index))[0]
//! pay message  m = poseidon_hash_span([TAG_PAY, seed, bank_root, b, q, tx_hash])
//! top message  m = poseidon_hash_span([TAG_TOP, seed, top_root, b, bank_root])
//! digest       Q = P(m, C, TAG_Q)[0]
//! ```
//!
//! Layer 0, tree `b` is bank `b` (2^H payment keys); layer 1, tree 0 is the top tree, whose
//! leaf `b` signs bank `b`'s root. `Q`'s digits, least significant first, `LG_W` bits each:
//! the first `P` must sum to `S`; any further digits up to `L` must be 0.
//! The reference signer is `reference/poseidon_bank/pbank_ref.py`.

use core::poseidon::{hades_permutation, poseidon_hash_span};
use corelib_imports::bounded_int::{BoundedInt, DivRemHelper, UnitInt, bounded_int_div_rem, upcast};
use crate::params::BankParams;

/// `"PQ-Bank-Poseidon-pay"`: first input of a payment message.
pub const TAG_PAY: felt252 = 'PQ-Bank-Poseidon-pay';
/// `"PQ-Bank-Poseidon-top"`: first input of a top-tree message (a bank root).
pub const TAG_TOP: felt252 = 'PQ-Bank-Poseidon-top';
/// `"PQBANK"`: the capacity of the digest permutation. Below 2^60, so never a tweak.
pub const TAG_Q: felt252 = 'PQBANK';

const SHIFT_SEED: felt252 = 0x8000000000000000000000000000000; // 2^123
const SHIFT_LAYER: felt252 = 0x800000000000000000000000000000; // 2^119
const SHIFT_TREE: felt252 = 0x8000000000000000; // 2^63
const SHIFT_TYPE: felt252 = 0x1000000000000000; // 2^60
const SHIFT_KEYPAIR: felt252 = 0x1000000000; // 2^36
const SHIFT_W2: felt252 = 0x10000000; // 2^28

/// `type + 1` of the three address types used (FIPS 205 numbering).
const T_WOTS_HASH: felt252 = 1;
const T_WOTS_PK: felt252 = 2;
const T_TREE: felt252 = 3;

const NZ2_U32: NonZero<u32> = 2;
const NZ2_U128: NonZero<u128> = 2;

/// `seed * 2^123`: the part of every tweak that names the key. `seed` must be below 2^128.
#[inline(always)]
pub fn seed_shift(seed: felt252) -> felt252 {
    seed * SHIFT_SEED
}

/// The tweak with `w2 = w3 = 0`.
#[inline(always)]
fn base(
    seed_sh: felt252, layer: felt252, tree: felt252, typ1: felt252, keypair: felt252,
) -> felt252 {
    seed_sh + layer * SHIFT_LAYER + tree * SHIFT_TREE + typ1 * SHIFT_TYPE + keypair * SHIFT_KEYPAIR
}

type Nib4 = BoundedInt<0, 15>;
type Nib3 = BoundedInt<0, 7>;
type Q3 = BoundedInt<0, 0x1fffffffffffffffffffffffffffffff>;
const NZ8: NonZero<UnitInt<8>> = 8;
impl DivRemU128By8 of DivRemHelper<u128, UnitInt<8>> {
    type DivT = Q3;
    type RemT = Nib3;
}

type W32 = BoundedInt<0, 0xffffffff>;
type Q96 = BoundedInt<0, 0xffffffffffffffffffffffff>;
type Q64 = BoundedInt<0, 0xffffffffffffffff>;
type B8 = BoundedInt<0, 0xff>;
type B24 = BoundedInt<0, 0xffffff>;
type B16 = BoundedInt<0, 0xffff>;
const NZ_POW32: NonZero<UnitInt<0x100000000>> = 0x100000000;
const NZ_POW32_Q96: NonZero<UnitInt<0x100000000>> = 0x100000000;
const NZ_POW32_Q64: NonZero<UnitInt<0x100000000>> = 0x100000000;
const NZ_POW8: NonZero<UnitInt<0x100>> = 0x100;
const NZ_NIB: NonZero<UnitInt<16>> = 16;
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
    type DivT = Nib4;
    type RemT = Nib4;
}

/// Appends the two nibbles of byte `b`, low first.
#[inline(always)]
fn push_byte_nibbles(b: B8, ref out: Array<u32>, ref sum: u32) {
    let (hi, lo) = bounded_int_div_rem(b, NZ_NIB);
    let lo: u32 = upcast(lo);
    let hi: u32 = upcast(hi);
    out.append(lo);
    out.append(hi);
    sum += lo + hi;
}

/// Appends the eight nibbles of `w`, least significant first.
#[inline(always)]
fn push_word_nibbles(w: u32, ref out: Array<u32>, ref sum: u32) {
    let (q, b0) = bounded_int_div_rem(w, NZ_POW8);
    let (q, b1) = bounded_int_div_rem(q, NZ_POW8);
    let (b3, b2) = bounded_int_div_rem(q, NZ_POW8);
    push_byte_nibbles(b0, ref out, ref sum);
    push_byte_nibbles(b1, ref out, ref sum);
    push_byte_nibbles(b2, ref out, ref sum);
    push_byte_nibbles(b3, ref out, ref sum);
}

/// The kept digits of digest `q_digest` (least significant first) if they sum to `S` and
/// every dropped digit is 0; otherwise `None`.
pub fn digits<P, impl PP: BankParams<P>>(q_digest: felt252) -> Option<Array<u32>> {
    let v: u256 = q_digest.into();
    let mut lo = v.low;
    let mut out: Array<u32> = array![];
    let mut sum: u32 = 0;
    if PP::LG_W == 4 {
        // Four 32-bit words, least significant first, then two nibbles per byte.
        let (q, w0) = bounded_int_div_rem(lo, NZ_POW32);
        let (q, w1) = bounded_int_div_rem(q, NZ_POW32_Q96);
        let (w3, w2) = bounded_int_div_rem(q, NZ_POW32_Q64);
        push_word_nibbles(upcast(w0), ref out, ref sum);
        push_word_nibbles(upcast(w1), ref out, ref sum);
        push_word_nibbles(upcast(w2), ref out, ref sum);
        push_word_nibbles(upcast(w3), ref out, ref sum);
    } else {
        assert!(PP::LG_W == 3 && PP::L == 43, "unsupported digit size");
        let mut k: u32 = 0;
        while k != 42 {
            let (q, r) = bounded_int_div_rem(lo, NZ8);
            lo = upcast(q);
            let d: u32 = upcast(r);
            out.append(d);
            sum += d;
            k += 1;
        }
        // Digit 42 straddles bit 128: bits 126 and 127 of the low half, bit 128 above.
        let (_, hi_bit) = DivRem::div_rem(v.high, NZ2_U128);
        let d: u32 = (lo + hi_bit * 4).try_into().unwrap();
        out.append(d);
        sum += d;
    }
    if PP::L == PP::P {
        return if sum == PP::S {
            Some(out)
        } else {
            None
        };
    }
    // The last L - P digits are dropped: they must be 0, so all of the sum is kept.
    let mut kept: Array<u32> = array![];
    let mut kept_sum: u32 = 0;
    let mut ds = out.span();
    let mut i: u32 = 0;
    while i != PP::P {
        let d = *ds.pop_front().unwrap();
        kept.append(d);
        kept_sum += d;
        i += 1;
    }
    if kept_sum != PP::S || sum != PP::S {
        return None;
    }
    Some(kept)
}

/// Chains `8k .. 8k + 8` of a 4-bit key: the nibbles of word `w`, least significant first,
/// absorbed into the key sponge in pairs. Adds the digits to `sum`.
#[inline(always)]
fn word_chains(
    w: u32,
    ref ys: Span<felt252>,
    ref tw0: felt252,
    ref s0: felt252,
    ref s1: felt252,
    ref s2: felt252,
    ref sum: felt252,
) {
    let (q, b0) = bounded_int_div_rem(w, NZ_POW8);
    let (q, b1) = bounded_int_div_rem(q, NZ_POW8);
    let (b3, b2) = bounded_int_div_rem(q, NZ_POW8);
    byte_chains(b0, ref ys, ref tw0, ref s0, ref s1, ref s2, ref sum);
    byte_chains(b1, ref ys, ref tw0, ref s0, ref s1, ref s2, ref sum);
    byte_chains(b2, ref ys, ref tw0, ref s0, ref s1, ref s2, ref sum);
    byte_chains(b3, ref ys, ref tw0, ref s0, ref s1, ref s2, ref sum);
}

/// The two chains of byte `b` (low nibble first) and one sponge permutation.
#[inline(always)]
fn byte_chains(
    b: B8,
    ref ys: Span<felt252>,
    ref tw0: felt252,
    ref s0: felt252,
    ref s1: felt252,
    ref s2: felt252,
    ref sum: felt252,
) {
    let (hi, lo) = bounded_int_div_rem(b, NZ_NIB);
    sum += upcast::<_, felt252>(lo) + upcast(hi);
    let lo: u32 = upcast(lo);
    let hi: u32 = upcast(hi);
    let ta = crate::walk::walk15(*ys.pop_front().unwrap(), tw0, lo);
    let tb = crate::walk::walk15(*ys.pop_front().unwrap(), tw0 + SHIFT_W2, hi);
    tw0 += SHIFT_W2 + SHIFT_W2;
    let (a, b, c) = hades_permutation(s0 + ta, s1 + tb, s2);
    s0 = a;
    s1 = b;
    s2 = c;
}

/// `leaf_from_sig` for 32 four-bit chains (the `Pb4` shape).
fn leaf_w4(
    seed_sh: felt252,
    layer: felt252,
    tree: felt252,
    q: felt252,
    q_digest: felt252,
    ref ys: Span<felt252>,
) -> Option<felt252> {
    let v: u256 = q_digest.into();
    let (qq, w0) = bounded_int_div_rem(v.low, NZ_POW32);
    let (qq, w1) = bounded_int_div_rem(qq, NZ_POW32_Q96);
    let (w3, w2) = bounded_int_div_rem(qq, NZ_POW32_Q64);
    let mut words = array![upcast(w0), upcast(w1), upcast(w2), upcast(w3)].span();
    let mut tw0 = base(seed_sh, layer, tree, T_WOTS_HASH, q);
    let mut s0: felt252 = 0;
    let mut s1: felt252 = 0;
    let mut s2: felt252 = base(seed_sh, layer, tree, T_WOTS_PK, q);
    let mut sum: felt252 = 0;
    while let Some(w) = words.pop_front() {
        word_chains(*w, ref ys, ref tw0, ref s0, ref s1, ref s2, ref sum);
    }
    if sum != 300 {
        return None;
    }
    Some(s0)
}

/// Rebuilds a one-time key's leaf from its signature values `ys` (the first `P` felts are
/// consumed) for digest `q_digest`. `None` if the digest breaks the WOTS+C rule.
pub fn leaf_from_sig<P, impl PP: BankParams<P>>(
    seed_sh: felt252,
    layer: felt252,
    tree: felt252,
    q: felt252,
    q_digest: felt252,
    ref ys: Span<felt252>,
) -> Option<felt252> {
    if PP::LG_W == 4 && PP::L == 32 && PP::P == 32 && PP::S == 300 {
        return leaf_w4(seed_sh, layer, tree, q, q_digest, ref ys);
    }
    let ds = digits::<P>(q_digest)?;
    let mut ds = ds.span();
    let mut tw0 = base(seed_sh, layer, tree, T_WOTS_HASH, q);
    let mut s0: felt252 = 0;
    let mut s1: felt252 = 0;
    let mut s2: felt252 = base(seed_sh, layer, tree, T_WOTS_PK, q);
    while let Some(da) = ds.pop_front() {
        let ya = *ys.pop_front().unwrap();
        let ta = if PP::TOP == 15 {
            crate::walk::walk15(ya, tw0, *da)
        } else {
            crate::walk::walk7(ya, tw0, *da)
        };
        tw0 += SHIFT_W2;
        match ds.pop_front() {
            Some(db) => {
                let yb = *ys.pop_front().unwrap();
                let tb = if PP::TOP == 15 {
                    crate::walk::walk15(yb, tw0, *db)
                } else {
                    crate::walk::walk7(yb, tw0, *db)
                };
                tw0 += SHIFT_W2;
                let (a, b, c) = hades_permutation(s0 + ta, s1 + tb, s2);
                s0 = a;
                s1 = b;
                s2 = c;
            },
            None => {
                let (a, _, _) = hades_permutation(s0 + ta, s1, s2);
                s0 = a;
            },
        }
    }
    Some(s0)
}

/// Climbs from leaf `q` through `height` path nodes (consumed from `path`) to a root.
pub fn climb(
    seed_sh: felt252,
    layer: felt252,
    tree: felt252,
    q: u32,
    leaf: felt252,
    height: u32,
    ref path: Span<felt252>,
) -> felt252 {
    let base_tree = base(seed_sh, layer, tree, T_TREE, 0);
    if height == 10 {
        return crate::walk::climb10(base_tree, q, leaf, ref path);
    }
    let mut node = leaf;
    let mut idx = q;
    let mut tw_h = base_tree + SHIFT_W2;
    let mut h: u32 = 0;
    while h != height {
        let sib = *path.pop_front().unwrap();
        let (parent, bit) = DivRem::div_rem(idx, NZ2_U32);
        let tw = tw_h + parent.into();
        let (s0, _, _) = if bit == 0 {
            hades_permutation(node, sib, tw)
        } else {
            hades_permutation(sib, node, tw)
        };
        node = s0;
        idx = parent;
        tw_h += SHIFT_W2;
        h += 1;
    }
    node
}

/// The root that a payment signature `[C, y[0..P], path[0..H]]` (consumed from `sig`)
/// implies for leaf `q` of bank `b`, signing `msg` under `bank_root`. `None` if the digest
/// breaks the WOTS+C rule. The caller compares the result with `bank_root`.
pub fn pay_root<P, impl PP: BankParams<P>>(
    seed: felt252,
    bank_root: felt252,
    b: u64,
    q: u32,
    msg: felt252,
    c: felt252,
    ref sig: Span<felt252>,
) -> Option<felt252> {
    let m = poseidon_hash_span(array![TAG_PAY, seed, bank_root, b.into(), q.into(), msg].span());
    let (q_digest, _, _) = hades_permutation(m, c, TAG_Q);
    let seed_sh = seed_shift(seed);
    let leaf = leaf_from_sig::<P>(seed_sh, 0, b.into(), q.into(), q_digest, ref sig)?;
    Some(climb(seed_sh, 0, b.into(), q, leaf, PP::H, ref sig))
}

/// Checks a top-tree signature `[bank_root, C, y[0..P], path[0..H_TOP]]` (consumed from
/// `sig`) for bank `b` under `top_root`. Returns the signed bank root, or `None`.
pub fn top_bank_root<P, impl PP: BankParams<P>>(
    seed: felt252, top_root: felt252, b: u64, ref sig: Span<felt252>,
) -> Option<felt252> {
    // The top tree has 2^H_TOP leaves; past them the key is used up.
    if b >= PP::BANKS {
        return None;
    }
    let bank_root = *sig.pop_front()?;
    let c = *sig.pop_front()?;
    let m = poseidon_hash_span(array![TAG_TOP, seed, top_root, b.into(), bank_root].span());
    let (q_digest, _, _) = hades_permutation(m, c, TAG_Q);
    let seed_sh = seed_shift(seed);
    let b32: u32 = b.try_into()?;
    let leaf = leaf_from_sig::<P>(seed_sh, 1, 0, b.into(), q_digest, ref sig)?;
    if climb(seed_sh, 1, 0, b32, leaf, PP::H_TOP, ref sig) == top_root {
        Some(bank_root)
    } else {
        None
    }
}

/// The spare-key index `j = C mod K` and the check that `C` is below 2^128.
pub fn spare_index<P, impl PP: BankParams<P>>(c: felt252) -> Option<u32> {
    let c: u128 = c.try_into()?;
    let k: u128 = PP::K.into();
    let (_, j) = DivRem::div_rem(c, k.try_into().unwrap());
    j.try_into()
}

