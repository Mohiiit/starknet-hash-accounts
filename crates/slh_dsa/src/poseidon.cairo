//! Felt-native SLH-DSA tweakable hash from Starknet's Poseidon permutation. NON-STANDARD.
//!
//! Every n-byte value of FIPS 205 (tree nodes, chain values, R, PK.root) is one field
//! element; PK.seed is a 128-bit integer. `P` is the Hades permutation of
//! `core::poseidon::hades_permutation` (width 3; rate `(s0, s1)`, capacity `s2`).
//!
//! The tweak of a call is one felt placed in the capacity element:
//!
//! ```text
//! tweak = PK.seed * 2^123 + layer * 2^119 + tree * 2^63 + (type + 1) * 2^60
//!         + keypair * 2^36 + w2 * 2^28 + w3
//! ```
//!
//! with field widths 128 | 4 | 56 | 3 | 24 | 8 | 28 bits (251 in total, so the packing is
//! injective and below the field modulus). `w2` is the chain address or tree height and `w3`
//! the hash address or tree index, as in FIPS 205.
//!
//! ```text
//! F(ADRS, m)       = P(m, 0, tweak)[0]
//! H(ADRS, l, r)    = P(l, r, tweak)[0]
//! T_l(ADRS, v)     = sponge with s2 = tweak, absorbing (v0, v1), (v2, v3), ... into
//!                    (s0, s1) with one permutation each (a last odd value is paired
//!                    with 0); output s0
//! H_msg(R, M)      = poseidon_hash_span([TAG_H_MSG, R, PK.seed, PK.root, M]), low 8m bits
//! ```
//!
//! The WOTS+ key at each layer signs the low 128 bits of the node (16 bytes, big-endian),
//! so `len` and the checksum are those of n = 16. The full construction, its domain
//! separation and the security argument for each choice are in `POSEIDON_CONSTRUCTION.md`
//! of the measurement notes.

use core::poseidon::{hades_permutation, poseidon_hash_span};
use corelib_imports::integer::{U128sFromFelt252Result, u128s_from_felt252};
use crate::hash::TweakableHash;
use crate::params::SlhParams;

/// Marker for the felt-native Poseidon backend.
#[derive(Copy, Drop)]
pub struct PoseidonBackend {}

/// `"SLH-DSA-Poseidon-H_msg"` as a big-endian integer: the first input of `H_msg`.
pub const TAG_H_MSG: felt252 = 0x534c482d4453412d506f736569646f6e2d485f6d7367;

const SHIFT_SEED: felt252 = 0x8000000000000000000000000000000; // 2^123
const SHIFT_LAYER: felt252 = 0x800000000000000000000000000000; // 2^119
const SHIFT_TREE: felt252 = 0x8000000000000000; // 2^63
const SHIFT_TYPE: felt252 = 0x1000000000000000; // 2^60
const SHIFT_KEYPAIR: felt252 = 0x1000000000; // 2^36
const SHIFT_W2: felt252 = 0x10000000; // 2^28

pub impl PoseidonHash of TweakableHash<PoseidonBackend> {
    type Value = felt252;
    /// `PK.seed * 2^123`.
    type Ctx = felt252;
    /// The tweak with `w2 = w3 = 0`.
    type Base = felt252;
    type Msg = felt252;
    fn fused_wots<P, +SlhParams<P>>() -> bool {
        false
    }

    fn encode_message(message_hash: felt252) -> felt252 {
        message_hash
    }

    fn decode(f: felt252) -> Option<felt252> {
        Some(f)
    }

    fn decode_seed(f: felt252) -> Option<felt252> {
        match u128s_from_felt252(f) {
            U128sFromFelt252Result::Narrow(_) => Some(f),
            U128sFromFelt252Result::Wide(_) => None,
        }
    }

    fn init(pk_seed: felt252) -> felt252 {
        pk_seed * SHIFT_SEED
    }

    fn base(ctx: @felt252, layer: u32, tree: u64, typ: u32, keypair: u32) -> felt252 {
        *ctx
            + layer.into() * SHIFT_LAYER
            + tree.into() * SHIFT_TREE
            + (typ + 1).into() * SHIFT_TYPE
            + keypair.into() * SHIFT_KEYPAIR
    }

    #[inline(always)]
    fn f(ctx: @felt252, base: @felt252, w2: u32, w3: u32, m: felt252) -> felt252 {
        let (s0, _, _) = hades_permutation(m, 0, *base + w2.into() * SHIFT_W2 + w3.into());
        s0
    }

    #[inline(always)]
    fn h(
        ctx: @felt252, base: @felt252, w2: u32, w3: u32, left: felt252, right: felt252,
    ) -> felt252 {
        let (s0, _, _) = hades_permutation(left, right, *base + w2.into() * SHIFT_W2 + w3.into());
        s0
    }

    fn t(ctx: @felt252, base: @felt252, values: Span<felt252>) -> felt252 {
        let mut s0: felt252 = 0;
        let mut s1: felt252 = 0;
        let mut s2: felt252 = *base;
        let mut v = values;
        while let Some(pair) = v.multi_pop_front::<2>() {
            let [a, b] = (*pair).unbox();
            let (r0, r1, r2) = hades_permutation(s0 + a, s1 + b, s2);
            s0 = r0;
            s1 = r1;
            s2 = r2;
        }
        if let Some(last) = v.pop_front() {
            let (r0, _, _) = hades_permutation(s0 + *last, s1, s2);
            s0 = r0;
        }
        s0
    }

    fn chain(
        ctx: @felt252, base: @felt252, chain: u32, v: felt252, start: u32, end: u32,
    ) -> felt252 {
        // The hash address is the low field of the tweak, so the tweak itself is the counter.
        let tweak0 = *base + chain.into() * SHIFT_W2;
        let stop = tweak0 + end.into();
        let mut tweak = tweak0 + start.into();
        let mut v = v;
        while tweak != stop {
            let (s0, _, _) = hades_permutation(v, 0, tweak);
            v = s0;
            tweak += 1;
        }
        v
    }

    fn wots_pk<P, +SlhParams<P>>(
        ctx: @felt252, layer: u32, tree: u64, leaf: u32, node: felt252, ref sig: Span<felt252>,
    ) -> Option<felt252> {
        crate::verify::wots_pk_generic::<P, PoseidonBackend>(ctx, layer, tree, leaf, node, ref sig)
    }

    fn fused_climb() -> bool {
        false
    }

    fn climb(
        ctx: @felt252,
        base: @felt252,
        node: felt252,
        index: u32,
        height: u32,
        ref sig: Span<felt252>,
    ) -> Option<felt252> {
        crate::verify::climb_generic::<PoseidonBackend>(ctx, base, node, index, height, ref sig)
    }

    fn h_msg<P, +SlhParams<P>>(
        r: felt252, pk_seed: felt252, pk_root: felt252, msg: @felt252,
    ) -> (u256, u128) {
        // The digest is the low 8m bits of the hash; the caller reads only those.
        let y: u256 = poseidon_hash_span([TAG_H_MSG, r, pk_seed, pk_root, *msg].span()).into();
        let (md, tail) = DivRem::div_rem(y, SlhParams::<P>::TAIL_POW.try_into().unwrap());
        (md, tail.low)
    }

    fn wots_msg(v: felt252) -> u128 {
        let u: u256 = v.into();
        u.low
    }

    fn equal(a: felt252, b: felt252) -> bool {
        a == b
    }
}
