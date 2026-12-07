//! SLH-DSA-128s verification (FIPS 205, Algorithms 8, 11, 12, 17, 20 and 24), generic over
//! the tweakable-hash backend.
//!
//! Parameters: n = 16, h = 63, d = 7, h' = 9, a = 12, k = 14, lg_w = 4, m = 30
//! (len = 35 WOTS+ chains). The signature is 7856 bytes = 491 n-byte values.
//!
//! Felt encoding: every n-byte value (R, FORS secret values, authentication-path nodes,
//! WOTS+ chain values, PK.seed, PK.root) is one felt holding a 128-bit integer whose four
//! 32-bit limbs, most significant first, are the value's four words in the backend's
//! native order (big-endian words for SHA-256, little-endian words for BLAKE2s). A felt
//! at or above 2^128 is rejected. The public key is `[PK.seed, PK.root]` (2 felts) and the
//! signature is the 491 values in FIPS 205 order: `R || SIG_FORS || SIG_HT`.

use corelib_imports::bounded_int::{BoundedInt, DivRemHelper, UnitInt, bounded_int_div_rem, upcast};
use corelib_imports::integer::{U128sFromFelt252Result, u128s_from_felt252};
use crate::hash::{Adrs, Hash, TweakableHash};

/// Number of n-byte values in a signature (1 + k(1 + a) + d(len + h')).
pub const SIG_FELTS: u32 = 491;
/// Number of felts in a public key (PK.seed, PK.root).
pub const PK_FELTS: u32 = 2;

const D: u32 = 7;
const HP: u32 = 9;
const A: u32 = 12;
const K: u32 = 14;
const LEN: u32 = 35;

// FIPS 205 address types.
const WOTS_HASH: u32 = 0;
const WOTS_PK: u32 = 1;
const TREE: u32 = 2;
const FORS_TREE: u32 = 3;
const FORS_ROOTS: u32 = 4;

type W32 = BoundedInt<0, 0xffffffff>;
type Q96 = BoundedInt<0, 0xffffffffffffffffffffffff>;
type Q64 = BoundedInt<0, 0xffffffffffffffff>;
type Pow32 = UnitInt<0x100000000>;
const POW32_NZ: NonZero<Pow32> = 0x100000000;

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

/// Decodes one felt into a native-order [`Hash`]; `None` if the felt is not below 2^128.
#[inline(always)]
fn decode(f: felt252) -> Option<Hash> {
    let v = match u128s_from_felt252(f) {
        U128sFromFelt252Result::Narrow(v) => v,
        U128sFromFelt252Result::Wide(_) => { return None; },
    };
    let (q, w3) = bounded_int_div_rem(v, POW32_NZ);
    let (q, w2) = bounded_int_div_rem(q, POW32_NZ);
    let (w0, w1) = bounded_int_div_rem(q, POW32_NZ);
    Some([upcast(w0), upcast(w1), upcast(w2), upcast(w3)])
}

#[inline(always)]
fn next(ref sig: Span<felt252>) -> Option<Hash> {
    decode(*sig.pop_front()?)
}

/// Verifies an SLH-DSA-128s signature over a 252-bit message hash with the FIPS 205 pure
/// interface and an empty context: `M' = 0x00 || 0x00 || M`, where `M` is the 32-byte
/// big-endian encoding of `message_hash`.
pub fn verify_felt<T, +TweakableHash<T>>(
    message_hash: felt252, public_key: Span<felt252>, signature: Span<felt252>,
) -> bool {
    let mut msg: Array<u8> = array![0, 0];
    let v: u256 = message_hash.into();
    append_u128_be(v.high, ref msg);
    append_u128_be(v.low, ref msg);
    verify_internal::<T>(msg.span(), public_key, signature)
}

/// `slh_verify_internal` (FIPS 205 Algorithm 20) over the already-prefixed message `msg`.
pub fn verify_internal<T, +TweakableHash<T>>(
    msg: Span<u8>, public_key: Span<felt252>, signature: Span<felt252>,
) -> bool {
    if public_key.len() != PK_FELTS || signature.len() != SIG_FELTS {
        return false;
    }
    match verify_inner::<T>(msg, public_key, signature) {
        Some(ok) => ok,
        None => false,
    }
}

fn verify_inner<T, +TweakableHash<T>>(
    msg: Span<u8>, public_key: Span<felt252>, mut sig: Span<felt252>,
) -> Option<bool> {
    let pk_seed = decode(*public_key.at(0))?;
    let pk_root = decode(*public_key.at(1))?;
    let r = next(ref sig)?;

    // digest = H_msg(R, PK.seed, PK.root, M') -> md (21 B) || idx_tree (7 B) || idx_leaf (2 B).
    let digest = h_msg::<T>(r, pk_seed, pk_root, msg);
    let d = digest.span();
    let mut indices: Array<u32> = array![];
    let mut i: u32 = 0;
    while i != 21 {
        let b0: u32 = (*d.at(i)).into();
        let b1: u32 = (*d.at(i + 1)).into();
        let b2: u32 = (*d.at(i + 2)).into();
        let (b1h, b1l) = DivRem::div_rem(b1, 16_u32.try_into().unwrap());
        indices.append(b0 * 16 + b1h);
        indices.append(b1l * 256 + b2);
        i += 3;
    }
    let mut idx_tree: u64 = 0;
    while i != 28 {
        idx_tree = idx_tree * 256 + (*d.at(i)).into();
        i += 1;
    }
    idx_tree = idx_tree % 0x40000000000000; // 2^54
    let leaf16: u32 = (*d.at(28)).into() * 256 + (*d.at(29)).into();
    let idx_leaf = leaf16 % 512;

    let ctx = TweakableHash::<T>::init(pk_seed);

    // FORS: k = 14 trees of height a = 12 (Algorithm 17).
    let (p0, p1, p2) = TweakableHash::<T>::adrs_prefix(0, idx_tree);
    let mut adrs = Adrs { p0, p1, p2, typ: FORS_TREE, keypair: idx_leaf, w2: 0, w3: 0 };
    let mut roots: Array<Hash> = array![];
    let mut t: u32 = 0;
    for idx in indices {
        let sk = next(ref sig)?;
        adrs.w2 = 0;
        adrs.w3 = t * 4096 + idx;
        let mut node = TweakableHash::<T>::f(ctx, @adrs, sk);
        let mut j: u32 = 0;
        while j != A {
            let auth = next(ref sig)?;
            adrs.w2 = j + 1;
            let (q, bit) = DivRem::div_rem(adrs.w3, 2_u32.try_into().unwrap());
            adrs.w3 = q;
            node =
                if bit == 0 {
                    TweakableHash::<T>::h(ctx, @adrs, node, auth)
                } else {
                    TweakableHash::<T>::h(ctx, @adrs, auth, node)
                };
            j += 1;
        }
        roots.append(node);
        t += 1;
    }
    let roots_adrs = Adrs { p0, p1, p2, typ: FORS_ROOTS, keypair: idx_leaf, w2: 0, w3: 0 };
    let mut node = TweakableHash::<T>::t(ctx, @roots_adrs, roots.span());

    // Hypertree: d = 7 XMSS layers of height h' = 9 (Algorithms 12 and 11 via 8).
    let mut tree = idx_tree;
    let mut leaf = idx_leaf;
    let mut layer: u32 = 0;
    while layer != D {
        if layer != 0 {
            let (q, r) = DivRem::div_rem(tree, 512_u64.try_into().unwrap());
            tree = q;
            leaf = r.try_into().unwrap();
        }
        let (p0, p1, p2) = TweakableHash::<T>::adrs_prefix(layer, tree);

        // WOTS+ public key from signature (Algorithm 8).
        let digits = wots_digits::<T>(node);
        let mut adrs = Adrs { p0, p1, p2, typ: WOTS_HASH, keypair: leaf, w2: 0, w3: 0 };
        let mut tmp: Array<Hash> = array![];
        let mut chain: u32 = 0;
        for digit in digits {
            let v = next(ref sig)?;
            adrs.w2 = chain;
            tmp.append(TweakableHash::<T>::chain(ctx, @adrs, v, digit));
            chain += 1;
        }
        let pk_adrs = Adrs { p0, p1, p2, typ: WOTS_PK, keypair: leaf, w2: 0, w3: 0 };
        node = TweakableHash::<T>::t(ctx, @pk_adrs, tmp.span());

        // XMSS root from the authentication path.
        let mut adrs = Adrs { p0, p1, p2, typ: TREE, keypair: 0, w2: 0, w3: leaf };
        let mut k: u32 = 0;
        while k != HP {
            let auth = next(ref sig)?;
            adrs.w2 = k + 1;
            let (q, bit) = DivRem::div_rem(adrs.w3, 2_u32.try_into().unwrap());
            adrs.w3 = q;
            node =
                if bit == 0 {
                    TweakableHash::<T>::h(ctx, @adrs, node, auth)
                } else {
                    TweakableHash::<T>::h(ctx, @adrs, auth, node)
                };
            k += 1;
        }
        layer += 1;
    }
    Some(node == pk_root)
}

/// The 35 WOTS+ digits of a 16-byte message: 32 base-16 digits (most significant nibble
/// first) followed by the 3-digit checksum (FIPS 205 Algorithm 8, lines 1-7).
fn wots_digits<T, +TweakableHash<T>>(m: Hash) -> Array<u32> {
    let mut bytes: Array<u8> = array![];
    TweakableHash::<T>::append_bytes(m.span(), ref bytes);
    let mut digits: Array<u32> = array![];
    let mut csum: u32 = 0;
    for b in bytes {
        let (hi, lo) = DivRem::div_rem(b, 16_u8.try_into().unwrap());
        let hi: u32 = hi.into();
        let lo: u32 = lo.into();
        digits.append(hi);
        digits.append(lo);
        csum += 30 - hi - lo;
    }
    // csum < 2^9; shifted left by 4 it is read as three 4-bit digits of a 2-byte string.
    let (c0, r) = DivRem::div_rem(csum, 256_u32.try_into().unwrap());
    let (c1, c2) = DivRem::div_rem(r, 16_u32.try_into().unwrap());
    digits.append(c0);
    digits.append(c1);
    digits.append(c2);
    digits
}

/// `H_msg(R, PK.seed, PK.root, M)` = MGF1(R || PK.seed || Hash(R || PK.seed || PK.root || M), 30)
/// with the backend's 32-byte hash. Returns the 30 digest bytes.
fn h_msg<T, +TweakableHash<T>>(r: Hash, pk_seed: Hash, pk_root: Hash, msg: Span<u8>) -> Array<u8> {
    let mut buf: Array<u8> = array![];
    TweakableHash::<T>::append_bytes(r.span(), ref buf);
    TweakableHash::<T>::append_bytes(pk_seed.span(), ref buf);
    TweakableHash::<T>::append_bytes(pk_root.span(), ref buf);
    for b in msg {
        buf.append(*b);
    }
    let inner = TweakableHash::<T>::hash_bytes(buf.span());
    let mut seed: Array<u8> = array![];
    TweakableHash::<T>::append_bytes(r.span(), ref seed);
    TweakableHash::<T>::append_bytes(pk_seed.span(), ref seed);
    TweakableHash::<T>::append_bytes(inner.span(), ref seed);
    seed.append(0);
    seed.append(0);
    seed.append(0);
    seed.append(0);
    let out = TweakableHash::<T>::hash_bytes(seed.span());
    let mut full: Array<u8> = array![];
    TweakableHash::<T>::append_bytes(out.span(), ref full);
    let mut digest: Array<u8> = array![];
    let mut s = full.span();
    let mut i: u32 = 0;
    while i != 30 {
        digest.append(*s.pop_front().unwrap());
        i += 1;
    }
    digest
}

/// Appends the 16 big-endian bytes of `v` to `out`.
fn append_u128_be(v: u128, ref out: Array<u8>) {
    let mut bytes: Array<u8> = array![];
    let mut x = v;
    let mut i: u32 = 0;
    while i != 16 {
        let (q, r) = DivRem::div_rem(x, 256_u128.try_into().unwrap());
        bytes.append(r.try_into().unwrap());
        x = q;
        i += 1;
    }
    let mut s = bytes.span();
    while let Some(b) = s.pop_back() {
        out.append(*b);
    }
}
