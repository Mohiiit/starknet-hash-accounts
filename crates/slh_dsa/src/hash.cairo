//! Tweakable-hash layer for SLH-DSA: one trait, three interchangeable backends.
//!
//! The two byte-oriented backends hash the same byte strings as FIPS 205's SHA2
//! instantiation for category 1:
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
//!   standard FIPS 205 SLH-DSA-SHA2 hash.
//! - [`Blake2sBackend`]: BLAKE2s-256 through the `core::blake` builtin, hashing exactly the
//!   same bytes. This is NOT a standardized SLH-DSA instantiation.
//! - [`crate::poseidon::PoseidonBackend`]: a felt-native construction from Starknet's
//!   Poseidon permutation. NOT standardized; specified in `crate::poseidon`.
//!
//! For the byte backends an n = 16 byte value ([`Hash`]) is held as four `u32` words in the
//! backend's native word order: big-endian words for SHA-256, little-endian words for
//! BLAKE2s. Values are never converted between the two orders inside the hot loops.

use core::blake::{blake2s_compress, blake2s_finalize};
use core::integer::u128_byte_reverse;
use corelib_imports::bounded_int::bounded_int::SubHelper;
use corelib_imports::bounded_int::{
    AddHelper, BoundedInt, DivRemHelper, MulHelper, UnitInt, bounded_int_div_rem, downcast, upcast,
};
use corelib_imports::integer::{U128sFromFelt252Result, u128s_from_felt252};
use starknet::SyscallResultTrait;
use crate::params::SlhParams;

/// A 16-byte hash value as four `u32` words in the backend's native word order.
pub type Hash = [u32; 4];

/// The tweakable-hash interface shared by every backend. `T` is a marker type naming the
/// backend; all SLH-DSA logic is generic over it.
///
/// An address is split in two: a [`TweakableHash::Base`] fixed for one tree or one WOTS+
/// key (layer, tree address, type, key pair address), built once, and the two words that
/// vary per call: `w2` (chain address or tree height) and `w3` (hash address or tree index).
pub trait TweakableHash<T> {
    /// One n-byte value (a tree node, chain value, R, PK.seed or PK.root).
    type Value;
    /// Per-signature state derived from PK.seed.
    type Ctx;
    /// The fixed part of an address.
    type Base;
    /// The message representation that `H_msg` hashes.
    type Msg;
    /// Whether verification with parameter set `P` recovers WOTS+ public keys through the
    /// backend's own [`TweakableHash::wots_pk`]; otherwise it runs the generic path
    /// ([`crate::verify::wots_pk_generic`]) inline.
    fn fused_wots<P, +SlhParams<P>>() -> bool;
    /// The message for the account's 252-bit transaction hash.
    fn encode_message(message_hash: felt252) -> Self::Msg;
    /// Decodes one signature or PK.root felt; `None` if it is not a valid encoding.
    fn decode(f: felt252) -> Option<Self::Value>;
    /// Decodes the PK.seed felt; `None` if it is not a valid encoding.
    fn decode_seed(f: felt252) -> Option<Self::Value>;
    /// Per-signature state for `pk_seed`.
    fn init(pk_seed: Self::Value) -> Self::Ctx;
    /// The fixed address part for layer `layer`, tree address `tree`, address type `typ`
    /// and key pair address `keypair`.
    fn base(ctx: @Self::Ctx, layer: u32, tree: u64, typ: u32, keypair: u32) -> Self::Base;
    /// `F(PK.seed, ADRS, m)`.
    fn f(ctx: @Self::Ctx, base: @Self::Base, w2: u32, w3: u32, m: Self::Value) -> Self::Value;
    /// `H(PK.seed, ADRS, left || right)`.
    fn h(
        ctx: @Self::Ctx, base: @Self::Base, w2: u32, w3: u32, left: Self::Value, right: Self::Value,
    ) -> Self::Value;
    /// `T_l(PK.seed, ADRS, values[0] || ... || values[l-1])` with `w2 = w3 = 0`.
    fn t(ctx: @Self::Ctx, base: @Self::Base, values: Span<Self::Value>) -> Self::Value;
    /// WOTS+ chain (FIPS 205 Algorithm 5) of chain `chain`: applies `F` with hash addresses
    /// `start, ..., end - 1` (`end` = w - 1).
    fn chain(
        ctx: @Self::Ctx, base: @Self::Base, chain: u32, v: Self::Value, start: u32, end: u32,
    ) -> Self::Value;
    /// The WOTS+ public key of layer `layer`, tree `tree`, key pair `leaf` recovered from the
    /// signature (FIPS 205 Algorithm 8): signs `node`, reads the `len` chain values from the
    /// front of `sig` and returns the `T_len` compression of the completed chains. `None` if a
    /// felt is not a valid encoding or `sig` is too short.
    fn wots_pk<P, +SlhParams<P>>(
        ctx: @Self::Ctx,
        layer: u32,
        tree: u64,
        leaf: u32,
        node: Self::Value,
        ref sig: Span<felt252>,
    ) -> Option<Self::Value>;
    /// Whether verification climbs authentication paths through the backend's own
    /// [`TweakableHash::climb`]; otherwise it runs the generic loop inline.
    fn fused_climb() -> bool;
    /// The root of a Merkle tree (FORS tree or XMSS tree) from leaf `node` at leaf index
    /// `index`: reads `height` authentication nodes from the front of `sig` and applies `H`
    /// with tree heights `1..=height` and the parent indices under address part `base`.
    /// `None` if a felt is not a valid encoding or `sig` is too short.
    fn climb(
        ctx: @Self::Ctx,
        base: @Self::Base,
        node: Self::Value,
        index: u32,
        height: u32,
        ref sig: Span<felt252>,
    ) -> Option<Self::Value>;
    /// `H_msg(R, PK.seed, PK.root, msg)` split as `(md, tail)`: the low `8 * MD_BYTES` bits
    /// of `md` are the first `MD_BYTES` digest bytes and the low `8 * TAIL_BYTES` bits of
    /// `tail` are the remaining bytes, each read big-endian. Higher bits are never read.
    fn h_msg<P, +SlhParams<P>>(
        r: Self::Value, pk_seed: Self::Value, pk_root: Self::Value, msg: @Self::Msg,
    ) -> (u256, u128);
    /// The 16 bytes a WOTS+ key signs for node `v`, as a big-endian integer.
    fn wots_msg(v: Self::Value) -> u128;
    /// Whether two values are equal.
    fn equal(a: Self::Value, b: Self::Value) -> bool;
}

/// The two byte-level primitives `H_msg` needs from a byte backend.
trait ByteHash<T> {
    /// The plain 32-byte hash of an arbitrary byte string.
    fn hash_bytes(data: Span<u8>) -> [u32; 8];
    /// Appends the bytes encoded by native words `words` to `out`.
    fn append_bytes(words: Span<u32>, ref out: Array<u8>);
}

/// `H_msg` for the byte backends: `MGF1(R || PK.seed || Hash(R || PK.seed || PK.root || M), m)`
/// split into the first `md_bytes` bytes (at most 31) and the next `tail_bytes` bytes (at
/// most 16), each as a big-endian integer. `md_bytes + tail_bytes` is at most 64.
fn byte_h_msg<T, +ByteHash<T>>(
    r: Hash, pk_seed: Hash, pk_root: Hash, msg: Span<u8>, md_bytes: u32, tail_bytes: u32,
) -> (u256, u128) {
    let mut buf: Array<u8> = array![];
    ByteHash::<T>::append_bytes(r.span(), ref buf);
    ByteHash::<T>::append_bytes(pk_seed.span(), ref buf);
    ByteHash::<T>::append_bytes(pk_root.span(), ref buf);
    for b in msg {
        buf.append(*b);
    }
    let inner = ByteHash::<T>::hash_bytes(buf.span());
    // MGF1: Hash(seed || counter) for counter = 0, 1 (m <= 64).
    let mut block: Array<u8> = array![];
    ByteHash::<T>::append_bytes(r.span(), ref block);
    ByteHash::<T>::append_bytes(pk_seed.span(), ref block);
    ByteHash::<T>::append_bytes(inner.span(), ref block);
    let seed = block.span();
    block.append(0);
    block.append(0);
    block.append(0);
    block.append(0);
    let mut full: Array<u8> = array![];
    ByteHash::<T>::append_bytes(ByteHash::<T>::hash_bytes(block.span()).span(), ref full);
    if md_bytes + tail_bytes > 32 {
        let mut block1: Array<u8> = array![];
        for b in seed {
            block1.append(*b);
        }
        block1.append(0);
        block1.append(0);
        block1.append(0);
        block1.append(1);
        ByteHash::<T>::append_bytes(ByteHash::<T>::hash_bytes(block1.span()).span(), ref full);
    }
    let mut s = full.span();
    let mut md: felt252 = 0;
    let mut i: u32 = 0;
    while i != md_bytes {
        md = md * 256 + (*s.pop_front().unwrap()).into();
        i += 1;
    }
    let mut tail: u128 = 0;
    let mut j: u32 = 0;
    while j != tail_bytes {
        tail = tail * 256 + (*s.pop_front().unwrap()).into();
        j += 1;
    }
    (md.into(), tail)
}

/// The 32-byte message `0x00 || 0x00 || M` of the FIPS 205 pure interface with an empty
/// context, where `M` is the big-endian encoding of `message_hash`.
fn pure_message(message_hash: felt252) -> Span<u8> {
    let mut msg: Array<u8> = array![0, 0];
    let v: u256 = message_hash.into();
    append_u128_be(v.high, ref msg);
    append_u128_be(v.low, ref msg);
    msg.span()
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

/// Decodes one felt into native words (most significant limb first); `None` if the felt is
/// not below 2^128.
#[inline(always)]
fn decode_words(f: felt252) -> Option<Hash> {
    decode_words_nz(f, POW32_NZ)
}

/// [`decode_words`] with the divisor `nz = 2^32` passed in as a stored value.
#[inline(always)]
fn decode_words_nz(f: felt252, nz: NonZero<Pow32>) -> Option<Hash> {
    let v = match u128s_from_felt252(f) {
        U128sFromFelt252Result::Narrow(v) => v,
        U128sFromFelt252Result::Wide(_) => { return None; },
    };
    let (q, w3) = bounded_int_div_rem(v, nz);
    let (q, w2) = bounded_int_div_rem(q, nz);
    let (w0, w1) = bounded_int_div_rem(q, nz);
    Some([upcast(w0), upcast(w1), upcast(w2), upcast(w3)])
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

/// The tree-address prefix of ADRSc (bytes 0..8) as big-endian words: layer and the eight
/// tree-address bytes, with the last tree byte at the top of the third word.
#[inline(always)]
fn sha_adrs_prefix(layer: u32, tree: u64) -> (u32, u32, u32) {
    let (thi, tlo) = DivRem::div_rem(tree, 0x100000000_u64.try_into().unwrap());
    let thi: u32 = thi.try_into().unwrap();
    let tlo: u32 = tlo.try_into().unwrap();
    let (thi_top, thi_low8) = DivRem::div_rem(thi, 0x100_u32.try_into().unwrap());
    let (tlo_top, tlo_low8) = DivRem::div_rem(tlo, 0x100_u32.try_into().unwrap());
    (layer * POW24 + thi_top, thi_low8 * POW24 + tlo_top, tlo_low8 * POW24)
}

/// ADRSc words 4 and 5 for `w2` (below 2^16) and `w3`: word 4 holds `w2` and the high half
/// of `w3`; the low half of `w3` is returned pre-shifted into the high half of word 5.
#[inline(always)]
fn sha_var_words(w2: u32, w3: u32) -> (u32, u32) {
    let (w3h, w3l) = split16(w3);
    (w2 * POW16 + w3h, w3l * POW16)
}

impl Sha2Bytes of ByteHash<Sha2Backend> {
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

pub impl Sha2Hash of TweakableHash<Sha2Backend> {
    type Value = Hash;
    type Ctx = Box<[u32; 8]>;
    /// ADRSc words 0..3 (big-endian).
    type Base = [u32; 4];
    type Msg = Span<u8>;
    fn fused_wots<P, +SlhParams<P>>() -> bool {
        false
    }

    fn encode_message(message_hash: felt252) -> Span<u8> {
        pure_message(message_hash)
    }

    fn decode(f: felt252) -> Option<Hash> {
        decode_words(f)
    }

    fn decode_seed(f: felt252) -> Option<Hash> {
        decode_words(f)
    }

    fn init(pk_seed: Hash) -> Box<[u32; 8]> {
        let [s0, s1, s2, s3] = pk_seed;
        BoxTrait::new(
            sha256_compress(SHA256_IV, [s0, s1, s2, s3, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0]),
        )
    }

    fn base(ctx: @Box<[u32; 8]>, layer: u32, tree: u64, typ: u32, keypair: u32) -> [u32; 4] {
        let (p0, p1, p2) = sha_adrs_prefix(layer, tree);
        let (kh, kl) = split16(keypair);
        [p0, p1, p2 + typ * POW16 + kh, kl * POW16]
    }

    fn f(ctx: @Box<[u32; 8]>, base: @[u32; 4], w2: u32, w3: u32, m: Hash) -> Hash {
        let [w0, w1, w2_, w3_] = *base;
        let (w4, w5hi) = sha_var_words(w2, w3);
        let [a, b, c, d] = m;
        let (ah, al) = split16(a);
        let (bh, bl) = split16(b);
        let (ch, cl) = split16(c);
        let (dh, dl) = split16(d);
        // 38 message bytes after the seed block; 0x80 pad at byte 38; bit length 816.
        let out = sha256_compress_boxed(
            *ctx,
            [
                w0, w1, w2_, w3_, w4, w5hi + ah, al * POW16 + bh, bl * POW16 + ch, cl * POW16 + dh,
                dl * POW16 + 0x8000, 0, 0, 0, 0, 0, 816,
            ],
        );
        let [o0, o1, o2, o3, _, _, _, _] = out;
        [o0, o1, o2, o3]
    }

    fn h(ctx: @Box<[u32; 8]>, base: @[u32; 4], w2: u32, w3: u32, left: Hash, right: Hash) -> Hash {
        let [w0, w1, w2_, w3_] = *base;
        let (w4, w5hi) = sha_var_words(w2, w3);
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
            *ctx,
            [
                w0, w1, w2_, w3_, w4, w5hi + ah, al * POW16 + bh, bl * POW16 + ch, cl * POW16 + dh,
                dl * POW16 + eh, el * POW16 + fh, fl * POW16 + gh, gl * POW16 + hh,
                hl * POW16 + 0x8000, 0, 944,
            ],
        );
        let [o0, o1, o2, o3, _, _, _, _] = out;
        [o0, o1, o2, o3]
    }

    fn t(ctx: @Box<[u32; 8]>, base: @[u32; 4], values: Span<Hash>) -> Hash {
        let [w0, w1, w2, w3] = *base;
        let mut words = array![w0, w1, w2, w3, 0];
        let last = sha_push_shifted(ref words, 0, values);
        // The message is 22 + 16 l bytes, always 2 mod 4: the last word is half full.
        words.append(last + 0x8000);
        while words.len() % 16 != 14 {
            words.append(0);
        }
        words.append(0);
        words.append((64 + 22 + 16 * values.len()) * 8);
        let mut state = (*ctx).unbox();
        let mut s = words.span();
        while let Some(block) = s.multi_pop_front::<16>() {
            state = sha256_compress(state, (*block).unbox());
        }
        let [o0, o1, o2, o3, _, _, _, _] = state;
        [o0, o1, o2, o3]
    }

    fn chain(
        ctx: @Box<[u32; 8]>, base: @[u32; 4], chain: u32, v: Hash, start: u32, end: u32,
    ) -> Hash {
        let [w0, w1, w2, w3] = *base;
        let w4 = chain * POW16;
        let ctx = *ctx;
        let mut v = v;
        let mut a = start;
        while a != end {
            v = sha_chain_step(ctx, w0, w1, w2, w3, w4, a, v);
            a += 1;
        }
        v
    }

    fn wots_pk<P, +SlhParams<P>>(
        ctx: @Box<[u32; 8]>, layer: u32, tree: u64, leaf: u32, node: Hash, ref sig: Span<felt252>,
    ) -> Option<Hash> {
        crate::verify::wots_pk_generic::<P, Sha2Backend>(ctx, layer, tree, leaf, node, ref sig)
    }

    fn fused_climb() -> bool {
        false
    }

    fn climb(
        ctx: @Box<[u32; 8]>,
        base: @[u32; 4],
        node: Hash,
        index: u32,
        height: u32,
        ref sig: Span<felt252>,
    ) -> Option<Hash> {
        crate::verify::climb_generic::<Sha2Backend>(ctx, base, node, index, height, ref sig)
    }

    fn h_msg<P, +SlhParams<P>>(
        r: Hash, pk_seed: Hash, pk_root: Hash, msg: @Span<u8>,
    ) -> (u256, u128) {
        byte_h_msg::<
            Sha2Backend,
        >(r, pk_seed, pk_root, *msg, SlhParams::<P>::MD_BYTES, SlhParams::<P>::TAIL_BYTES)
    }

    fn wots_msg(v: Hash) -> u128 {
        let [a, b, c, d] = v;
        let a: u128 = a.into();
        let b: u128 = b.into();
        let c: u128 = c.into();
        let d: u128 = d.into();
        ((a * 0x100000000 + b) * 0x100000000 + c) * 0x100000000 + d
    }

    fn equal(a: Hash, b: Hash) -> bool {
        a == b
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

/// A hash address (below 256) shifted left by 8: its little-endian half-word in ADRSc.
type Addr8 = BoundedInt<0, 0xff00>;
type Word5 = BoundedInt<0, 0xffffff00>;
impl AddShl16Addr8 of AddHelper<Shl16, Addr8> {
    type Result = Word5;
}

/// `a * 256` for every WOTS+ hash address a < w - 1 (w <= 16).
const BLAKE_HASH_ADDRS: [Addr8; 15] = [
    0x000, 0x100, 0x200, 0x300, 0x400, 0x500, 0x600, 0x700, 0x800, 0x900, 0xa00, 0xb00, 0xc00,
    0xd00, 0xe00,
];

/// One WOTS+ chain step for BLAKE2s: `F` with hash address `addr8 / 256`, given the
/// precomputed little-endian ADRSc words 0..4. `nz` is `2^16`, passed in as a stored value.
#[inline(always)]
fn blake_chain_step(
    ctx: Box<[u32; 8]>,
    w0: u32,
    w1: u32,
    w2: u32,
    w3: u32,
    w4: u32,
    nz: NonZero<Pow16>,
    count: u32,
    addr8: Addr8,
    m: Hash,
) -> Hash {
    let [a, b, c, d] = m;
    let (ah, al) = bounded_int_div_rem(a, nz);
    let (bh, bl) = bounded_int_div_rem(b, nz);
    let (ch, cl) = bounded_int_div_rem(c, nz);
    let (dh, dl) = bounded_int_div_rem(d, nz);
    let out = blake2s_finalize(
        ctx,
        count,
        BoxTrait::new(
            [
                w0, w1, w2, w3, w4, upcast(bounded_int_add(bounded_int_mul(al, POW16_U), addr8)),
                join16(bl, ah), join16(cl, bh), join16(dl, ch), upcast(dh), 0, 0, 0, 0, 0, 0,
            ],
        ),
    )
        .unbox();
    let [o0, o1, o2, o3, _, _, _, _] = out;
    [o0, o1, o2, o3]
}

/// Runs the chain steps whose hash addresses (times 256) are `addrs`, at most 15, as
/// straight-line code: one block of eight, four, two and one steps, each taken or skipped.
fn blake_chain_run(
    ctx: Box<[u32; 8]>,
    w0: u32,
    w1: u32,
    w2: u32,
    w3: u32,
    w4: u32,
    nz: NonZero<Pow16>,
    count: u32,
    mut addrs: Span<Addr8>,
    v: Hash,
) -> Hash {
    // Takes the gas builtin, so the steps of skipped blocks are refunded.
    core::gas::redeposit_gas();
    let mut v = v;
    if let Some(oct) = addrs.multi_pop_front::<8>() {
        let [a0, a1, a2, a3, a4, a5, a6, a7] = (*oct).unbox();
        v = blake_chain_step(ctx, w0, w1, w2, w3, w4, nz, count, a0, v);
        v = blake_chain_step(ctx, w0, w1, w2, w3, w4, nz, count, a1, v);
        v = blake_chain_step(ctx, w0, w1, w2, w3, w4, nz, count, a2, v);
        v = blake_chain_step(ctx, w0, w1, w2, w3, w4, nz, count, a3, v);
        v = blake_chain_step(ctx, w0, w1, w2, w3, w4, nz, count, a4, v);
        v = blake_chain_step(ctx, w0, w1, w2, w3, w4, nz, count, a5, v);
        v = blake_chain_step(ctx, w0, w1, w2, w3, w4, nz, count, a6, v);
        v = blake_chain_step(ctx, w0, w1, w2, w3, w4, nz, count, a7, v);
    }
    if let Some(quad) = addrs.multi_pop_front::<4>() {
        let [a0, a1, a2, a3] = (*quad).unbox();
        v = blake_chain_step(ctx, w0, w1, w2, w3, w4, nz, count, a0, v);
        v = blake_chain_step(ctx, w0, w1, w2, w3, w4, nz, count, a1, v);
        v = blake_chain_step(ctx, w0, w1, w2, w3, w4, nz, count, a2, v);
        v = blake_chain_step(ctx, w0, w1, w2, w3, w4, nz, count, a3, v);
    }
    if let Some(pair) = addrs.multi_pop_front::<2>() {
        let [a0, a1] = (*pair).unbox();
        v = blake_chain_step(ctx, w0, w1, w2, w3, w4, nz, count, a0, v);
        v = blake_chain_step(ctx, w0, w1, w2, w3, w4, nz, count, a1, v);
    }
    if let Some(a) = addrs.pop_front() {
        v = blake_chain_step(ctx, w0, w1, w2, w3, w4, nz, count, *a, v);
    }
    v
}

/// Runs the chain steps whose hash addresses (times 256) are `addrs`, at most 3, as
/// straight-line code: one block of two and one step, each taken or skipped.
fn blake_chain_run_short(
    ctx: Box<[u32; 8]>,
    w0: u32,
    w1: u32,
    w2: u32,
    w3: u32,
    w4: u32,
    nz: NonZero<Pow16>,
    count: u32,
    mut addrs: Span<Addr8>,
    v: Hash,
) -> Hash {
    // Takes the gas builtin, so the steps of skipped blocks are refunded.
    core::gas::redeposit_gas();
    let mut v = v;
    if let Some(pair) = addrs.multi_pop_front::<2>() {
        let [a0, a1] = (*pair).unbox();
        v = blake_chain_step(ctx, w0, w1, w2, w3, w4, nz, count, a0, v);
        v = blake_chain_step(ctx, w0, w1, w2, w3, w4, nz, count, a1, v);
    }
    if let Some(a) = addrs.pop_front() {
        v = blake_chain_step(ctx, w0, w1, w2, w3, w4, nz, count, *a, v);
    }
    v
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

/// The tree-address prefix of ADRSc (bytes 0..8) as little-endian words: tree-address
/// bytes t0 (most significant) .. t7 after the layer byte; t7 is the low byte of the third word.
#[inline(always)]
fn blake_adrs_prefix(layer: u32, tree: u64) -> (u32, u32, u32) {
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

/// ADRSc word 4 for `w2` (below 256) and the high half of `w3`, and the low half of word 5
/// holding the low half of `w3` (little-endian words).
#[inline(always)]
fn blake_var_words(w2: u32, w3: u32) -> (u32, B16) {
    let (w3h, w3l) = bounded_int_div_rem(w3, POW16_NZ);
    let hi: Shl16 = bounded_int_mul(swap16b(w3h), POW16_U);
    let w2s: W2Shl8 = bounded_int_mul(w2, POW8_U);
    let word4: u32 = downcast(bounded_int_add(w2s, hi)).unwrap();
    (word4, swap16b(w3l))
}

type Pow8 = UnitInt<0x100>;
const POW8_NZ: NonZero<Pow8> = 0x100;
const POW8_U: Pow8 = 0x100;
type Q8 = BoundedInt<0, 0xff>;
type W2Shl8 = BoundedInt<0, 0xffffffff00>;
type Word4Wide = BoundedInt<0, 0x100fffeff00>;
impl DivRemB16By256 of DivRemHelper<B16, Pow8> {
    type DivT = Q8;
    type RemT = Q8;
}
impl MulQ8ByPow8 of MulHelper<Q8, Pow8> {
    type Result = Addr8;
}
impl AddAddr8Q8 of AddHelper<Addr8, Q8> {
    type Result = B16;
}
impl MulU32ByPow8 of MulHelper<u32, Pow8> {
    type Result = W2Shl8;
}
impl AddW2Shl8Shl16 of AddHelper<W2Shl8, Shl16> {
    type Result = Word4Wide;
}

/// Byte-swaps a 16-bit value: the little-endian half-word of two big-endian bytes.
#[inline(always)]
fn swap16b(v: B16) -> B16 {
    let (hi, lo) = bounded_int_div_rem(v, POW8_NZ);
    bounded_int_add(bounded_int_mul(lo, POW8_U), hi)
}

/// A value below 16 (one base-16 digit).
type Nib = BoundedInt<0, 15>;
type Q28 = BoundedInt<0, 0xfffffff>;
type Q24 = BoundedInt<0, 0xffffff>;
type Q20 = BoundedInt<0, 0xfffff>;
type Q12 = BoundedInt<0, 0xfff>;
type Pow4 = UnitInt<16>;
const POW4_NZ: NonZero<Pow4> = 16;
impl DivRemU32By16 of DivRemHelper<u32, Pow4> {
    type DivT = Q28;
    type RemT = Nib;
}
impl DivRemQ28By16 of DivRemHelper<Q28, Pow4> {
    type DivT = Q24;
    type RemT = Nib;
}
impl DivRemQ24By16 of DivRemHelper<Q24, Pow4> {
    type DivT = Q20;
    type RemT = Nib;
}
impl DivRemQ20By16 of DivRemHelper<Q20, Pow4> {
    type DivT = B16;
    type RemT = Nib;
}
impl DivRemB16By16 of DivRemHelper<B16, Pow4> {
    type DivT = Q12;
    type RemT = Nib;
}
impl DivRemQ12By16 of DivRemHelper<Q12, Pow4> {
    type DivT = Q8;
    type RemT = Nib;
}
impl DivRemQ8By16 of DivRemHelper<Q8, Pow4> {
    type DivT = Nib;
    type RemT = Nib;
}

/// The WOTS+ checksum value `len1 (w - 1) - sum(digits)` for w = 16 (at most 480).
type Csum = BoundedInt<0, 480>;
type Csum16 = BoundedInt<0, 30>;
impl DivRemCsumBy16 of DivRemHelper<Csum, Pow4> {
    type DivT = Csum16;
    type RemT = Nib;
}
impl DivRemCsum16By16 of DivRemHelper<Csum16, Pow4> {
    type DivT = BoundedInt<0, 1>;
    type RemT = Nib;
}

/// Appends the four words of `v` to a little-endian word stream at a 2-byte offset: `cur`
/// holds the pending low half of the next word; returns the new pending half.
#[inline(always)]
fn blake_push_value_shifted(ref words: Array<u32>, cur: B16, v: Hash, nz: NonZero<Pow16>) -> B16 {
    let [a, b, c, d] = v;
    let (ah, al) = bounded_int_div_rem(a, nz);
    let (bh, bl) = bounded_int_div_rem(b, nz);
    let (ch, cl) = bounded_int_div_rem(c, nz);
    let (dh, dl) = bounded_int_div_rem(d, nz);
    words.append(join16(al, cur));
    words.append(join16(bl, ah));
    words.append(join16(cl, bh));
    words.append(join16(dl, ch));
    dh
}

/// The first chain address (shifted left by 8) of a group of WOTS+ chains: word 4 of ADRSc.
type ChainBase = BoundedInt<0, 0x2000>;
impl AddChainBase1 of AddHelper<ChainBase, UnitInt<0x100>> {
    type Result = BoundedInt<0x100, 0x2100>;
}
impl AddChainBase2 of AddHelper<ChainBase, UnitInt<0x200>> {
    type Result = BoundedInt<0x200, 0x2200>;
}
impl AddChainBase3 of AddHelper<ChainBase, UnitInt<0x300>> {
    type Result = BoundedInt<0x300, 0x2300>;
}
impl AddChainBase4 of AddHelper<ChainBase, UnitInt<0x400>> {
    type Result = BoundedInt<0x400, 0x2400>;
}
impl AddChainBase5 of AddHelper<ChainBase, UnitInt<0x500>> {
    type Result = BoundedInt<0x500, 0x2500>;
}
impl AddChainBase6 of AddHelper<ChainBase, UnitInt<0x600>> {
    type Result = BoundedInt<0x600, 0x2600>;
}
impl AddChainBase7 of AddHelper<ChainBase, UnitInt<0x700>> {
    type Result = BoundedInt<0x700, 0x2700>;
}
const OFF1: UnitInt<0x100> = 0x100;
const OFF2: UnitInt<0x200> = 0x200;
const OFF3: UnitInt<0x300> = 0x300;
const OFF4: UnitInt<0x400> = 0x400;
const OFF5: UnitInt<0x500> = 0x500;
const OFF6: UnitInt<0x600> = 0x600;
const OFF7: UnitInt<0x700> = 0x700;
impl SubFifteenNib of SubHelper<UnitInt<15>, Nib> {
    type Result = Nib;
}
extern fn bounded_int_sub<Lhs, Rhs, impl H: SubHelper<Lhs, Rhs>>(
    lhs: Lhs, rhs: Rhs,
) -> H::Result nopanic;

/// One WOTS+ chain (w = 16) of a public-key recovery: decodes the signature value `f`,
/// applies `F` from hash address `digit` to 14 under chain word `w4`, and appends the end
/// of the chain to the `T_len` word stream (`cur` is the pending half-word).
#[inline(always)]
fn blake_wots_chain(
    ctx: Box<[u32; 8]>,
    w0: u32,
    w1: u32,
    w2: u32,
    w3: u32,
    w4: u32,
    digit: Nib,
    f: felt252,
    ref words: Array<u32>,
    cur: B16,
    nz16: NonZero<Pow16>,
    nz32: NonZero<Pow32>,
) -> Option<B16> {
    let v = decode_words_nz(f, nz32)?;
    let fifteen: UnitInt<15> = 15;
    let steps: Nib = bounded_int_sub(fifteen, digit);
    let addrs = BLAKE_HASH_ADDRS.span().slice(upcast(digit), upcast(steps));
    let v = blake_chain_run(ctx, w0, w1, w2, w3, w4, nz16, 64 + 38, addrs, v);
    Some(blake_push_value_shifted(ref words, cur, v, nz16))
}

/// The eight WOTS+ chains (w = 16) whose digits are the base-16 digits of the four bytes of
/// little-endian node word `w` (most significant digit of the first byte first), with chain
/// words `base, base + 0x100, ...`. Reads eight felts from `sig`; returns the pending
/// half-word of the `T_len` stream and the sum of the eight digits.
fn blake_wots_word(
    ctx: Box<[u32; 8]>,
    w0: u32,
    w1: u32,
    w2: u32,
    w3: u32,
    base: ChainBase,
    w: u32,
    ref sig: Span<felt252>,
    ref words: Array<u32>,
    cur: B16,
    nz16: NonZero<Pow16>,
    nz32: NonZero<Pow32>,
) -> Option<(B16, felt252)> {
    let (q, n0) = bounded_int_div_rem(w, POW4_NZ);
    let (q, n1) = bounded_int_div_rem(q, POW4_NZ);
    let (q, n2) = bounded_int_div_rem(q, POW4_NZ);
    let (q, n3) = bounded_int_div_rem(q, POW4_NZ);
    let (q, n4) = bounded_int_div_rem(q, POW4_NZ);
    let (q, n5) = bounded_int_div_rem(q, POW4_NZ);
    let (n7, n6) = bounded_int_div_rem(q, POW4_NZ);
    let fs = sig.multi_pop_front::<8>()?;
    let [f0, f1, f2, f3, f4, f5, f6, f7] = (*fs).unbox();
    let cur = blake_wots_chain(
        ctx, w0, w1, w2, w3, upcast(base), n1, f0, ref words, cur, nz16, nz32,
    )?;
    let w4: u32 = upcast(bounded_int_add(base, OFF1));
    let cur = blake_wots_chain(ctx, w0, w1, w2, w3, w4, n0, f1, ref words, cur, nz16, nz32)?;
    let w4: u32 = upcast(bounded_int_add(base, OFF2));
    let cur = blake_wots_chain(ctx, w0, w1, w2, w3, w4, n3, f2, ref words, cur, nz16, nz32)?;
    let w4: u32 = upcast(bounded_int_add(base, OFF3));
    let cur = blake_wots_chain(ctx, w0, w1, w2, w3, w4, n2, f3, ref words, cur, nz16, nz32)?;
    let w4: u32 = upcast(bounded_int_add(base, OFF4));
    let cur = blake_wots_chain(ctx, w0, w1, w2, w3, w4, n5, f4, ref words, cur, nz16, nz32)?;
    let w4: u32 = upcast(bounded_int_add(base, OFF5));
    let cur = blake_wots_chain(ctx, w0, w1, w2, w3, w4, n4, f5, ref words, cur, nz16, nz32)?;
    let w4: u32 = upcast(bounded_int_add(base, OFF6));
    let cur = blake_wots_chain(ctx, w0, w1, w2, w3, w4, n7, f6, ref words, cur, nz16, nz32)?;
    let w4: u32 = upcast(bounded_int_add(base, OFF7));
    let cur = blake_wots_chain(ctx, w0, w1, w2, w3, w4, n6, f7, ref words, cur, nz16, nz32)?;
    let sum: felt252 = upcast::<Nib, felt252>(n0)
        + upcast(n1)
        + upcast(n2)
        + upcast(n3)
        + upcast(n4)
        + upcast(n5)
        + upcast(n6)
        + upcast(n7);
    Some((cur, sum))
}

/// BLAKE2s over a little-endian word stream whose length is a non-zero multiple of 16,
/// starting from `state` after `prior_bytes` bytes; the message is `total_bytes` bytes in all
/// (the zero padding of the last block is already in `words`).
fn blake_absorb_blocks(
    mut state: Box<[u32; 8]>, prior_bytes: u32, mut words: Span<u32>, total_bytes: u32,
) -> [u32; 8] {
    let mut count = prior_bytes;
    while words.len() > 16 {
        let block = words.multi_pop_front::<16>().unwrap();
        count += 64;
        state = blake2s_compress(state, count, *block);
    }
    let block = words.multi_pop_front::<16>().unwrap();
    blake2s_finalize(state, total_bytes, *block).unbox()
}

/// The WOTS+ public key for w = 16 with BLAKE2s (see [`TweakableHash::wots_pk`]): the 32
/// message digits come straight from the node words and the 3 checksum digits from their
/// sum (FIPS 205 Algorithm 7, lines 1-7 with lg_w = 4); each chain is completed and appended
/// to the `T_len` word stream at once.
fn blake_wots_pk_w16(
    ctx: @Box<[u32; 8]>, layer: u32, tree: u64, leaf: u32, node: Hash, ref sig: Span<felt252>,
) -> Option<Hash> {
    let (p0, p1, p2) = blake_adrs_prefix(layer, tree);
    let (kh, kl) = split16(leaf);
    let kw2 = swap16(kh) * POW16;
    let w3 = swap16(kl);
    // WOTS_HASH (type 0) and WOTS_PK (type 1) addresses share all other words.
    let w0 = p0;
    let w1 = p1;
    let w2 = p2 + kw2;
    let ctx = *ctx;
    let [a, b, c, d] = node;
    let mut words: Array<u32> = array![p0, p1, p2 + POW8 + kw2, w3, 0];
    let (cur, s0) = blake_wots_word(
        ctx, w0, w1, w2, w3, 0, a, ref sig, ref words, 0, POW16_NZ, POW32_NZ,
    )?;
    let (cur, s1) = blake_wots_word(
        ctx, w0, w1, w2, w3, 0x800, b, ref sig, ref words, cur, POW16_NZ, POW32_NZ,
    )?;
    let (cur, s2) = blake_wots_word(
        ctx, w0, w1, w2, w3, 0x1000, c, ref sig, ref words, cur, POW16_NZ, POW32_NZ,
    )?;
    let (cur, s3) = blake_wots_word(
        ctx, w0, w1, w2, w3, 0x1800, d, ref sig, ref words, cur, POW16_NZ, POW32_NZ,
    )?;
    // The digit sum is at most 32 * 15 = 480, so the checksum is in [0, 480].
    let csum: Csum = (480 - (s0 + s1 + s2 + s3)).try_into().unwrap();
    let (q, c2) = bounded_int_div_rem(csum, POW4_NZ);
    let (c0, c1) = bounded_int_div_rem(q, POW4_NZ);
    let fs = sig.multi_pop_front::<3>()?;
    let [f0, f1, f2] = (*fs).unbox();
    let cur = blake_wots_chain(
        ctx, w0, w1, w2, w3, 0x2000, upcast(c0), f0, ref words, cur, POW16_NZ, POW32_NZ,
    )?;
    let cur = blake_wots_chain(
        ctx, w0, w1, w2, w3, 0x2100, c1, f1, ref words, cur, POW16_NZ, POW32_NZ,
    )?;
    let cur = blake_wots_chain(
        ctx, w0, w1, w2, w3, 0x2200, c2, f2, ref words, cur, POW16_NZ, POW32_NZ,
    )?;
    // 22 + 35 * 16 = 582 bytes: 146 words, zero-padded to 160.
    words.append(upcast(cur));
    words.append(0);
    words.append(0);
    words.append(0);
    words.append(0);
    words.append(0);
    words.append(0);
    words.append(0);
    words.append(0);
    words.append(0);
    words.append(0);
    words.append(0);
    words.append(0);
    words.append(0);
    words.append(0);
    let out = blake_absorb_blocks(ctx, 64, words.span(), 64 + 582);
    let [o0, o1, o2, o3, _, _, _, _] = out;
    Some([o0, o1, o2, o3])
}

/// `2^(8k)` for k = 0..15.
const POW256: [u128; 16] = [
    0x1, 0x100, 0x10000, 0x1000000, 0x100000000, 0x10000000000, 0x1000000000000, 0x100000000000000,
    0x10000000000000000, 0x1000000000000000000, 0x100000000000000000000, 0x10000000000000000000000,
    0x1000000000000000000000000, 0x100000000000000000000000000, 0x10000000000000000000000000000,
    0x1000000000000000000000000000000,
];

/// The 16 bytes held by little-endian words `w`, read as a big-endian integer.
#[inline(always)]
fn blake_words_be(a: u32, b: u32, c: u32, d: u32) -> u128 {
    let le: felt252 = a.into()
        + b.into() * 0x100000000
        + c.into() * 0x10000000000000000
        + d.into() * 0x1000000000000000000000000;
    u128_byte_reverse(le.try_into().unwrap())
}

type Q112 = BoundedInt<0, 0xffffffffffffffffffffffffffff>;
type Q80 = BoundedInt<0, 0xffffffffffffffffffff>;
type Q48 = BoundedInt<0, 0xffffffffffff>;
impl DivRemU128ByPow16 of DivRemHelper<u128, Pow16> {
    type DivT = Q112;
    type RemT = B16;
}
impl DivRemQ112ByPow32 of DivRemHelper<Q112, Pow32> {
    type DivT = Q80;
    type RemT = W32;
}
impl DivRemQ80ByPow32 of DivRemHelper<Q80, Pow32> {
    type DivT = Q48;
    type RemT = W32;
}
impl DivRemQ48ByPow32 of DivRemHelper<Q48, Pow32> {
    type DivT = B16;
    type RemT = W32;
}

/// The little-endian words of the 16 big-endian bytes of `v` placed at a 2-byte offset:
/// `(lo, w1, w2, w3, hi)` where `lo` is the high half of the first word, `w1..w3` are whole
/// words and `hi` is the low half of the fifth word.
#[inline(always)]
fn blake_be_shifted(v: u128) -> (B16, u32, u32, u32, B16) {
    let rev = u128_byte_reverse(v);
    let (q, lo) = bounded_int_div_rem(rev, POW16_NZ);
    let (q, w1) = bounded_int_div_rem(q, POW32_NZ);
    let (q, w2) = bounded_int_div_rem(q, POW32_NZ);
    let (hi, w3) = bounded_int_div_rem(q, POW32_NZ);
    (lo, upcast(w1), upcast(w2), upcast(w3), hi)
}

/// `H_msg` for BLAKE2s at word level, hashing the same bytes as the byte-level definition:
/// `MGF1(R || PK.seed || BLAKE2s(R || PK.seed || PK.root || 0x00 || 0x00 || M), m)` with `M`
/// the 32-byte big-endian encoding of `message_hash`. The MGF1 seed block is compressed once
/// and finalized once per counter.
fn blake_h_msg<P, +SlhParams<P>>(
    r: Hash, pk_seed: Hash, pk_root: Hash, message_hash: felt252,
) -> (u256, u128) {
    let [r0, r1, r2, r3] = r;
    let [s0, s1, s2, s3] = pk_seed;
    let [t0, t1, t2, t3] = pk_root;
    let m: u256 = message_hash.into();
    let (h_lo, h1, h2, h3, h_hi) = blake_be_shifted(m.high);
    let (l_lo, l1, l2, l3, l_hi) = blake_be_shifted(m.low);
    // 48 + 34 = 82 bytes: one full block and 18 bytes.
    let state = blake2s_compress(
        BoxTrait::new(BLAKE2S_256_INIT),
        64,
        BoxTrait::new(
            [r0, r1, r2, r3, s0, s1, s2, s3, t0, t1, t2, t3, join16(h_lo, 0), h1, h2, h3],
        ),
    );
    let inner = blake2s_finalize(
        state,
        82,
        BoxTrait::new(
            [join16(l_lo, h_hi), l1, l2, l3, upcast(l_hi), 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0],
        ),
    )
        .unbox();
    let [i0, i1, i2, i3, i4, i5, i6, i7] = inner;
    // MGF1 seed: R || PK.seed || inner (64 bytes), then the 4-byte big-endian counter.
    let seed = blake2s_compress(
        BoxTrait::new(BLAKE2S_256_INIT),
        64,
        BoxTrait::new([r0, r1, r2, r3, s0, s1, s2, s3, i0, i1, i2, i3, i4, i5, i6, i7]),
    );
    let out0 = blake2s_finalize(seed, 68, BoxTrait::new([0; 16])).unbox();
    let [o0, o1, o2, o3, o4, o5, o6, o7] = out0;
    let d = u256 { high: blake_words_be(o0, o1, o2, o3), low: blake_words_be(o4, o5, o6, o7) };
    let md_bytes = SlhParams::<P>::MD_BYTES;
    let tail_bytes = SlhParams::<P>::TAIL_BYTES;
    let rest_bytes = 32 - md_bytes;
    let div: u256 = (*POW256.span()[rest_bytes]).into();
    let (md, rest) = DivRem::div_rem(d, div.try_into().unwrap());
    let rest = rest.low;
    let tail = if rest_bytes >= tail_bytes {
        rest / *POW256.span()[rest_bytes - tail_bytes]
    } else {
        let extra = tail_bytes - rest_bytes;
        let out1 = blake2s_finalize(
            seed, 68, BoxTrait::new([0x1000000, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0]),
        )
            .unbox();
        let [p0, p1, p2, p3, _, _, _, _] = out1;
        let next = blake_words_be(p0, p1, p2, p3);
        rest * *POW256.span()[extra] + next / *POW256.span()[16 - extra]
    };
    (md, tail)
}

type Half32 = BoundedInt<0, 0x7fffffff>;
type Bit = BoundedInt<0, 1>;
type Two = UnitInt<2>;
const TWO_NZ: NonZero<Two> = 2;
impl DivRemU32By2 of DivRemHelper<u32, Two> {
    type DivT = Half32;
    type RemT = Bit;
}

/// `H` with ADRSc words `w0..w4` and the low half of word 5 (`w5lo`) on `left || right`;
/// `nz` is `2^16` and `count` the byte count `64 + 54`, both passed in as stored values.
#[inline(always)]
fn blake_h_words(
    ctx: Box<[u32; 8]>,
    w0: u32,
    w1: u32,
    w2: u32,
    w3: u32,
    w4: u32,
    w5lo: B16,
    left: Hash,
    right: Hash,
    nz: NonZero<Pow16>,
    count: u32,
) -> Hash {
    let [a, b, c, d] = left;
    let [e, f, g, h] = right;
    let (ah, al) = bounded_int_div_rem(a, nz);
    let (bh, bl) = bounded_int_div_rem(b, nz);
    let (ch, cl) = bounded_int_div_rem(c, nz);
    let (dh, dl) = bounded_int_div_rem(d, nz);
    let (eh, el) = bounded_int_div_rem(e, nz);
    let (fh, fl) = bounded_int_div_rem(f, nz);
    let (gh, gl) = bounded_int_div_rem(g, nz);
    let (hh, hl) = bounded_int_div_rem(h, nz);
    let out = blake2s_finalize(
        ctx,
        count,
        BoxTrait::new(
            [
                w0, w1, w2, w3, w4, join16(al, w5lo), join16(bl, ah), join16(cl, bh),
                join16(dl, ch), join16(el, dh), join16(fl, eh), join16(gl, fh), join16(hl, gh),
                upcast(hh), 0, 0,
            ],
        ),
    )
        .unbox();
    let [o0, o1, o2, o3, _, _, _, _] = out;
    [o0, o1, o2, o3]
}

/// [`TweakableHash::climb`] for BLAKE2s, with the divisors and the `H` byte count passed in
/// as stored values.
fn blake_climb(
    ctx: Box<[u32; 8]>,
    base: [u32; 4],
    node: Hash,
    index: u32,
    height: u32,
    ref sig: Span<felt252>,
    nz16: NonZero<Pow16>,
    nz32: NonZero<Pow32>,
    count: u32,
) -> Option<Hash> {
    let [w0, w1, w2, w3] = base;
    let mut node = node;
    let mut idx = index;
    let mut j: u32 = 0;
    while j != height {
        let auth = decode_words_nz(*sig.pop_front()?, nz32)?;
        let (q, bit) = bounded_int_div_rem(idx, TWO_NZ);
        idx = upcast(q);
        j += 1;
        let (w4, w5lo) = blake_var_words(j, idx);
        node =
            if bit == 0 {
                blake_h_words(ctx, w0, w1, w2, w3, w4, w5lo, node, auth, nz16, count)
            } else {
                blake_h_words(ctx, w0, w1, w2, w3, w4, w5lo, auth, node, nz16, count)
            };
    }
    Some(node)
}

type Crumb = BoundedInt<0, 3>;
type Pow2b = UnitInt<4>;
const POW2B_NZ: NonZero<Pow2b> = 4;
impl DivRemNibBy4 of DivRemHelper<Nib, Pow2b> {
    type DivT = Crumb;
    type RemT = Crumb;
}
/// The WOTS+ checksum for w = 4: `64 * 3 - sum(digits)`, at most 192.
type Csum4 = BoundedInt<0, 192>;
impl DivRemCsum4By4 of DivRemHelper<Csum4, Pow2b> {
    type DivT = BoundedInt<0, 48>;
    type RemT = Crumb;
}
impl DivRemCsum4bBy4 of DivRemHelper<BoundedInt<0, 48>, Pow2b> {
    type DivT = BoundedInt<0, 12>;
    type RemT = Crumb;
}
impl DivRemCsum4cBy4 of DivRemHelper<BoundedInt<0, 12>, Pow2b> {
    type DivT = Crumb;
    type RemT = Crumb;
}

/// Appends the two base-4 digits of nibble `n`, most significant first; returns their sum.
#[inline(always)]
fn blake_push_crumbs(ref digits: Array<u32>, n: Nib) -> felt252 {
    let (hi, lo) = bounded_int_div_rem(n, POW2B_NZ);
    digits.append(upcast(hi));
    digits.append(upcast(lo));
    upcast::<Crumb, felt252>(hi) + upcast(lo)
}

/// Appends the sixteen base-4 digits of the four bytes of little-endian word `w` (most
/// significant digit of the first byte first) and returns their sum.
fn blake_push_digits_w4(ref digits: Array<u32>, w: u32) -> felt252 {
    let (q, n0) = bounded_int_div_rem(w, POW4_NZ);
    let (q, n1) = bounded_int_div_rem(q, POW4_NZ);
    let (q, n2) = bounded_int_div_rem(q, POW4_NZ);
    let (q, n3) = bounded_int_div_rem(q, POW4_NZ);
    let (q, n4) = bounded_int_div_rem(q, POW4_NZ);
    let (q, n5) = bounded_int_div_rem(q, POW4_NZ);
    let (n7, n6) = bounded_int_div_rem(q, POW4_NZ);
    blake_push_crumbs(ref digits, n1)
        + blake_push_crumbs(ref digits, n0)
        + blake_push_crumbs(ref digits, n3)
        + blake_push_crumbs(ref digits, n2)
        + blake_push_crumbs(ref digits, n5)
        + blake_push_crumbs(ref digits, n4)
        + blake_push_crumbs(ref digits, n7)
        + blake_push_crumbs(ref digits, n6)
}

/// The WOTS+ public key for w = 4 with BLAKE2s (see [`TweakableHash::wots_pk`]): 64
/// message digits from the node words, 4 checksum digits (FIPS 205 Algorithm 7, lines 1-7
/// with lg_w = 2), each chain completed and appended to the `T_len` word stream at once.
fn blake_wots_pk_w4(
    ctx: @Box<[u32; 8]>, layer: u32, tree: u64, leaf: u32, node: Hash, ref sig: Span<felt252>,
) -> Option<Hash> {
    let (p0, p1, p2) = blake_adrs_prefix(layer, tree);
    let (kh, kl) = split16(leaf);
    let kw2 = swap16(kh) * POW16;
    let w3 = swap16(kl);
    let w0 = p0;
    let w1 = p1;
    let w2 = p2 + kw2;
    let ctx = *ctx;
    let [a, b, c, d] = node;
    let mut digits: Array<u32> = array![];
    let sum = blake_push_digits_w4(ref digits, a)
        + blake_push_digits_w4(ref digits, b)
        + blake_push_digits_w4(ref digits, c)
        + blake_push_digits_w4(ref digits, d);
    // The digit sum is at most 64 * 3 = 192, so the checksum is in [0, 192].
    let csum: Csum4 = (192 - sum).try_into().unwrap();
    let (q, c3) = bounded_int_div_rem(csum, POW2B_NZ);
    let (q, c2) = bounded_int_div_rem(q, POW2B_NZ);
    let (c0, c1) = bounded_int_div_rem(q, POW2B_NZ);
    digits.append(upcast(c0));
    digits.append(upcast(c1));
    digits.append(upcast(c2));
    digits.append(upcast(c3));
    let mut words: Array<u32> = array![p0, p1, p2 + POW8 + kw2, w3, 0];
    let mut cur: B16 = 0;
    let mut w4: u32 = 0;
    for digit in digits {
        let v = decode_words_nz(*sig.pop_front()?, POW32_NZ)?;
        let addrs = BLAKE_HASH_ADDRS.span().slice(digit, 3 - digit);
        let v = blake_chain_run_short(ctx, w0, w1, w2, w3, w4, POW16_NZ, 64 + 38, addrs, v);
        cur = blake_push_value_shifted(ref words, cur, v, POW16_NZ);
        w4 += POW8;
    }
    // 22 + 68 * 16 = 1110 bytes: 278 words, zero-padded to 288.
    words.append(upcast(cur));
    words.append(0);
    words.append(0);
    words.append(0);
    words.append(0);
    words.append(0);
    words.append(0);
    words.append(0);
    words.append(0);
    words.append(0);
    words.append(0);
    let out = blake_absorb_blocks(ctx, 64, words.span(), 64 + 1110);
    let [o0, o1, o2, o3, _, _, _, _] = out;
    Some([o0, o1, o2, o3])
}

impl Blake2sBytes of ByteHash<Blake2sBackend> {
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

pub impl Blake2sHash of TweakableHash<Blake2sBackend> {
    type Value = Hash;
    type Ctx = Box<[u32; 8]>;
    /// ADRSc words 0..3 (little-endian).
    type Base = [u32; 4];
    /// The message hash itself; `H_msg` hashes its 32-byte big-endian encoding after the
    /// two zero bytes of the pure interface.
    type Msg = felt252;
    fn fused_wots<P, +SlhParams<P>>() -> bool {
        SlhParams::<P>::W == 16 || SlhParams::<P>::W == 4
    }

    fn encode_message(message_hash: felt252) -> felt252 {
        message_hash
    }

    fn decode(f: felt252) -> Option<Hash> {
        decode_words(f)
    }

    fn decode_seed(f: felt252) -> Option<Hash> {
        decode_words(f)
    }

    fn init(pk_seed: Hash) -> Box<[u32; 8]> {
        let [s0, s1, s2, s3] = pk_seed;
        blake2s_compress(
            BoxTrait::new(BLAKE2S_256_INIT),
            64,
            BoxTrait::new([s0, s1, s2, s3, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0]),
        )
    }

    fn base(ctx: @Box<[u32; 8]>, layer: u32, tree: u64, typ: u32, keypair: u32) -> [u32; 4] {
        let (p0, p1, p2) = blake_adrs_prefix(layer, tree);
        let (kh, kl) = split16(keypair);
        [p0, p1, p2 + typ * POW8 + swap16(kh) * POW16, swap16(kl)]
    }

    fn f(ctx: @Box<[u32; 8]>, base: @[u32; 4], w2: u32, w3: u32, m: Hash) -> Hash {
        let [w0, w1, w2_, w3_] = *base;
        let (w4, w5lo) = blake_var_words(w2, w3);
        let [a, b, c, d] = m;
        let (ah, al) = split16b(a);
        let (bh, bl) = split16b(b);
        let (ch, cl) = split16b(c);
        let (dh, dl) = split16b(d);
        let out = blake2s_finalize(
            *ctx,
            64 + 38,
            BoxTrait::new(
                [
                    w0, w1, w2_, w3_, w4, join16(al, w5lo), join16(bl, ah), join16(cl, bh),
                    join16(dl, ch), upcast(dh), 0, 0, 0, 0, 0, 0,
                ],
            ),
        )
            .unbox();
        let [o0, o1, o2, o3, _, _, _, _] = out;
        [o0, o1, o2, o3]
    }

    fn h(ctx: @Box<[u32; 8]>, base: @[u32; 4], w2: u32, w3: u32, left: Hash, right: Hash) -> Hash {
        let [w0, w1, w2_, w3_] = *base;
        let (w4, w5lo) = blake_var_words(w2, w3);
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
            *ctx,
            64 + 54,
            BoxTrait::new(
                [
                    w0, w1, w2_, w3_, w4, join16(al, w5lo), join16(bl, ah), join16(cl, bh),
                    join16(dl, ch), join16(el, dh), join16(fl, eh), join16(gl, fh), join16(hl, gh),
                    upcast(hh), 0, 0,
                ],
            ),
        )
            .unbox();
        let [o0, o1, o2, o3, _, _, _, _] = out;
        [o0, o1, o2, o3]
    }

    fn t(ctx: @Box<[u32; 8]>, base: @[u32; 4], values: Span<Hash>) -> Hash {
        let [w0, w1, w2, w3] = *base;
        let mut words = array![w0, w1, w2, w3, 0];
        let last = blake_push_shifted(ref words, 0, values);
        words.append(last);
        let out = blake_absorb((*ctx).unbox(), 64, words.span(), 22 + 16 * values.len());
        let [o0, o1, o2, o3, _, _, _, _] = out;
        [o0, o1, o2, o3]
    }

    #[inline(always)]
    fn chain(
        ctx: @Box<[u32; 8]>, base: @[u32; 4], chain: u32, v: Hash, start: u32, end: u32,
    ) -> Hash {
        let [w0, w1, w2, w3] = *base;
        let addrs = BLAKE_HASH_ADDRS.span().slice(start, end - start);
        if end == 15 {
            blake_chain_run(*ctx, w0, w1, w2, w3, chain * POW8, POW16_NZ, 64 + 38, addrs, v)
        } else {
            blake_chain_run_short(*ctx, w0, w1, w2, w3, chain * POW8, POW16_NZ, 64 + 38, addrs, v)
        }
    }

    fn wots_pk<P, +SlhParams<P>>(
        ctx: @Box<[u32; 8]>, layer: u32, tree: u64, leaf: u32, node: Hash, ref sig: Span<felt252>,
    ) -> Option<Hash> {
        if SlhParams::<P>::W == 16 {
            blake_wots_pk_w16(ctx, layer, tree, leaf, node, ref sig)
        } else if SlhParams::<P>::W == 4 {
            blake_wots_pk_w4(ctx, layer, tree, leaf, node, ref sig)
        } else {
            crate::verify::wots_pk_generic::<
                P, Blake2sBackend,
            >(ctx, layer, tree, leaf, node, ref sig)
        }
    }

    fn fused_climb() -> bool {
        true
    }

    fn climb(
        ctx: @Box<[u32; 8]>,
        base: @[u32; 4],
        node: Hash,
        index: u32,
        height: u32,
        ref sig: Span<felt252>,
    ) -> Option<Hash> {
        blake_climb(*ctx, *base, node, index, height, ref sig, POW16_NZ, POW32_NZ, 64 + 54)
    }

    fn h_msg<P, +SlhParams<P>>(
        r: Hash, pk_seed: Hash, pk_root: Hash, msg: @felt252,
    ) -> (u256, u128) {
        blake_h_msg::<P>(r, pk_seed, pk_root, *msg)
    }

    fn wots_msg(v: Hash) -> u128 {
        let mut bytes: Array<u8> = array![];
        Blake2sBytes::append_bytes(v.span(), ref bytes);
        let mut acc: u128 = 0;
        for b in bytes {
            acc = acc * 256 + b.into();
        }
        acc
    }

    fn equal(a: Hash, b: Hash) -> bool {
        a == b
    }
}
