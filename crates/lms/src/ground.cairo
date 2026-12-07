//! The ground ratchet: the standard W1 ratchet of [`crate::ratchet`] (LMS_SHAKE_M24_H5 with
//! LMOTS_SHAKE_N24_W1, one LMS key pair per slot) with a signer-chosen message field and a
//! cap on chain steps.
//!
//! The signature is one RFC 8554 LMS signature, unchanged. What changes is the message and
//! how the felts carry the signature:
//!
//! - The signed message is
//!
//!   ```text
//!   tx_hash (32 bytes, little-endian) || u32(lms_type) || u32(ots_type) || I' || T'[1] || G
//!   ```
//!
//!   where `G` is 8 bytes the signer picks. A W1 verifier runs one chain step for every zero
//!   bit of `Q` and of its checksum, and `Q` depends on the message. The signer tries values
//!   of `G` (hashing only public data: `I`, `q`, `C` and the message) and signs once, with the
//!   one-time key, the message whose `Q` needs few steps. `C` stays a single draw from the
//!   device's random bit generator, as SP 800-208 Section 6.1 asks.
//! - The account rejects a signature whose `Q` needs more than `max_steps` chain steps,
//!   before it runs any chain ("too many chain steps"). So every accepted signature, and
//!   every rejected one, costs at most the price of `max_steps` steps.
//! - The 4,800 bytes `Y = y[0] || ... || y[199]` travel in the lane alignment of the OTS
//!   public key hash, whose input `I || u32(q) || u16(D_PBLC) || z[0] || ...` puts `z[0]` 22
//!   bytes in, 6 bytes past a lane boundary. The felts are `h0 = Y[0..2]` (below 2^16), then
//!   `F[k] = Y[2 + 24k .. 26 + 24k]` read as a little-endian integer for `k < 199` (below
//!   2^192), and `F[199] = Y[4778..4800]` (below 2^176). A revealed chain end (digit 1) then
//!   goes into the hash input as three whole lanes with no shifting. The mapping between `Y`
//!   and these felts is one-to-one; a felt out of range is rejected.
//!
//! Signature felts (213):
//!
//! ```text
//! [I', T'[1], G, q, ots_type, C, h0, F[0..200], lms_type, path[0..5]]
//! ```
//!
//! `I'`, `T'[1]`, `C` and the path nodes use the felt forms of [`crate::lms`].

use corelib_imports::bounded_int::{
    AddHelper, BoundedInt, DivRemHelper, MulHelper, UnitInt, bounded_int_div_rem, downcast, upcast,
};
use corelib_imports::integer::{U128sFromFelt252Result, u128s_from_felt252};
use starknet::SyscallResultTrait;
use crate::lms::{
    B48, D_MESG, D_PBLC, Id, bswap32, decode, decode_id, header, leaf_to_root, pub_lanes, push,
    push_hash,
};
use crate::params::{LmsSet, ShakeH5W1};
use crate::ratchet::RatchetKey;
use crate::shake::{PAD_END, shake192_padded};

/// Felts in a ground ratchet signature.
pub const SIG_FELTS: u32 = 213;

type B1 = BoundedInt<0, 1>;
type B2 = BoundedInt<0, 3>;
type B3 = BoundedInt<0, 7>;
type B4 = BoundedInt<0, 15>;
type B5 = BoundedInt<0, 31>;
type B6 = BoundedInt<0, 63>;
type B7 = BoundedInt<0, 127>;
type B8 = BoundedInt<0, 0xff>;
type B16 = BoundedInt<0, 0xffff>;
type B24 = BoundedInt<0, 0xffffff>;
type B32 = BoundedInt<0, 0xffffffff>;
type B40 = BoundedInt<0, 0xffffffffff>;
type B56 = BoundedInt<0, 0xffffffffffffff>;
type B64 = BoundedInt<0, 0xffffffffffffffff>;
type B112 = BoundedInt<0, 0xffffffffffffffffffffffffffff>;
type B128 = BoundedInt<0, 0xffffffffffffffffffffffffffffffff>;
type Shl8of128 = BoundedInt<0, 0xffffffffffffffffffffffffffffffff00>;
type B136 = BoundedInt<0, 0xffffffffffffffffffffffffffffffffff>;
type Shl8of48 = BoundedInt<0, 0xffffffffffff00>;
type Shl8of56 = BoundedInt<0, 0xffffffffffffff00>;
type Shl48of16 = BoundedInt<0, 0xffff000000000000>;
type Shl56of8 = BoundedInt<0, 0xff00000000000000>;

type Pow1 = UnitInt<2>;
type Pow2 = UnitInt<4>;
type Pow3 = UnitInt<8>;
type Pow4 = UnitInt<16>;
type Pow5 = UnitInt<32>;
type Pow6 = UnitInt<64>;
type Pow7 = UnitInt<128>;
type Pow8 = UnitInt<0x100>;
type Pow16 = UnitInt<0x10000>;
type Pow48 = UnitInt<0x1000000000000>;
type Pow56 = UnitInt<0x100000000000000>;
type Pow64 = UnitInt<0x10000000000000000>;
type Pow128 = UnitInt<0x100000000000000000000000000000000>;

const P1: NonZero<Pow1> = 2;
const P2: NonZero<Pow2> = 4;
const P3: NonZero<Pow3> = 8;
const P4: NonZero<Pow4> = 16;
const P5: NonZero<Pow5> = 32;
const P6: NonZero<Pow6> = 64;
const P7: NonZero<Pow7> = 128;
const P8: NonZero<Pow8> = 0x100;
const P16: NonZero<Pow16> = 0x10000;
const P48: NonZero<Pow48> = 0x1000000000000;
const P56: NonZero<Pow56> = 0x100000000000000;
const P64: NonZero<Pow64> = 0x10000000000000000;
const P128: NonZero<Pow128> = 0x100000000000000000000000000000000;
const U8: Pow8 = 0x100;
const U48: Pow48 = 0x1000000000000;
const U56: Pow56 = 0x100000000000000;

// Bits of a byte, most significant first.
impl Bit7 of DivRemHelper<B8, Pow7> {
    type DivT = B1;
    type RemT = B7;
}
impl Bit6 of DivRemHelper<B7, Pow6> {
    type DivT = B1;
    type RemT = B6;
}
impl Bit5 of DivRemHelper<B6, Pow5> {
    type DivT = B1;
    type RemT = B5;
}
impl Bit4 of DivRemHelper<B5, Pow4> {
    type DivT = B1;
    type RemT = B4;
}
impl Bit3 of DivRemHelper<B4, Pow3> {
    type DivT = B1;
    type RemT = B3;
}
impl Bit2 of DivRemHelper<B3, Pow2> {
    type DivT = B1;
    type RemT = B2;
}
impl Bit1 of DivRemHelper<B2, Pow1> {
    type DivT = B1;
    type RemT = B1;
}
// Bytes of a lane, first byte first.
impl Byte0 of DivRemHelper<u64, Pow8> {
    type DivT = B56;
    type RemT = B8;
}
impl Byte1 of DivRemHelper<B56, Pow8> {
    type DivT = B48;
    type RemT = B8;
}
impl Byte2 of DivRemHelper<B48, Pow8> {
    type DivT = B40;
    type RemT = B8;
}
impl Byte3 of DivRemHelper<B40, Pow8> {
    type DivT = B32;
    type RemT = B8;
}
impl Byte4 of DivRemHelper<B32, Pow8> {
    type DivT = B24;
    type RemT = B8;
}
impl Byte5 of DivRemHelper<B24, Pow8> {
    type DivT = B16;
    type RemT = B8;
}
impl Byte6 of DivRemHelper<B16, Pow8> {
    type DivT = B8;
    type RemT = B8;
}
// Realigning lanes for a chain step and back.
impl SplitU64At48 of DivRemHelper<u64, Pow48> {
    type DivT = B16;
    type RemT = B48;
}
impl SplitU64At56 of DivRemHelper<u64, Pow56> {
    type DivT = B8;
    type RemT = B56;
}
impl SplitU128At16 of DivRemHelper<u128, Pow16> {
    type DivT = B112;
    type RemT = B16;
}
impl SplitU128At64 of DivRemHelper<u128, Pow64> {
    type DivT = B64;
    type RemT = B64;
}
impl SplitB112At64 of DivRemHelper<B112, Pow64> {
    type DivT = B48;
    type RemT = B64;
}
impl SplitB64At16 of DivRemHelper<B64, Pow16> {
    type DivT = B48;
    type RemT = B16;
}
impl MulU128By8 of MulHelper<u128, Pow8> {
    type Result = Shl8of128;
}
impl AddShl8of128 of AddHelper<Shl8of128, B8> {
    type Result = B136;
}
impl SplitB136At128 of DivRemHelper<B136, Pow128> {
    type DivT = B8;
    type RemT = B128;
}
impl SplitB128At64 of DivRemHelper<B128, Pow64> {
    type DivT = B64;
    type RemT = B64;
}
impl MulB48By8 of MulHelper<B48, Pow8> {
    type Result = Shl8of48;
}
impl MulB56By8 of MulHelper<B56, Pow8> {
    type Result = Shl8of56;
}
impl MulB16By48 of MulHelper<B16, Pow48> {
    type Result = Shl48of16;
}
impl MulB8By56 of MulHelper<B8, Pow56> {
    type Result = Shl56of8;
}
impl AddShl8of48 of AddHelper<Shl8of48, B8> {
    type Result = B56;
}
impl AddShl8of56 of AddHelper<Shl8of56, B8> {
    type Result = B64;
}
impl AddShl48 of AddHelper<B48, Shl48of16> {
    type Result = B64;
}
impl AddShl56 of AddHelper<B56, Shl56of8> {
    type Result = B64;
}
extern fn bounded_int_add<Lhs, Rhs, impl H: AddHelper<Lhs, Rhs>>(
    lhs: Lhs, rhs: Rhs,
) -> H::Result nopanic;
extern fn bounded_int_mul<Lhs, Rhs, impl H: MulHelper<Lhs, Rhs>>(
    lhs: Lhs, rhs: Rhs,
) -> H::Result nopanic;

#[inline(always)]
fn join48(lo: B48, hi: B16) -> u64 {
    upcast(bounded_int_add(lo, bounded_int_mul(hi, U48)))
}

#[inline(always)]
fn join56(lo: B56, hi: B8) -> u64 {
    upcast(bounded_int_add(lo, bounded_int_mul(hi, U56)))
}

/// `hi * 2^8 + lo` for a 56-bit `hi`.
#[inline(always)]
fn shl8_56(hi: B56, lo: B8) -> u64 {
    upcast(bounded_int_add(bounded_int_mul(hi, U8), lo))
}

/// `hi * 2^8 + lo` for a 48-bit `hi`.
#[inline(always)]
fn shl8_48(hi: B48, lo: B8) -> B56 {
    bounded_int_add(bounded_int_mul(hi, U8), lo)
}

/// Popcount of every byte value.
const POP8: [u8; 256] = [
    0, 1, 1, 2, 1, 2, 2, 3, 1, 2, 2, 3, 2, 3, 3, 4, 1, 2, 2, 3, 2, 3, 3, 4, 2, 3, 3, 4, 3, 4, 4, 5,
    1, 2, 2, 3, 2, 3, 3, 4, 2, 3, 3, 4, 3, 4, 4, 5, 2, 3, 3, 4, 3, 4, 4, 5, 3, 4, 4, 5, 4, 5, 5, 6,
    1, 2, 2, 3, 2, 3, 3, 4, 2, 3, 3, 4, 3, 4, 4, 5, 2, 3, 3, 4, 3, 4, 4, 5, 3, 4, 4, 5, 4, 5, 5, 6,
    2, 3, 3, 4, 3, 4, 4, 5, 3, 4, 4, 5, 4, 5, 5, 6, 3, 4, 4, 5, 4, 5, 5, 6, 4, 5, 5, 6, 5, 6, 6, 7,
    1, 2, 2, 3, 2, 3, 3, 4, 2, 3, 3, 4, 3, 4, 4, 5, 2, 3, 3, 4, 3, 4, 4, 5, 3, 4, 4, 5, 4, 5, 5, 6,
    2, 3, 3, 4, 3, 4, 4, 5, 3, 4, 4, 5, 4, 5, 5, 6, 3, 4, 4, 5, 4, 5, 5, 6, 4, 5, 5, 6, 5, 6, 6, 7,
    2, 3, 3, 4, 3, 4, 4, 5, 3, 4, 4, 5, 4, 5, 5, 6, 3, 4, 4, 5, 4, 5, 5, 6, 4, 5, 5, 6, 5, 6, 6, 7,
    3, 4, 4, 5, 4, 5, 5, 6, 4, 5, 5, 6, 5, 6, 6, 7, 4, 5, 5, 6, 5, 6, 6, 7, 5, 6, 6, 7, 6, 7, 7, 8,
];

#[inline(always)]
fn pop8(b: B8) -> u32 {
    let i: u32 = upcast(b);
    (*POP8.span().at(i)).into()
}

/// Appends the eight bytes of `lane` (first byte first) and adds their set bits to `ones`.
fn lane_bytes(lane: u64, ref out: Array<B8>, ref ones: u32) {
    let (r, b) = bounded_int_div_rem(lane, P8);
    out.append(b);
    ones += pop8(b);
    let (r, b) = bounded_int_div_rem(r, P8);
    out.append(b);
    ones += pop8(b);
    let (r, b) = bounded_int_div_rem(r, P8);
    out.append(b);
    ones += pop8(b);
    let (r, b) = bounded_int_div_rem(r, P8);
    out.append(b);
    ones += pop8(b);
    let (r, b) = bounded_int_div_rem(r, P8);
    out.append(b);
    ones += pop8(b);
    let (r, b) = bounded_int_div_rem(r, P8);
    out.append(b);
    ones += pop8(b);
    let (r, b) = bounded_int_div_rem(r, P8);
    out.append(b);
    ones += pop8(b);
    out.append(r);
    ones += pop8(r);
}

/// `u16(k)` at bytes 4..6 of the chain-step lane, for `k` below 256: `k` lands in byte 5.
const NEXT_INDEX: felt252 = 0x10000000000;

/// One value of the signature, with digit `bit` (RFC 8554 Algorithm 4b, step 3, for w = 1):
/// digit 1 means `y[k]` is already the chain end `z[k]`; digit 0 means one chain step,
/// `z[k] = H(I || u32(q) || u16(k) || u8(0) || y[k])`.
///
/// `out` is the OTS public key hash input so far and `cur` its pending lane: bytes
/// `24k - 6 .. 24k + 2` of `Y`, whose last two are the first bytes of `y[k]`. `base` is the
/// chain-step lane `u32(q) || u16(k) || u8(0)`.
#[inline(always)]
fn value(
    ref out: Array<u64>,
    ref cur: u64,
    ref ys: Span<felt252>,
    i0: u64,
    i1: u64,
    ref base: felt252,
    bit: B1,
    last: bool,
) {
    let f = *ys.pop_front().unwrap();
    let (hi, lo) = match u128s_from_felt252(f) {
        U128sFromFelt252Result::Narrow(lo) => (0, lo),
        U128sFromFelt252Result::Wide((hi, lo)) => (hi, lo),
    };
    let c: u64 = match hi.try_into() {
        Some(v) => v,
        None => panic!("invalid value encoding"),
    };
    if last {
        assert!(c < 0x1000000000000, "invalid value encoding");
    }
    let one: felt252 = upcast(bit);
    if one != 0 {
        let (b, a) = bounded_int_div_rem(lo, P64);
        out.append(cur);
        out.append(upcast(a));
        out.append(upcast(b));
        cur = c;
    } else {
        // y[k] = cur[6..8] || F[0..22]; the step input puts it at byte 23:
        // lanes y[1..9], y[9..17], y[17..24] || 0x1f.
        let (hi16, lo48) = bounded_int_div_rem(cur, P48);
        let (y1, y0) = bounded_int_div_rem(hi16, P8);
        let (b_hi, l3_l4) = bounded_int_div_rem(bounded_int_add(bounded_int_mul(lo, U8), y1), P128);
        let (l4, l3) = bounded_int_div_rem(l3_l4, P64);
        let (c_hi, c_lo) = bounded_int_div_rem(c, P48);
        let base56: B56 = downcast(base).unwrap();
        let lanes = array![
            i0, i1, join56(base56, y0), upcast(l3), upcast(l4), join56(shl8_48(c_lo, b_hi), 0x1f),
            0, 0, 0, 0, 0, 0, 0, 0, 0, 0, PAD_END,
        ];
        let z = starknet::syscalls::keccak_syscall(lanes.span()).unwrap_syscall();
        // z[0..24] back into the stream, 6 bytes past a lane boundary.
        let (z2_16, z01) = bounded_int_div_rem(z.low, P16);
        let (z10_16, z2_10) = bounded_int_div_rem(z2_16, P64);
        let (_, z16_24) = bounded_int_div_rem(z.high, P64);
        let (z18_24, z16_18) = bounded_int_div_rem(z16_24, P16);
        out.append(join48(lo48, z01));
        out.append(upcast(z2_10));
        out.append(join48(z10_16, z16_18));
        cur = join48(z18_24, c_hi);
    }
    base += NEXT_INDEX;
}

/// The eight values whose digits are the bits of `byte`, most significant first.
fn byte_values(
    ref out: Array<u64>,
    ref cur: u64,
    ref ys: Span<felt252>,
    i0: u64,
    i1: u64,
    ref base: felt252,
    byte: B8,
    last: bool,
) {
    let (d, r) = bounded_int_div_rem(byte, P7);
    value(ref out, ref cur, ref ys, i0, i1, ref base, d, false);
    let (d, r) = bounded_int_div_rem(r, P6);
    value(ref out, ref cur, ref ys, i0, i1, ref base, d, false);
    let (d, r) = bounded_int_div_rem(r, P5);
    value(ref out, ref cur, ref ys, i0, i1, ref base, d, false);
    let (d, r) = bounded_int_div_rem(r, P4);
    value(ref out, ref cur, ref ys, i0, i1, ref base, d, false);
    let (d, r) = bounded_int_div_rem(r, P3);
    value(ref out, ref cur, ref ys, i0, i1, ref base, d, false);
    let (d, r) = bounded_int_div_rem(r, P2);
    value(ref out, ref cur, ref ys, i0, i1, ref base, d, false);
    let (d, r) = bounded_int_div_rem(r, P1);
    value(ref out, ref cur, ref ys, i0, i1, ref base, d, false);
    value(ref out, ref cur, ref ys, i0, i1, ref base, r, last);
}

/// Chain steps a W1 signature needs for a message representative with `ones` set bits out
/// of 192: the zero bits of `Q` and of the 8-bit checksum.
#[inline(always)]
fn steps_for(ones: u32, cksm: B8) -> u32 {
    (192 - ones) + (8 - pop8(cksm))
}

/// The root that a ground-ratchet LMS signature commits to under `id` for the message lanes
/// `msg`, rejecting it before any chain step if `Q` needs more than `max_steps` steps.
pub fn ground_root(
    id: @Id,
    q: u32,
    c: [u64; 3],
    h0: felt252,
    ys: Span<felt252>,
    path: Span<felt252>,
    msg: Span<u64>,
    max_steps: u32,
) -> [u64; 3] {
    let q_lane = bswap32(q);

    // Q = H(I || u32(q) || u16(D_MESG) || C || message).
    let (mut lanes, mut cur) = header(id, q_lane, D_MESG);
    push_hash(ref lanes, ref cur, c);
    for m in msg {
        push(ref lanes, ref cur, *m);
    }
    let [l0, l1, l2] = shake192_padded(lanes, upcast(cur), 6);

    // Digits: the bits of Q, then the bits of Cksm(Q) = its zero count (one byte for w = 1).
    let mut bytes: Array<B8> = array![];
    let mut ones: u32 = 0;
    lane_bytes(l0, ref bytes, ref ones);
    lane_bytes(l1, ref bytes, ref ones);
    lane_bytes(l2, ref bytes, ref ones);
    let cksm: B8 = downcast(192 - ones).unwrap();
    assert!(steps_for(ones, cksm) <= max_steps, "too many chain steps");

    // I || u32(q) || u16(D_PBLC) || z[0] || ... || z[199], streamed.
    let h0: B16 = match downcast(h0) {
        Some(v) => v,
        None => panic!("invalid value encoding"),
    };
    let head: B48 = downcast(q_lane + D_PBLC).unwrap();
    let i0 = *id.i0;
    let i1 = *id.i1;
    let mut out = array![i0, i1];
    let mut cur = join48(head, h0);
    let mut ys = ys;
    let mut base: felt252 = q_lane.into();
    for b in bytes {
        byte_values(ref out, ref cur, ref ys, i0, i1, ref base, b, false);
    }
    byte_values(ref out, ref cur, ref ys, i0, i1, ref base, cksm, true);
    let k = shake192_padded(out, cur, 6);
    leaf_to_root::<ShakeH5W1>(id, q, k, path)
}

/// The four lanes of the 32-byte little-endian encoding of `tx_hash`.
pub fn tx_lanes_le(tx_hash: felt252) -> [u64; 4] {
    let v: u256 = tx_hash.into();
    let (b, a) = bounded_int_div_rem(v.low, P64);
    let (d, c) = bounded_int_div_rem(v.high, P64);
    [upcast(a), upcast(b), upcast(c), upcast(d)]
}

/// Validates a ground ratchet signature on `tx_hash` against the current key `key` and
/// returns the next key. Panics with the reason on any failure.
pub fn validate_ground(
    key: RatchetKey, tx_hash: felt252, sig: Span<felt252>, max_steps: u32,
) -> RatchetKey {
    assert!(sig.len() == SIG_FELTS, "invalid signature length");
    let mut sig = sig;
    let next_id_felt = *sig.pop_front().unwrap();
    let next_root_felt = *sig.pop_front().unwrap();
    let g: u64 = match (*sig.pop_front().unwrap()).try_into() {
        Some(v) => v,
        None => panic!("invalid value encoding"),
    };
    let q: u32 = match (*sig.pop_front().unwrap()).try_into() {
        Some(q) => q,
        None => panic!("leaf index out of range"),
    };
    assert!(q < LmsSet::<ShakeH5W1>::POW_H, "leaf index out of range");
    assert!(
        *sig.pop_front().unwrap() == LmsSet::<ShakeH5W1>::OTS_TYPE.into(), "wrong LM-OTS typecode",
    );
    let c = decode(*sig.pop_front().unwrap());
    let h0 = *sig.pop_front().unwrap();
    let ys = sig.slice(0, 200);
    assert!(*sig.at(200) == LmsSet::<ShakeH5W1>::LMS_TYPE.into(), "wrong LMS typecode");
    let path = sig.slice(201, 5);

    let next_id = decode_id(next_id_felt);
    let next_root = decode(next_root_felt);
    let [a, b, cc, d] = tx_lanes_le(tx_hash);
    let [e, f, gg, h, i, j] = pub_lanes::<ShakeH5W1>(next_id, next_root);
    let msg = array![a, b, cc, d, e, f, gg, h, i, j, g];
    let root = ground_root(@decode_id(key.id), q, c, h0, ys, path, msg.span(), max_steps);
    assert!(root == decode(key.root), "invalid signature");
    RatchetKey { id: next_id_felt, root: next_root_felt }
}
