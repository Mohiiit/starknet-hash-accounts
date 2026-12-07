//! SHAKE256/192 (the first 24 bytes of FIPS 202 SHAKE256) over the Starknet keccak syscall.
//!
//! The syscall runs the Keccak-f[1600] sponge with rate 136 bytes over input that the caller
//! has already padded to whole blocks, and returns the first four state lanes. SHAKE256 has
//! the same rate (capacity 512), so SHAKE256 of a message is the syscall applied to the
//! message padded with SHAKE's domain bits and pad10*1: byte `0x1F` after the message, zero
//! bytes, and `0x80` ORed into the last byte of the block (`0x9F` when both land on the same
//! byte). An output of at most 32 bytes needs no further squeeze, so the first three lanes of
//! the result are SHAKE256/192.
//!
//! Lanes are `u64` values holding 8 bytes little-endian, as Keccak reads them. A 24-byte
//! value ([`Hash`]) is its three lanes in order.

use corelib_imports::bounded_int::{BoundedInt, DivRemHelper, UnitInt, bounded_int_div_rem, upcast};
use starknet::SyscallResultTrait;

/// A 24-byte value as three little-endian 64-bit lanes.
pub type Hash = [u64; 3];

/// Lanes per 136-byte block.
pub const RATE_LANES: u32 = 17;
/// `0x80` in the top byte of a lane: the last bit of pad10*1.
pub const PAD_END: u64 = 0x8000000000000000;

type B64 = BoundedInt<0, 0xffffffffffffffff>;
type Pow64 = UnitInt<0x10000000000000000>;
const POW64_NZ: NonZero<Pow64> = 0x10000000000000000;

impl DivRemU128ByPow64 of DivRemHelper<u128, Pow64> {
    type DivT = B64;
    type RemT = B64;
}

/// The first 24 bytes of the sponge output the syscall returns.
#[inline(always)]
pub fn first24(out: u256) -> Hash {
    let (l1, l0) = bounded_int_div_rem(out.low, POW64_NZ);
    let (_, l2) = bounded_int_div_rem(out.high, POW64_NZ);
    [upcast(l0), upcast(l1), upcast(l2)]
}

/// Keccak sponge over whole padded blocks (`lanes.len()` a positive multiple of 17).
#[inline(always)]
pub fn sponge(lanes: Span<u64>) -> u256 {
    starknet::syscalls::keccak_syscall(lanes).unwrap_syscall()
}

/// SHAKE256/192 of a message given as its whole lanes followed by `tail`, a final lane
/// holding `tail_bytes` bytes (0 to 7; the rest of `tail` must be zero). Pads in place and
/// runs the sponge.
pub fn shake192_padded(mut lanes: Array<u64>, tail: u64, tail_bytes: u32) -> Hash {
    let domain: u64 = match tail_bytes {
        0 => 0x1f,
        1 => 0x1f00,
        2 => 0x1f0000,
        3 => 0x1f000000,
        4 => 0x1f00000000,
        5 => 0x1f0000000000,
        6 => 0x1f000000000000,
        _ => 0x1f00000000000000,
    };
    if (lanes.len() + 1) % RATE_LANES == 0 {
        // The tail lane is the last lane of its block: it carries both padding bytes.
        lanes.append(tail + domain + PAD_END);
    } else {
        lanes.append(tail + domain);
        let mut zeros = RATE_LANES - 1 - lanes.len() % RATE_LANES;
        while zeros != 0 {
            lanes.append(0);
            zeros -= 1;
        }
        lanes.append(PAD_END);
    }
    first24(sponge(lanes.span()))
}

/// SHAKE256 of `bytes` (any length), first `24` bytes: the byte-oriented form used by the
/// known-answer tests.
pub fn shake192_bytes(bytes: Span<u8>) -> Hash {
    let mut lanes: Array<u64> = array![];
    let mut s = bytes;
    while s.len() >= 8 {
        let mut acc: u64 = 0;
        let mut k: u32 = 8;
        while k != 0 {
            k -= 1;
            acc = acc * 256 + (*s[k]).into();
        }
        lanes.append(acc);
        s = s.slice(8, s.len() - 8);
    }
    let mut tail: u64 = 0;
    let mut k: u32 = s.len();
    while k != 0 {
        k -= 1;
        tail = tail * 256 + (*s[k]).into();
    }
    shake192_padded(lanes, tail, s.len())
}

#[cfg(test)]
mod tests {
    use super::{Hash, shake192_bytes};

    fn hex_of(h: Hash) -> ByteArray {
        let hexchars: ByteArray = "0123456789abcdef";
        let mut s: ByteArray = "";
        for lane in h.span() {
            let mut v: u64 = *lane;
            let mut k = 0;
            while k != 8 {
                let b: u8 = (v % 256).try_into().unwrap();
                s.append_byte(hexchars.at((b / 16).into()).unwrap());
                s.append_byte(hexchars.at((b % 16).into()).unwrap());
                v = v / 256;
                k += 1;
            }
        }
        s
    }

    fn repeat(byte: u8, n: u32) -> Array<u8> {
        let mut a: Array<u8> = array![];
        let mut i = 0;
        while i != n {
            a.append(byte);
            i += 1;
        }
        a
    }

    // Expected values: Python `hashlib.shake_256(data).hexdigest(24)` (FIPS 202).
    #[test]
    fn test_shake192_empty() {
        assert!(
            hex_of(
                shake192_bytes(array![].span()),
            ) == "46b9dd2b0ba88d13233b3feb743eeb243fcd52ea62b81b82",
        );
    }

    #[test]
    fn test_shake192_abc() {
        assert!(
            hex_of(
                shake192_bytes(array![0x61, 0x62, 0x63].span()),
            ) == "483366601360a8771c6863080cc4114d8db44530f8f1e1ee",
        );
    }

    // 200 bytes of 0xA3 (two blocks), the NIST SHAKE256 example input.
    #[test]
    fn test_shake192_200_a3() {
        assert!(
            hex_of(
                shake192_bytes(repeat(0xa3, 200).span()),
            ) == "cd8a920ed141aa0407a22d59288652e9d9f1a7ee0c1e7c1c",
        );
    }

    // 135 bytes: the domain byte and the final pad bit share the last byte (0x9F).
    #[test]
    fn test_shake192_135() {
        assert!(
            hex_of(
                shake192_bytes(repeat(0x5a, 135).span()),
            ) == "f4b5e56a7f1ca41de8b337f7534afe2050d0c5ffa2308458",
        );
    }

    // 136 bytes: a full block, so padding takes a whole second block.
    #[test]
    fn test_shake192_136() {
        assert!(
            hex_of(
                shake192_bytes(repeat(0x5a, 136).span()),
            ) == "0f42fa441a3028292eaeed12b3d89b2998bb56c94c5fe7c0",
        );
    }

    // 137 bytes: one byte into the second block.
    #[test]
    fn test_shake192_137() {
        assert!(
            hex_of(
                shake192_bytes(repeat(0x5a, 137).span()),
            ) == "57d39d9dc7e8036451eb10c5b073374abc31458aa64c7334",
        );
    }

    // 271 bytes: the shared 0x9F byte at the end of the second block.
    #[test]
    fn test_shake192_271() {
        assert!(
            hex_of(
                shake192_bytes(repeat(0x5a, 271).span()),
            ) == "ff39912eab611dd6b84eae5d6bb4d2b397f4217990d6b428",
        );
    }
}
