//! HSS parameter sets for the BLAKE2s n = 16 account. Each marker type names one set;
//! [`HssParams`] holds its one-time-signature encoding, its two tree heights and the
//! typecodes the top level signs. All sets are NON-STANDARD (BLAKE2s, n = 16); the private
//! typecodes `0xB25100hh` (LMS, height hh) and `0xB252cwww` (OTS: c = 1 for WOTS+C, www =
//! digit bits) name them.

/// One parameter set: n = 16, digit width `W` bits, two LMS levels.
pub trait HssParams<P> {
    /// Bits per digit (RFC 8554's w): 2, 4 or 8.
    const W: u32;
    /// 2^W - 1: the last position of a chain.
    const TOP: u32;
    /// Message digits: 128 / W.
    const U: u32;
    /// Chains per one-time key, and chain values per signature.
    const P: u32;
    /// Constant-sum WOTS+C encoding when true; the RFC 8554 checksum otherwise.
    const WOTSC: bool;
    /// WOTS+C: the required digit sum over the first `P` digits.
    const S: u32;
    /// WOTS+C: the trailing digits that must be zero (their chains are dropped).
    const Z: u32;
    /// RFC 8554 checksum: number of checksum digits.
    const V: u32;
    /// RFC 8554 checksum: 2^ls, the checksum's left shift.
    const LS_POW: u32;
    /// Height of the top LMS tree (2^H_TOP subtrees).
    const H_TOP: u32;
    /// Height of each bottom LMS tree (2^H_BOT signatures per subtree).
    const H_BOT: u32;
    /// 2^H_TOP.
    const POW_H_TOP: u32;
    /// 2^H_BOT.
    const POW_H_BOT: u32;
    /// 2^(H_TOP + H_BOT): the number of leaves, and the bound on a global leaf index.
    const POW_H_ALL: u64;
    /// `u32(lms typecode)` of a bottom tree, as a little-endian word.
    const LMS_TYPE_BOT_LE: u32;
    /// `u32(ots typecode)`, as a little-endian word.
    const OTS_TYPE_LE: u32;
}

/// RFC 8554 checksum, w = 4 (35 chains), two levels of height 10 (2^20 signatures).
#[derive(Copy, Drop)]
pub struct Lmots4H10 {}

pub impl Lmots4H10Params of HssParams<Lmots4H10> {
    const W: u32 = 4;
    const TOP: u32 = 15;
    const U: u32 = 32;
    const P: u32 = 35;
    const WOTSC: bool = false;
    const S: u32 = 0;
    const Z: u32 = 0;
    const V: u32 = 3;
    const LS_POW: u32 = 16;
    const H_TOP: u32 = 10;
    const H_BOT: u32 = 10;
    const POW_H_TOP: u32 = 0x400;
    const POW_H_BOT: u32 = 0x400;
    const POW_H_ALL: u64 = 0x100000;
    const LMS_TYPE_BOT_LE: u32 = 0xa0051b2;
    const OTS_TYPE_LE: u32 = 0x40052b2;
}

/// WOTS+C, 4-bit digits, z = 2 (30 chains), S = 255, two levels of height 10 (2^20 signatures).
#[derive(Copy, Drop)]
pub struct Wotsc4H10 {}

pub impl Wotsc4H10Params of HssParams<Wotsc4H10> {
    const W: u32 = 4;
    const TOP: u32 = 15;
    const U: u32 = 32;
    const P: u32 = 30;
    const WOTSC: bool = true;
    const S: u32 = 255;
    const Z: u32 = 2;
    const V: u32 = 0;
    const LS_POW: u32 = 1;
    const H_TOP: u32 = 10;
    const H_BOT: u32 = 10;
    const POW_H_TOP: u32 = 0x400;
    const POW_H_BOT: u32 = 0x400;
    const POW_H_ALL: u64 = 0x100000;
    const LMS_TYPE_BOT_LE: u32 = 0xa0051b2;
    const OTS_TYPE_LE: u32 = 0x41052b2;
}

/// WOTS+C, 2-bit digits, z = 0 (64 chains), S = 120, two levels of height 10 (2^20 signatures).
#[derive(Copy, Drop)]
pub struct Wotsc2H10 {}

pub impl Wotsc2H10Params of HssParams<Wotsc2H10> {
    const W: u32 = 2;
    const TOP: u32 = 3;
    const U: u32 = 64;
    const P: u32 = 64;
    const WOTSC: bool = true;
    const S: u32 = 120;
    const Z: u32 = 0;
    const V: u32 = 0;
    const LS_POW: u32 = 1;
    const H_TOP: u32 = 10;
    const H_BOT: u32 = 10;
    const POW_H_TOP: u32 = 0x400;
    const POW_H_BOT: u32 = 0x400;
    const POW_H_ALL: u64 = 0x100000;
    const LMS_TYPE_BOT_LE: u32 = 0xa0051b2;
    const OTS_TYPE_LE: u32 = 0x21052b2;
}

/// RFC 8554 checksum, w = 2 (68 chains), two levels of height 10 (2^20 signatures).
#[derive(Copy, Drop)]
pub struct Lmots2H10 {}

pub impl Lmots2H10Params of HssParams<Lmots2H10> {
    const W: u32 = 2;
    const TOP: u32 = 3;
    const U: u32 = 64;
    const P: u32 = 68;
    const WOTSC: bool = false;
    const S: u32 = 0;
    const Z: u32 = 0;
    const V: u32 = 4;
    const LS_POW: u32 = 256;
    const H_TOP: u32 = 10;
    const H_BOT: u32 = 10;
    const POW_H_TOP: u32 = 0x400;
    const POW_H_BOT: u32 = 0x400;
    const POW_H_ALL: u64 = 0x100000;
    const LMS_TYPE_BOT_LE: u32 = 0xa0051b2;
    const OTS_TYPE_LE: u32 = 0x20052b2;
}

/// WOTS+C, 4-bit digits, z = 0 (32 chains), S = 300, top height 10 and bottom height 6 (2^16
/// signatures).
#[derive(Copy, Drop)]
pub struct Wotsc4H10B6 {}

pub impl Wotsc4H10B6Params of HssParams<Wotsc4H10B6> {
    const W: u32 = 4;
    const TOP: u32 = 15;
    const U: u32 = 32;
    const P: u32 = 32;
    const WOTSC: bool = true;
    const S: u32 = 300;
    const Z: u32 = 0;
    const V: u32 = 0;
    const LS_POW: u32 = 1;
    const H_TOP: u32 = 10;
    const H_BOT: u32 = 6;
    const POW_H_TOP: u32 = 0x400;
    const POW_H_BOT: u32 = 0x40;
    const POW_H_ALL: u64 = 0x10000;
    const LMS_TYPE_BOT_LE: u32 = 0x60051b2;
    const OTS_TYPE_LE: u32 = 0x41052b2;
}

/// WOTS+C, 2-bit digits, z = 0 (64 chains), S = 120, two levels of height 8 (2^16 signatures).
#[derive(Copy, Drop)]
pub struct Wotsc2H8 {}

pub impl Wotsc2H8Params of HssParams<Wotsc2H8> {
    const W: u32 = 2;
    const TOP: u32 = 3;
    const U: u32 = 64;
    const P: u32 = 64;
    const WOTSC: bool = true;
    const S: u32 = 120;
    const Z: u32 = 0;
    const V: u32 = 0;
    const LS_POW: u32 = 1;
    const H_TOP: u32 = 8;
    const H_BOT: u32 = 8;
    const POW_H_TOP: u32 = 0x100;
    const POW_H_BOT: u32 = 0x100;
    const POW_H_ALL: u64 = 0x10000;
    const LMS_TYPE_BOT_LE: u32 = 0x80051b2;
    const OTS_TYPE_LE: u32 = 0x21052b2;
}

/// The ratchet's one-time keys: WOTS+C, 4-bit digits, z = 0 (32 chains), S = 292. Only the
/// OTS fields are used; a ratchet slot is a height-3 subtree of a virtual height-31 tree
/// (see `crate::ratchet`), so the tree fields are those dimensions.
#[derive(Copy, Drop)]
pub struct Ratchet4 {}

pub impl Ratchet4Params of HssParams<Ratchet4> {
    const W: u32 = 4;
    const TOP: u32 = 15;
    const U: u32 = 32;
    const P: u32 = 32;
    const WOTSC: bool = true;
    const S: u32 = 292;
    const Z: u32 = 0;
    const V: u32 = 0;
    const LS_POW: u32 = 1;
    const H_TOP: u32 = 28;
    const H_BOT: u32 = 3;
    const POW_H_TOP: u32 = 0x10000000;
    const POW_H_BOT: u32 = 0x8;
    const POW_H_ALL: u64 = 0x80000000;
    const LMS_TYPE_BOT_LE: u32 = 0x30051b2;
    const OTS_TYPE_LE: u32 = 0x41052b2;
}
