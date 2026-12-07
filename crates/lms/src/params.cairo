//! NIST SP 800-208 parameter sets with SHAKE256/192 (n = m = 24). Each marker type names one
//! LMS set paired with one LM-OTS set; [`LmsSet`] holds the RFC 8554 constants of both and
//! their typecodes, exactly as SP 800-208 Tables 1 and 2 (and RFC 9858) list them.

/// One LMS parameter set (SHAKE256/192, height `H`) with its LM-OTS parameter set
/// (SHAKE256/192, Winternitz width `W`).
pub trait LmsSet<S> {
    /// LM-OTS Winternitz parameter `w`: bits per digit (1, 2 or 4).
    const W: u32;
    /// 2^w - 1: the last position of a chain.
    const TOP: u32;
    /// LM-OTS `p`: chains per one-time key and chain values per signature (`u + v`).
    const P: u32;
    /// LM-OTS `u` = 8n / w: digits of the message representative `Q`.
    const U: u32;
    /// LM-OTS `v`: checksum digits.
    const V: u32;
    /// 2^ls: the checksum's left shift as a multiplier.
    const LS_POW: u32;
    /// LMS tree height `h`.
    const H: u32;
    /// 2^h: one-time keys in the tree.
    const POW_H: u32;
    /// LM-OTS typecode.
    const OTS_TYPE: u32;
    /// LMS typecode.
    const LMS_TYPE: u32;
}

/// LMS_SHAKE_M24_H5 (0x14) with LMOTS_SHAKE_N24_W1 (0x0D): p = 200, ls = 8.
#[derive(Copy, Drop)]
pub struct ShakeH5W1 {}

pub impl ShakeH5W1Set of LmsSet<ShakeH5W1> {
    const W: u32 = 1;
    const TOP: u32 = 1;
    const P: u32 = 200;
    const U: u32 = 192;
    const V: u32 = 8;
    const LS_POW: u32 = 0x100;
    const H: u32 = 5;
    const POW_H: u32 = 32;
    const OTS_TYPE: u32 = 0x0D;
    const LMS_TYPE: u32 = 0x14;
}

/// LMS_SHAKE_M24_H5 (0x14) with LMOTS_SHAKE_N24_W2 (0x0E): p = 101, ls = 6.
#[derive(Copy, Drop)]
pub struct ShakeH5W2 {}

pub impl ShakeH5W2Set of LmsSet<ShakeH5W2> {
    const W: u32 = 2;
    const TOP: u32 = 3;
    const P: u32 = 101;
    const U: u32 = 96;
    const V: u32 = 5;
    const LS_POW: u32 = 0x40;
    const H: u32 = 5;
    const POW_H: u32 = 32;
    const OTS_TYPE: u32 = 0x0E;
    const LMS_TYPE: u32 = 0x14;
}

/// LMS_SHAKE_M24_H5 (0x14) with LMOTS_SHAKE_N24_W4 (0x0F): p = 51, ls = 4.
#[derive(Copy, Drop)]
pub struct ShakeH5W4 {}

pub impl ShakeH5W4Set of LmsSet<ShakeH5W4> {
    const W: u32 = 4;
    const TOP: u32 = 15;
    const P: u32 = 51;
    const U: u32 = 48;
    const V: u32 = 3;
    const LS_POW: u32 = 0x10;
    const H: u32 = 5;
    const POW_H: u32 = 32;
    const OTS_TYPE: u32 = 0x0F;
    const LMS_TYPE: u32 = 0x14;
}

/// LMS_SHAKE_M24_H10 (0x15) with LMOTS_SHAKE_N24_W1 (0x0D): the top level of the two-level
/// HSS account.
#[derive(Copy, Drop)]
pub struct ShakeH10W1 {}

pub impl ShakeH10W1Set of LmsSet<ShakeH10W1> {
    const W: u32 = 1;
    const TOP: u32 = 1;
    const P: u32 = 200;
    const U: u32 = 192;
    const V: u32 = 8;
    const LS_POW: u32 = 0x100;
    const H: u32 = 10;
    const POW_H: u32 = 1024;
    const OTS_TYPE: u32 = 0x0D;
    const LMS_TYPE: u32 = 0x15;
}
