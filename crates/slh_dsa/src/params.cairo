//! SLH-DSA parameter sets. Each marker type names one set; [`SlhParams`] holds its FIPS 205
//! Section 11 parameters and the constants derived from them.
//!
//! - [`Fips128s`]: FIPS 205 SLH-DSA-*-128s (n = 16, h = 63, d = 7, h' = 9, a = 12, k = 14,
//!   lg_w = 4, m = 30). Up to 2^64 signatures per key.
//! - [`Fips128f`]: FIPS 205 SLH-DSA-*-128f (n = 16, h = 66, d = 22, h' = 3, a = 6, k = 33,
//!   lg_w = 4, m = 34). Up to 2^64 signatures per key.
//! - [`Sp800230Cat1`]: NIST SP 800-230 ipd SLH-DSA-*-128-24 (n = 16, h = 22, d = 1,
//!   h' = 22, a = 24, k = 6, lg_w = 2, m = 21). At most 2^24 signatures per key; the
//!   signer must never exceed that limit.

/// The parameters of one SLH-DSA parameter set with n = 16.
pub trait SlhParams<P> {
    /// Number of n-byte values in a signature: 1 + k(1 + a) + d(len + h').
    const SIG_FELTS: u32;
    /// Hypertree layers.
    const D: u32;
    /// Height of one XMSS tree.
    const HP: u32;
    /// 2^h'.
    const POW_HP: u64;
    /// FORS tree height.
    const A: u32;
    /// 2^a.
    const POW_A: u32;
    /// Number of FORS trees.
    const K: u32;
    /// Winternitz parameter w = 2^lg_w.
    const W: u32;
    /// Message digits per WOTS+ key (8n / lg_w).
    const LEN1: u32;
    /// Checksum digits per WOTS+ key.
    const LEN2: u32;
    /// Digest bytes from H_msg.
    const M: u32;
    /// Digest bytes that carry the FORS message md: ceil(k * a / 8).
    const MD_BYTES: u32;
    /// The digest bytes after md (idx_tree bytes, then idx_leaf bytes).
    const TAIL_BYTES: u32;
    /// 2^(8 * TAIL_BYTES).
    const TAIL_POW: u256;
    /// 2^(8 * MD_BYTES - k * a): md's unused low bits.
    const MD_UNUSED_POW: u256;
    /// 2^(8 * ceil(h' / 8)): the idx_leaf bytes at the end of the digest.
    const LEAF_BYTES_POW: u128;
    /// 2^(h - h').
    const POW_TREE: u128;
}

/// FIPS 205 128s parameters.
#[derive(Copy, Drop)]
pub struct Fips128s {}

/// FIPS 205 128f parameters.
#[derive(Copy, Drop)]
pub struct Fips128f {}

/// NIST SP 800-230 ipd category 1 parameters (SLH-DSA-*-128-24).
#[derive(Copy, Drop)]
pub struct Sp800230Cat1 {}

pub impl Fips128sParams of SlhParams<Fips128s> {
    const SIG_FELTS: u32 = 491;
    const D: u32 = 7;
    const HP: u32 = 9;
    const POW_HP: u64 = 0x200;
    const A: u32 = 12;
    const POW_A: u32 = 0x1000;
    const K: u32 = 14;
    const W: u32 = 16;
    const LEN1: u32 = 32;
    const LEN2: u32 = 3;
    const M: u32 = 30;
    const MD_BYTES: u32 = 21;
    const TAIL_BYTES: u32 = 9;
    const TAIL_POW: u256 = 0x1000000000000000000;
    const MD_UNUSED_POW: u256 = 1;
    const LEAF_BYTES_POW: u128 = 0x10000;
    const POW_TREE: u128 = 0x40000000000000;
}

pub impl Fips128fParams of SlhParams<Fips128f> {
    const SIG_FELTS: u32 = 1068;
    const D: u32 = 22;
    const HP: u32 = 3;
    const POW_HP: u64 = 0x8;
    const A: u32 = 6;
    const POW_A: u32 = 0x40;
    const K: u32 = 33;
    const W: u32 = 16;
    const LEN1: u32 = 32;
    const LEN2: u32 = 3;
    const M: u32 = 34;
    const MD_BYTES: u32 = 25;
    const TAIL_BYTES: u32 = 9;
    const TAIL_POW: u256 = 0x1000000000000000000;
    const MD_UNUSED_POW: u256 = 4;
    const LEAF_BYTES_POW: u128 = 0x100;
    const POW_TREE: u128 = 0x8000000000000000;
}

pub impl Sp800230Cat1Params of SlhParams<Sp800230Cat1> {
    const SIG_FELTS: u32 = 241;
    const D: u32 = 1;
    const HP: u32 = 22;
    const POW_HP: u64 = 0x400000;
    const A: u32 = 24;
    const POW_A: u32 = 0x1000000;
    const K: u32 = 6;
    const W: u32 = 4;
    const LEN1: u32 = 64;
    const LEN2: u32 = 4;
    const M: u32 = 21;
    const MD_BYTES: u32 = 18;
    const TAIL_BYTES: u32 = 3;
    const TAIL_POW: u256 = 0x1000000;
    const MD_UNUSED_POW: u256 = 1;
    const LEAF_BYTES_POW: u128 = 0x1000000;
    const POW_TREE: u128 = 1;
}

/// The SP 800-230 limit on signatures per key.
pub const SIGNATURE_BUDGET: u64 = 0x1000000;

/// Whether an account at nonce `nonce` may still use a 2^24-limited key. Account nonces
/// count the transactions that have landed, so a key that signs only those transactions
/// stays within its limit while this holds. Signatures made for transactions that never
/// land also use up the key's limit; the signer must count those itself.
pub fn within_signature_budget(nonce: felt252) -> bool {
    match nonce.try_into() {
        Some(n) => {
            let n: u64 = n;
            n < SIGNATURE_BUDGET
        },
        None => false,
    }
}
