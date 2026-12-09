//! Parameter sets of the Poseidon key bank. See `reference/poseidon_bank/pbank_ref.py`.

/// One parameter set: WOTS+C digits, bank height and keys per nonce.
pub trait BankParams<P> {
    /// Bits per digit (`w = 2^LG_W`).
    const LG_W: u32;
    /// `w - 1`, the top position of a chain.
    const TOP: u32;
    /// Digits read from the digest.
    const L: u32;
    /// Kept chains; the last `L - P` digits must be 0.
    const P: u32;
    /// Required digit sum of the kept chains.
    const S: u32;
    /// Bank height: 2^H payment keys per bank.
    const H: u32;
    /// Keys per nonce (spares for retries and fee bumps). A power of two.
    const K: u32;
    /// Payments (nonces) per bank: 2^H / K.
    const B: u64;
    /// Top height: 2^H_TOP banks.
    const H_TOP: u32;
    /// 2^H_TOP: banks per key. A bank index must be below it.
    const BANKS: u64;
    /// Felts in a normal (nonce-tied) signature: `1 + P + H`.
    const NORMAL_LEN: u32;
    /// Felts in a switch signature: `2 + P + H_TOP + NORMAL_LEN`.
    const SWITCH_LEN: u32;
}

/// 32 four-bit chains, digit sum 300 (signer grinds about 2^9.8 digests), banks of 1,024
/// keys with 4 keys per nonce (256 payments per bank), 1,024 banks.
#[derive(Copy, Drop)]
pub struct Pb4 {}

pub impl Pb4Params of BankParams<Pb4> {
    const LG_W: u32 = 4;
    const TOP: u32 = 15;
    const L: u32 = 32;
    const P: u32 = 32;
    const S: u32 = 300;
    const H: u32 = 10;
    const K: u32 = 4;
    const B: u64 = 256;
    const H_TOP: u32 = 10;
    const BANKS: u64 = 1024;
    const NORMAL_LEN: u32 = 43;
    const SWITCH_LEN: u32 = 87;
}

/// 43 three-bit chains, digit sum 190 (about 2^10.2 digests), same banks. Fewer hashes,
/// more felts.
#[derive(Copy, Drop)]
pub struct Pb3 {}

pub impl Pb3Params of BankParams<Pb3> {
    const LG_W: u32 = 3;
    const TOP: u32 = 7;
    const L: u32 = 43;
    const P: u32 = 43;
    const S: u32 = 190;
    const H: u32 = 10;
    const K: u32 = 4;
    const B: u64 = 256;
    const H_TOP: u32 = 10;
    const BANKS: u64 = 1024;
    const NORMAL_LEN: u32 = 54;
    const SWITCH_LEN: u32 = 109;
}
