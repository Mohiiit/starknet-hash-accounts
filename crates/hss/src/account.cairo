//! The stateful account logic: a two-level HSS key whose verified bottom-level public key
//! is cached on chain, and a strictly increasing leaf index.
//!
//! State ([`HssState`]): the active bottom tree's identifier and root, and `next_index`,
//! the lowest global leaf index the account will still accept. A global index is
//! `g = b * 2^H_BOT + q` for bottom tree `b` (the top tree's leaf `b`) and bottom leaf `q`,
//! so comparing `g` compares `(b, q)` lexicographically. `next_index = 0` means no bottom
//! tree is active yet.
//!
//! Two signature forms (felts):
//!
//! ```text
//! normal   [0, g, C, y[0..P], path[0..H_BOT]]
//! switch   [1, I_b, T_b, C', y'[0..P], path'[0..H_TOP], g, C, y[0..P], path[0..H_BOT]]
//! ```
//!
//! A normal signature is one LMS signature on the transaction hash under the cached bottom
//! key, at a leaf of the active bottom tree with `g >= next_index`. A switch also carries the
//! top tree's signature (leaf `b = g >> H_BOT`) on the new bottom key `(I_b, T_b)`; it needs
//! `b` above the active bottom tree, and it caches the new key. Every accepted signature
//! sets `next_index = g + 1`, so no leaf is accepted twice and no bottom tree is reinstalled.

use crate::lms::{Hash, child_pub_words, decode, lms_root, message_words, read_sig};
use crate::params::HssParams;

/// Signature tag of a normal signature.
pub const TAG_NORMAL: felt252 = 0;
/// Signature tag of a subtree switch.
pub const TAG_SWITCH: felt252 = 1;

/// The account state an HSS signature is checked against and updates.
#[derive(Copy, Drop, Serde, PartialEq, Debug)]
pub struct HssState {
    /// The active bottom tree's identifier `I` (a 16-byte value felt).
    pub child_id: felt252,
    /// The active bottom tree's root `T[1]`.
    pub child_root: felt252,
    /// The lowest global leaf index still accepted.
    pub next_index: u64,
}

/// Number of felts in a normal signature.
pub fn normal_sig_felts<P, impl PP: HssParams<P>>() -> u32 {
    3 + PP::P + PP::H_BOT
}

/// Number of felts in a switch signature.
pub fn switch_sig_felts<P, impl PP: HssParams<P>>() -> u32 {
    3 + 1 + PP::P + PP::H_TOP + normal_sig_felts::<P>() - 1
}

/// Validates a normal signature (`sig` without its tag) on `tx_hash` against `state` and
/// returns the new state. Panics with the reason on any failure.
pub fn validate_normal<P, impl PP: HssParams<P>>(
    state: HssState, tx_hash: felt252, sig: Span<felt252>,
) -> HssState {
    assert!(sig.len() == normal_sig_felts::<P>() - 1, "invalid signature length");
    let mut sig = sig;
    let g = read_index::<P>(ref sig);
    assert!(g >= state.next_index, "leaf index already used");
    assert!(state.next_index != 0, "no active subtree");
    let shift: u64 = crate::lms::pow2(PP::H_BOT).into();
    assert!(g / shift == (state.next_index - 1) / shift, "leaf outside active subtree");
    let id = decode(state.child_id).unwrap();
    let root = decode(state.child_root).unwrap();
    verify_bottom::<P>(id, root, g, ref sig, tx_hash);
    HssState { child_id: state.child_id, child_root: state.child_root, next_index: g + 1 }
}

/// Validates a switch signature (`sig` without its tag) on `tx_hash` under the top key
/// `(top_id, top_root)` and returns the new state with the new bottom key cached. Panics
/// with the reason on any failure.
pub fn validate_switch<P, impl PP: HssParams<P>>(
    top_id: felt252, top_root: felt252, state: HssState, tx_hash: felt252, sig: Span<felt252>,
) -> HssState {
    assert!(sig.len() == switch_sig_felts::<P>() - 1, "invalid signature length");
    let mut sig = sig;
    let child_id_felt = *sig.pop_front().unwrap();
    let child_root_felt = *sig.pop_front().unwrap();
    let child_id = unwrap_value(decode(child_id_felt));
    let child_root = unwrap_value(decode(child_root_felt));
    let top_sig = match read_sig::<P>(ref sig, PP::H_TOP) {
        Some(s) => s,
        None => panic!("invalid value encoding"),
    };
    let g = read_index::<P>(ref sig);
    assert!(g >= state.next_index, "leaf index already used");
    let shift: u64 = crate::lms::pow2(PP::H_BOT).into();
    let b = g / shift;
    if state.next_index != 0 {
        assert!(b > (state.next_index - 1) / shift, "subtree index not increasing");
    }
    // The top tree signs the new bottom key at its leaf b.
    let msg = child_pub_words::<P>(child_id, child_root);
    let top = lms_root::<
        P,
    >(decode(top_id).unwrap(), b.try_into().unwrap(), PP::H_TOP, @top_sig, msg.span());
    match top {
        Some(r) => assert!(r == decode(top_root).unwrap(), "invalid subtree signature"),
        None => panic!("invalid subtree signature"),
    }
    verify_bottom::<P>(child_id, child_root, g, ref sig, tx_hash);
    HssState { child_id: child_id_felt, child_root: child_root_felt, next_index: g + 1 }
}

/// Reads the global leaf index and checks it is below 2^(H_TOP + H_BOT).
fn read_index<P, impl PP: HssParams<P>>(ref sig: Span<felt252>) -> u64 {
    let g: u64 = match (*sig.pop_front().unwrap()).try_into() {
        Some(g) => g,
        None => panic!("leaf index out of range"),
    };
    let limit: u64 = crate::lms::pow2(PP::H_TOP + PP::H_BOT).into();
    assert!(g < limit, "leaf index out of range");
    g
}

/// Checks the bottom LMS signature at global index `g` on `tx_hash`; panics if invalid.
fn verify_bottom<P, impl PP: HssParams<P>>(
    id: Hash, root: Hash, g: u64, ref sig: Span<felt252>, tx_hash: felt252,
) {
    let s = match read_sig::<P>(ref sig, PP::H_BOT) {
        Some(s) => s,
        None => panic!("invalid value encoding"),
    };
    let mask: u64 = crate::lms::pow2(PP::H_BOT).into();
    let q: u32 = (g % mask).try_into().unwrap();
    let msg = message_words(tx_hash);
    match lms_root::<P>(id, q, PP::H_BOT, @s, msg.span()) {
        Some(r) => assert!(r == root, "invalid signature"),
        None => panic!("invalid signature"),
    }
}

/// The decoded value, or a panic if the felt is not a valid 16-byte value encoding.
fn unwrap_value(v: Option<Hash>) -> Hash {
    match v {
        Some(h) => h,
        None => panic!("invalid value encoding"),
    }
}
