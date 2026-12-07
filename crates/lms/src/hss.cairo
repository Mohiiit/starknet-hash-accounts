//! Two-level HSS (RFC 8554 Section 6, L = 2) with the verified bottom-level public key cached
//! in the account.
//!
//! The account stores the top-level LMS public key and, once a bottom tree is in use, that
//! tree's verified public key `(I_b, T_b[1])` and `next_index`, the lowest global leaf index
//! it still accepts. The global index of bottom leaf `q_b` under top leaf `q_t` is
//! `g = q_t * 2^h_bot + q_b`, so comparing `g` orders signatures by (bottom tree, leaf).
//!
//! Two signature forms (felts; the first is a tag):
//!
//! ```text
//! normal   [0, bottom LMS signature]
//! switch   [1, top LMS signature, I_b, T_b[1], bottom LMS signature]
//! ```
//!
//! Each LMS signature is `[q, ots_type, C, y[0..p], lms_type, path[0..h]]`. A switch is the
//! RFC 8554 HSS signature with `Nspk = 1`: the top tree signs the bottom public key
//! `u32(lms_type) || u32(ots_type) || I_b || T_b[1]` and the bottom tree signs the transaction
//! hash. A normal signature omits the top signature and the bottom public key, which the
//! account verified on the switch that installed them; HSS verification (Algorithm 6) of the
//! full signature would recompute the same top-level check with the same result.

use crate::lms::{Id, decode, decode_id, encode, lms_root, pub_lanes, read_sig, sig_felts, tx_lanes};
use crate::params::LmsSet;

/// Signature tag of a normal signature.
pub const TAG_NORMAL: felt252 = 0;
/// Signature tag of a bottom-tree switch.
pub const TAG_SWITCH: felt252 = 1;

/// The account's HSS state.
#[derive(Copy, Drop, Serde, PartialEq, Debug)]
pub struct HssState {
    /// The active bottom tree's identifier `I_b`.
    pub child_id: felt252,
    /// The active bottom tree's root `T_b[1]`.
    pub child_root: felt252,
    /// The lowest global leaf index still accepted; 0 before the first switch.
    pub next_index: u64,
}

/// Felts in a normal signature (tag included).
pub fn normal_sig_felts<B, impl PB: LmsSet<B>>() -> u32 {
    1 + sig_felts::<B>()
}

/// Felts in a switch signature (tag included).
pub fn switch_sig_felts<T, B, impl PT: LmsSet<T>, impl PB: LmsSet<B>>() -> u32 {
    3 + sig_felts::<T>() + sig_felts::<B>()
}

/// Validates a normal signature (`sig` without its tag) on `tx_hash` against `state`; returns
/// the new state. Panics with the reason on any failure.
pub fn validate_normal<B, impl PB: LmsSet<B>>(
    state: HssState, tx_hash: felt252, sig: Span<felt252>,
) -> HssState {
    assert!(sig.len() == sig_felts::<B>(), "invalid signature length");
    assert!(state.next_index != 0, "no active subtree");
    let mut sig = sig;
    let s = read_sig::<B>(ref sig);
    let shift: u64 = PB::POW_H.into();
    let tree = (state.next_index - 1) / shift;
    let g = tree * shift + s.q.into();
    assert!(g >= state.next_index, "leaf index already used");
    let t = tx_lanes(tx_hash);
    let root = lms_root::<B>(@decode_id(state.child_id), @s, t.span());
    assert!(root == decode(state.child_root), "invalid signature");
    HssState { child_id: state.child_id, child_root: state.child_root, next_index: g + 1 }
}

/// Validates a switch signature (`sig` without its tag) on `tx_hash` under the top key
/// `(top_id, top_root)`; returns the new state with the new bottom key cached. Panics with the
/// reason on any failure.
pub fn validate_switch<T, B, impl PT: LmsSet<T>, impl PB: LmsSet<B>>(
    top_id: felt252, top_root: felt252, state: HssState, tx_hash: felt252, sig: Span<felt252>,
) -> HssState {
    assert!(sig.len() == switch_sig_felts::<T, B>() - 1, "invalid signature length");
    let mut sig = sig;
    let top = read_sig::<T>(ref sig);
    let child_id_felt = *sig.pop_front().unwrap();
    let child_root_felt = *sig.pop_front().unwrap();
    let child_id: Id = decode_id(child_id_felt);
    let child_root = decode(child_root_felt);
    let bottom = read_sig::<B>(ref sig);
    let shift: u64 = PB::POW_H.into();
    let tree: u64 = top.q.into();
    if state.next_index != 0 {
        assert!(tree > (state.next_index - 1) / shift, "subtree index not increasing");
    }
    let g = tree * shift + bottom.q.into();
    // The top tree signs the bottom public key.
    let msg = pub_lanes::<B>(child_id, child_root);
    let r = lms_root::<T>(@decode_id(top_id), @top, msg.span());
    assert!(r == decode(top_root), "invalid subtree signature");
    let t = tx_lanes(tx_hash);
    let root = lms_root::<B>(@child_id, @bottom, t.span());
    assert!(root == child_root, "invalid signature");
    HssState { child_id: child_id_felt, child_root: encode(child_root), next_index: g + 1 }
}
