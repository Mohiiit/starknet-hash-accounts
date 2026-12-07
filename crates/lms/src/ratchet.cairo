//! The standard ratchet: the account holds one LMS public key, the current slot, and each
//! transaction is one standard LMS signature under it that also names the next slot's key.
//!
//! A slot is one complete LMS key pair of set `S` (for example LMS_SHAKE_M24_H5 with
//! LMOTS_SHAKE_N24_W1: 32 one-time keys), with its own identifier `I` and SEED. The account
//! stores `(I, T[1])` of the current slot. A ratchet signature (felts) is
//!
//! ```text
//! [I', T'[1], q, ots_type, C, y[0..p], lms_type, path[0..h]]
//! ```
//!
//! where `(I', T'[1])` is the next slot's key and the rest is one RFC 8554 LMS signature by
//! the current slot on the message
//!
//! ```text
//! tx_hash (32 bytes, big-endian) || u32(lms_type) || u32(ots_type) || I' || T'[1]
//! ```
//!
//! that is, the transaction hash followed by the next slot's LMS public key in its RFC 8554
//! encoding. The account verifies the signature against the stored key and then stores
//! `(I', T'[1])`. The next key is signed, so it cannot be swapped. The stored key changes on
//! every accepted transaction, so a signature by an earlier slot no longer matches the stored
//! root: a replayed signature, or another leaf of a spent slot, fails as "invalid signature".
//! Within one slot the signer may use up to 2^h leaves, each for a re-sign of the same
//! transaction slot (a fee bump), all naming the same next key.
//!
//! The rule that the chain holds the next key is the account's; it sits outside RFC 8554 and
//! SP 800-208, which define the signature and leave key distribution to the application.

use crate::lms::{decode, decode_id, lms_root, pub_lanes, read_sig, sig_felts, tx_lanes};
use crate::params::LmsSet;

/// The current slot's LMS public key.
#[derive(Copy, Drop, Serde, PartialEq, Debug)]
pub struct RatchetKey {
    /// The identifier `I` (a 16-byte value felt).
    pub id: felt252,
    /// The root `T[1]` (a 24-byte value felt).
    pub root: felt252,
}

/// Number of felts in a ratchet signature of set `S`.
pub fn ratchet_sig_felts<S, impl P: LmsSet<S>>() -> u32 {
    2 + sig_felts::<S>()
}

/// Validates a ratchet signature on `tx_hash` against the current key `key` and returns the
/// next key. Panics with the reason on any failure.
pub fn validate_ratchet<S, impl P: LmsSet<S>>(
    key: RatchetKey, tx_hash: felt252, sig: Span<felt252>,
) -> RatchetKey {
    assert!(sig.len() == ratchet_sig_felts::<S>(), "invalid signature length");
    let mut sig = sig;
    let next_id_felt = *sig.pop_front().unwrap();
    let next_root_felt = *sig.pop_front().unwrap();
    let next_id = decode_id(next_id_felt);
    let next_root = decode(next_root_felt);
    let s = read_sig::<S>(ref sig);
    let [a, b, c, d] = tx_lanes(tx_hash);
    let [e, f, g, h, i, j] = pub_lanes::<S>(next_id, next_root);
    let msg = array![a, b, c, d, e, f, g, h, i, j];
    let root = lms_root::<S>(@decode_id(key.id), @s, msg.span());
    assert!(root == decode(key.root), "invalid signature");
    RatchetKey { id: next_id_felt, root: next_root_felt }
}
