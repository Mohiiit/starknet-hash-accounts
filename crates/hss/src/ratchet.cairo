//! The ratchet account logic: the account holds the root of the current slot, a Merkle tree
//! of 8 WOTS+C one-time keys, and each transaction both spends one key of the slot and names
//! the next slot.
//!
//! Slot `n` is the `n`-th height-3 subtree of one virtual LMS tree of height 31 under the
//! identifier `I`: key `j` of slot `n` is the one-time key `q = 8 n + j`, its leaf is node
//! `2^31 + q`, and the slot root is node `2^28 + n`. Every hash of every slot therefore has
//! a distinct RFC 8554 tweak.
//!
//! Signature (38 felts): `[next_root, j, C, y[0..32], path[0..3]]`, one LMS signature with
//! key `q = 8 n + j` on the message `tx_hash || next_root` (eight transaction-hash words,
//! then the four words of `next_root`). The account checks it against the stored root and
//! then stores `(next_root, n + 1)`. The next root is signed, so it cannot be swapped; the
//! stored root moves on every accepted transaction, so no key of an old slot is accepted
//! again; up to 8 signatures (re-signs of one nonce) can be made per slot without reusing a
//! one-time key.
//!
//! Epochs: the top 32 bits of `I` (its first four bytes, read as the little-endian word
//! BLAKE2s reads) are the epoch. A rotation installs a new `(I, root)` only if the new epoch
//! is strictly higher ([`check_rotation`]), so an identifier, and with it every one-time key
//! of an earlier epoch, is never accepted again.
//!
//! Retired state: a backup-key transaction sets the slot to [`RETIRED_SLOT`] in validate,
//! before its execute phase runs the rotation. A retired ratchet accepts no ratchet
//! signature, and only a retired ratchet can be rotated. So every transaction that uses a
//! nonce also changes the ratchet state, even when its execute phase reverts.

use crate::lms::{Hash, decode, lms_root, message_words, read_sig};
use crate::params::{HssParams, Ratchet4};

/// One-time keys per slot.
pub const SLOT_KEYS: u32 = 8;
/// Felts in a ratchet signature.
pub const RATCHET_SIG_FELTS: u32 = 38;
/// 2^31: the leaf offset of the virtual tree.
const VIRTUAL_LEAVES: u32 = 0x80000000;
/// Slots under one identifier (2^28). Each accepted signature names the next slot, so the
/// last slot is only ever named: one identifier signs at most 2^28 - 1 transactions.
pub const MAX_SLOTS: u32 = 0x10000000;
/// The slot number of a retired ratchet: above every real slot, so [`validate_ratchet`]
/// rejects it. Written by the backup-key path of an account; cleared by a rotation.
pub const RETIRED_SLOT: u32 = 0xFFFFFFFF;

/// The ratchet state: the current slot's root and its slot number.
#[derive(Copy, Drop, Serde, PartialEq, Debug)]
pub struct RatchetState {
    /// The root of the current slot (a 16-byte value felt).
    pub root: felt252,
    /// The current slot number `n`.
    pub slot: u32,
}

/// Packs a state into one felt: `root * 2^32 + slot`.
pub fn pack(state: RatchetState) -> felt252 {
    state.root * 0x100000000 + state.slot.into()
}

/// Unpacks a felt written by [`pack`].
pub fn unpack(packed: felt252) -> RatchetState {
    let v: u256 = packed.into();
    let (root, slot) = DivRem::div_rem(v, 0x100000000_u256.try_into().unwrap());
    RatchetState { root: root.try_into().unwrap(), slot: slot.try_into().unwrap() }
}

/// Validates a ratchet signature on `tx_hash` for identifier `id` and state `state`, and
/// returns the next state. Panics with the reason on any failure.
pub fn validate_ratchet(
    id: felt252, state: RatchetState, tx_hash: felt252, sig: Span<felt252>,
) -> RatchetState {
    assert!(sig.len() == RATCHET_SIG_FELTS, "invalid signature length");
    assert!(state.slot < MAX_SLOTS - 1, "ratchet exhausted or retired");
    let mut sig = sig;
    let next_root_felt = *sig.pop_front().unwrap();
    let next_root: Hash = match decode(next_root_felt) {
        Some(h) => h,
        None => panic!("invalid value encoding"),
    };
    let j: u32 = match (*sig.pop_front().unwrap()).try_into() {
        Some(j) => j,
        None => panic!("key index outside slot"),
    };
    assert!(j < SLOT_KEYS, "key index outside slot");
    let s = match read_sig::<Ratchet4>(ref sig, HssParams::<Ratchet4>::H_BOT) {
        Some(s) => s,
        None => panic!("invalid value encoding"),
    };
    let tx = message_words(tx_hash);
    let [n0, n1, n2, n3] = next_root;
    let mut msg: Array<u32> = array![];
    for w in tx.span() {
        msg.append(*w);
    }
    msg.append(n0);
    msg.append(n1);
    msg.append(n2);
    msg.append(n3);
    let q = state.slot * SLOT_KEYS + j;
    let id = decode(id).unwrap();
    match lms_root::<Ratchet4>(id, q, VIRTUAL_LEAVES, @s, msg.span()) {
        Some(r) => assert!(r == decode(state.root).unwrap(), "invalid signature"),
        None => panic!("invalid signature"),
    }
    RatchetState { root: next_root_felt, slot: state.slot + 1 }
}

/// The epoch of identifier `id`: its top 32 bits. Panics if `id` is not a 16-byte value
/// (below 2^128).
pub fn epoch(id: felt252) -> u32 {
    match decode(id) {
        Some(h) => {
            let [e, _, _, _] = h;
            e
        },
        None => panic!("invalid value encoding"),
    }
}

/// Checks a rotation from identifier `current_id` to `(id, root)`: both new values must be
/// 16-byte values (below 2^128), and the epoch of `id` must be strictly higher than the
/// epoch of `current_id`. Panics with the reason otherwise.
pub fn check_rotation(current_id: felt252, id: felt252, root: felt252) {
    assert!(decode(root).is_some(), "invalid value encoding");
    assert!(epoch(id) > epoch(current_id), "epoch not increasing");
}
