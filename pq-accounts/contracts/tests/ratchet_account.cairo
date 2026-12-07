//! RatchetBlake2sAccount: every validation path, the backup rotation, the nonce and slot
//! rules of crates/hss/README.md, and the domain separation of `is_valid_signature`.

use pq_accounts::accounts::ratchet_blake2s::RatchetBlake2sAccount::{TAG_BACKUP, TAG_MESSAGE};
use pq_accounts::utils::interface::{
    IRatchetAccountDispatcher, IRatchetAccountDispatcherTrait, IRatchetKeysDispatcher,
    IRatchetKeysDispatcherTrait, ISRC6_ID,
};
use pqbench_hss::ratchet::{RETIRED_SLOT, RatchetState};
use snforge_std::{
    ContractClassTrait, DeclareResultTrait, declare, start_cheat_caller_address,
    start_cheat_chain_id_global, start_cheat_signature_global, start_cheat_transaction_hash_global,
    start_cheat_transaction_version_global,
};
use starknet::ContractAddress;
use starknet::account::Call;
use super::fixtures as fx;

#[derive(Copy, Drop)]
struct Wallet {
    account: IRatchetAccountDispatcher,
    keys: IRatchetKeysDispatcher,
}

fn deploy() -> Wallet {
    let bk = fx::backup_key();
    let calldata = array![fx::id_epoch1(), *fx::roots_epoch1().at(0), *bk.at(0), *bk.at(1)];
    let address: ContractAddress = fx::address().try_into().unwrap();
    let class = declare("RatchetBlake2sAccount").unwrap().contract_class();
    let (address, _) = class.deploy_at(@calldata, address).unwrap();
    start_cheat_chain_id_global(fx::chain_id());
    Wallet {
        account: IRatchetAccountDispatcher { contract_address: address },
        keys: IRatchetKeysDispatcher { contract_address: address },
    }
}

fn cheat(tx_hash: felt252, sig: Array<felt252>) {
    start_cheat_transaction_hash_global(tx_hash);
    start_cheat_signature_global(sig.span());
}

fn validate_deploy(w: Wallet) -> felt252 {
    let bk = fx::backup_key();
    w
        .account
        .__validate_deploy__(
            0x1, 0x2, fx::id_epoch1(), *fx::roots_epoch1().at(0), *bk.at(0), *bk.at(1),
        )
}

/// A wallet whose deploy transaction (slot 0) has landed: the ratchet is at slot 1.
fn deployed() -> Wallet {
    let w = deploy();
    cheat(fx::hash_deploy(), fx::sig_deploy());
    assert!(validate_deploy(w) == starknet::VALIDATED);
    w
}

fn transfer() -> Array<Call> {
    array![
        Call {
            to: 0x1234.try_into().unwrap(),
            selector: selector!("transfer"),
            calldata: array![1, 2, 0].span(),
        },
    ]
}

fn rotate_call(w: Wallet, id: felt252, root: felt252) -> Array<Call> {
    array![
        Call {
            to: w.account.contract_address,
            selector: selector!("rotate_ratchet"),
            calldata: array![id, root].span(),
        },
    ]
}

fn flip(sig: Array<felt252>, idx: u32) -> Array<felt252> {
    let mut out = array![];
    let mut i = 0;
    for f in sig {
        if i == idx {
            let v: u256 = f.into();
            out.append((v ^ 1).try_into().unwrap());
        } else {
            out.append(f);
        }
        i += 1;
    }
    out
}

fn retag(sig: Array<felt252>, tag: felt252) -> Array<felt252> {
    let mut out = array![tag];
    for f in sig.span().slice(1, sig.len() - 1) {
        out.append(*f);
    }
    out
}

fn state(w: Wallet, idx: u32, slot: u32) -> RatchetState {
    RatchetState { root: *fx::roots_epoch1().at(idx), slot }
}

// ---- deploy --------------------------------------------------------------------------------

#[test]
fn test_validate_deploy_spends_slot_zero() {
    let w = deploy();
    assert!(w.keys.ratchet_state() == state(w, 0, 0));
    cheat(fx::hash_deploy(), fx::sig_deploy());
    assert!(validate_deploy(w) == starknet::VALIDATED);
    assert!(w.keys.ratchet_state() == state(w, 1, 1));
}

#[test]
#[should_panic(expected: 'Account: invalid signature')]
fn test_validate_deploy_rejects_backup_signature() {
    let w = deploy();
    cheat(fx::hash_rotate(), fx::sig_backup_rotate());
    validate_deploy(w);
}

#[test]
#[should_panic]
fn test_validate_deploy_rejects_wrong_hash() {
    let w = deploy();
    cheat(fx::hash_tx1(), fx::sig_deploy());
    validate_deploy(w);
}

#[test]
#[should_panic]
fn test_constructor_rejects_wide_id() {
    let calldata = array![0x100000000000000000000000000000000, 1, 2, 3];
    let class = declare("RatchetBlake2sAccount").unwrap().contract_class();
    class.deploy(@calldata).unwrap();
}

// ---- invoke and declare --------------------------------------------------------------------

#[test]
fn test_validate_moves_one_slot_per_transaction() {
    let w = deployed();
    cheat(fx::hash_tx1(), fx::sig_tx1());
    assert!(w.account.__validate__(transfer()) == starknet::VALIDATED);
    assert!(w.keys.ratchet_state() == state(w, 2, 2));
    cheat(fx::hash_tx2(), fx::sig_tx2());
    assert!(w.account.__validate__(transfer()) == starknet::VALIDATED);
    assert!(w.keys.ratchet_state() == state(w, 3, 3));
}

#[test]
fn test_validate_declare_runs_the_same_check_and_write() {
    let w = deployed();
    cheat(fx::hash_tx1(), fx::sig_tx1());
    assert!(w.account.__validate_declare__(0x123) == starknet::VALIDATED);
    assert!(w.keys.ratchet_state() == state(w, 2, 2));
}

#[test]
#[should_panic(expected: 'Account: invalid signature')]
fn test_validate_declare_rejects_backup_signature() {
    let w = deployed();
    cheat(fx::hash_rotate(), fx::sig_backup_rotate());
    w.account.__validate_declare__(0x123);
}

#[test]
fn test_resign_same_slot_with_next_key() {
    // The key-0 transaction was dropped; the re-sign with key 1 lands.
    let w = deployed();
    cheat(fx::hash_tx1_bump(), fx::sig_tx1_bump());
    assert!(w.account.__validate__(transfer()) == starknet::VALIDATED);
    assert!(w.keys.ratchet_state() == state(w, 2, 2));
}

#[test]
#[should_panic(expected: "invalid signature")]
fn test_resign_rejected_after_other_key_landed() {
    let w = deployed();
    cheat(fx::hash_tx1(), fx::sig_tx1());
    w.account.__validate__(transfer());
    cheat(fx::hash_tx1_bump(), fx::sig_tx1_bump());
    w.account.__validate__(transfer());
}

#[test]
#[should_panic(expected: "invalid signature")]
fn test_replayed_signature_rejected() {
    let w = deployed();
    cheat(fx::hash_tx1(), fx::sig_tx1());
    w.account.__validate__(transfer());
    cheat(fx::hash_tx1(), fx::sig_tx1());
    w.account.__validate__(transfer());
}

#[test]
#[should_panic(expected: "invalid signature")]
fn test_tampered_chain_value_rejected() {
    let w = deployed();
    cheat(fx::hash_tx1(), flip(fx::sig_tx1(), 20));
    w.account.__validate__(transfer());
}

#[test]
#[should_panic(expected: "invalid signature")]
fn test_tampered_next_root_rejected() {
    let w = deployed();
    cheat(fx::hash_tx1(), flip(fx::sig_tx1(), 0));
    w.account.__validate__(transfer());
}

#[test]
#[should_panic(expected: "invalid signature")]
fn test_future_slot_signature_rejected() {
    let w = deployed();
    cheat(fx::hash_tx2(), fx::sig_tx2());
    w.account.__validate__(transfer());
}

#[test]
#[should_panic(expected: 'Account: invalid caller')]
fn test_execute_requires_protocol_caller() {
    let w = deployed();
    start_cheat_transaction_version_global(3);
    start_cheat_caller_address(w.account.contract_address, 0x99.try_into().unwrap());
    w.account.__execute__(array![]);
}

#[test]
fn test_supports_snip6() {
    let w = deploy();
    assert!(w.account.supports_interface(ISRC6_ID));
}

// ---- backup rotation -----------------------------------------------------------------------

fn backup_rotate(w: Wallet) {
    cheat(fx::hash_rotate(), fx::sig_backup_rotate());
    let calls = rotate_call(w, fx::id_epoch2(), *fx::roots_epoch2().at(0));
    assert!(w.account.__validate__(calls) == starknet::VALIDATED);
    assert!(w.keys.ratchet_state().slot == RETIRED_SLOT);
    start_cheat_caller_address(w.account.contract_address, w.account.contract_address);
    w.keys.rotate_ratchet(fx::id_epoch2(), *fx::roots_epoch2().at(0));
}

#[test]
fn test_backup_rotation_then_transact_in_new_epoch() {
    let w = deployed();
    cheat(fx::hash_tx1(), fx::sig_tx1());
    w.account.__validate__(transfer());
    backup_rotate(w);
    assert!(w.keys.ratchet_id() == fx::id_epoch2());
    assert!(w.keys.ratchet_state() == RatchetState { root: *fx::roots_epoch2().at(0), slot: 0 });
    cheat(fx::hash_tx_epoch2(), fx::sig_tx_epoch2());
    assert!(w.account.__validate__(transfer()) == starknet::VALIDATED);
    assert!(w.keys.ratchet_state() == RatchetState { root: *fx::roots_epoch2().at(1), slot: 1 });
}

#[test]
#[should_panic(expected: "invalid signature")]
fn test_old_epoch_signature_rejected_after_rotation() {
    let w = deployed();
    backup_rotate(w);
    cheat(fx::hash_tx1(), fx::sig_tx1());
    w.account.__validate__(transfer());
}

#[test]
#[should_panic(expected: "ratchet exhausted or retired")]
fn test_retired_ratchet_rejects_ratchet_signature() {
    let w = deployed();
    cheat(fx::hash_rotate(), fx::sig_backup_rotate());
    w.account.__validate__(rotate_call(w, fx::id_epoch2(), *fx::roots_epoch2().at(0)));
    cheat(fx::hash_tx1(), fx::sig_tx1());
    w.account.__validate__(transfer());
}

#[test]
#[should_panic(expected: 'Account: backup only rotates')]
fn test_backup_rejects_other_call() {
    let w = deployed();
    cheat(fx::hash_rotate(), fx::sig_backup_rotate());
    w.account.__validate__(transfer());
}

#[test]
#[should_panic(expected: 'Account: backup only rotates')]
fn test_backup_rejects_two_calls() {
    let w = deployed();
    cheat(fx::hash_rotate(), fx::sig_backup_rotate());
    let mut calls = rotate_call(w, fx::id_epoch2(), *fx::roots_epoch2().at(0));
    calls.append(*transfer().at(0));
    w.account.__validate__(calls);
}

#[test]
#[should_panic(expected: 'Account: backup only rotates')]
fn test_backup_rejects_other_target() {
    let w = deployed();
    cheat(fx::hash_rotate(), fx::sig_backup_rotate());
    let calls = array![
        Call {
            to: 0x1234.try_into().unwrap(),
            selector: selector!("rotate_ratchet"),
            calldata: array![1, 2].span(),
        },
    ];
    w.account.__validate__(calls);
}

#[test]
#[should_panic(expected: 'Account: invalid signature')]
fn test_backup_rejects_tampered_signature() {
    let w = deployed();
    cheat(fx::hash_rotate(), flip(fx::sig_backup_rotate(), 100));
    w.account.__validate__(rotate_call(w, fx::id_epoch2(), *fx::roots_epoch2().at(0)));
}

#[test]
#[should_panic(expected: 'Account: invalid caller')]
fn test_rotate_requires_self_caller() {
    let w = deployed();
    w.keys.rotate_ratchet(fx::id_epoch2(), *fx::roots_epoch2().at(0));
}

#[test]
#[should_panic(expected: "rotation needs a backup signature")]
fn test_rotate_requires_retired_ratchet() {
    let w = deployed();
    start_cheat_caller_address(w.account.contract_address, w.account.contract_address);
    w.keys.rotate_ratchet(fx::id_epoch2(), *fx::roots_epoch2().at(0));
}

#[test]
#[should_panic(expected: "epoch not increasing")]
fn test_rotate_rejects_same_epoch() {
    let w = deployed();
    cheat(fx::hash_rotate(), fx::sig_backup_rotate());
    w.account.__validate__(rotate_call(w, fx::id_epoch1(), 5));
    start_cheat_caller_address(w.account.contract_address, w.account.contract_address);
    w.keys.rotate_ratchet(fx::id_epoch1(), 5);
}

// ---- off-chain messages (is_valid_signature) -----------------------------------------------

#[test]
fn test_message_digest_matches_signer() {
    let w = deploy();
    assert!(w.keys.message_digest(fx::hash_message()) == fx::message_digest());
}

#[test]
fn test_message_signature_valid() {
    let w = deployed();
    assert!(
        w.account.is_valid_signature(fx::hash_message(), fx::sig_message()) == starknet::VALIDATED,
    );
    // A message signature spends no ratchet key.
    assert!(w.keys.ratchet_state() == state(w, 1, 1));
}

#[test]
fn test_message_signature_wrong_hash_or_tampered() {
    let w = deployed();
    assert!(w.account.is_valid_signature(fx::hash_message() + 1, fx::sig_message()) == 0);
    assert!(w.account.is_valid_signature(fx::hash_message(), flip(fx::sig_message(), 100)) == 0);
}

#[test]
fn test_message_check_rejects_transaction_signatures() {
    let w = deployed();
    // A backup transaction signature, as is and retagged, signs the raw hash, not the digest.
    assert!(w.account.is_valid_signature(fx::hash_rotate(), fx::sig_backup_rotate()) == 0);
    assert!(
        w
            .account
            .is_valid_signature(
                fx::hash_rotate(), retag(fx::sig_backup_rotate(), TAG_MESSAGE),
            ) == 0,
    );
    // A ratchet signature is never an off-chain signature.
    assert!(w.account.is_valid_signature(fx::hash_tx1(), fx::sig_tx1()) == 0);
}

#[test]
#[should_panic(expected: 'Account: invalid signature')]
fn test_message_signature_is_not_a_transaction_signature() {
    let w = deployed();
    cheat(fx::hash_message(), fx::sig_message());
    w.account.__validate__(rotate_call(w, fx::id_epoch2(), *fx::roots_epoch2().at(0)));
}

#[test]
#[should_panic(expected: 'Account: invalid signature')]
fn test_retagged_message_signature_is_not_a_backup_signature() {
    let w = deployed();
    cheat(fx::hash_message(), retag(fx::sig_message(), TAG_BACKUP));
    w.account.__validate__(rotate_call(w, fx::id_epoch2(), *fx::roots_epoch2().at(0)));
}
