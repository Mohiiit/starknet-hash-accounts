//! Ratchet account: paired in-`__validate__` benchmarks and the rejection suite. Measured
//! and baseline tests build identical inputs and differ only by the measured `validate` call.

use openzeppelin_testing::declare_and_deploy;
use pqbench_hss::fixtures::ratchet;
use pqbench_hss::ratchet::{RETIRED_SLOT, RatchetState};
use pqbench_slh_dsa::fixtures::blake;
use pqbench_targets::hss::{IRatchetAccountDispatcher, IRatchetAccountDispatcherTrait};
use snforge_std::{
    start_cheat_caller_address, start_cheat_signature_global, start_cheat_transaction_hash_global,
};
use starknet::account::Call;

fn deploy_with(id: felt252, root: felt252) -> IRatchetAccountDispatcher {
    let bk = blake::public_key();
    let calldata = array![id, root, *bk.at(0), *bk.at(1)];
    IRatchetAccountDispatcher { contract_address: declare_and_deploy("RatchetAccount", calldata) }
}

fn deploy() -> IRatchetAccountDispatcher {
    deploy_with(ratchet::id(), *ratchet::roots().at(0))
}

fn send(account: IRatchetAccountDispatcher, tx_hash: felt252, sig: Array<felt252>) -> felt252 {
    start_cheat_transaction_hash_global(tx_hash);
    start_cheat_signature_global(sig.span());
    account.validate(array![])
}

/// `sig` with felt `idx` XORed with `mask`.
fn flip(sig: Array<felt252>, idx: u32, mask: u256) -> Array<felt252> {
    let mut out = array![];
    let mut i = 0;
    for f in sig {
        if i == idx {
            let v: u256 = f.into();
            out.append((v ^ mask).try_into().unwrap());
        } else {
            out.append(f);
        }
        i += 1;
    }
    out
}

fn backup_sig() -> Array<felt252> {
    let mut sig = array![2];
    for f in blake::signature() {
        sig.append(f);
    }
    sig
}

/// One epoch step: added to an identifier felt, it raises the epoch (the top 32 bits) by 1.
const EPOCH_STEP: felt252 = 0x1000000000000000000000000;

/// The single call `rotate_ratchet(id, root)` on the account.
fn rotate_call_to(account: IRatchetAccountDispatcher, id: felt252, root: felt252) -> Array<Call> {
    array![
        Call {
            to: account.contract_address,
            selector: selector!("rotate_ratchet"),
            calldata: array![id, root].span(),
        },
    ]
}

/// A backup-key transaction rotating to `(id, root)`: validate with the backup signature,
/// then the execute phase's call to `rotate_ratchet` from the account itself.
fn backup_rotate(account: IRatchetAccountDispatcher, id: felt252, root: felt252) {
    start_cheat_transaction_hash_global(blake::msg());
    start_cheat_signature_global(backup_sig().span());
    account.validate(rotate_call_to(account, id, root));
    start_cheat_caller_address(account.contract_address, account.contract_address);
    account.rotate_ratchet(id, root);
}

fn rotate_call(account: IRatchetAccountDispatcher) -> Array<Call> {
    array![
        Call {
            to: account.contract_address,
            selector: selector!("rotate_ratchet"),
            calldata: array![1, 2].span(),
        },
    ]
}

#[test]
fn bench_validate_base_ratchet() {
    let account = deploy();
    let sig = ratchet::sig0();
    start_cheat_transaction_hash_global(*ratchet::msgs().at(0));
    start_cheat_signature_global(sig.span());
    let _ = account;
}

#[test]
fn bench_validate_ratchet() {
    let account = deploy();
    let sig = ratchet::sig0();
    start_cheat_transaction_hash_global(*ratchet::msgs().at(0));
    start_cheat_signature_global(sig.span());
    assert!(account.validate(array![]) == starknet::VALIDATED);
}

#[test]
fn bench_validate_base_ratchet_second() {
    let account = deploy();
    send(account, *ratchet::msgs().at(0), ratchet::sig0());
    let sig = ratchet::sig1();
    start_cheat_transaction_hash_global(*ratchet::msgs().at(2));
    start_cheat_signature_global(sig.span());
}

#[test]
fn bench_validate_ratchet_second() {
    let account = deploy();
    send(account, *ratchet::msgs().at(0), ratchet::sig0());
    let sig = ratchet::sig1();
    start_cheat_transaction_hash_global(*ratchet::msgs().at(2));
    start_cheat_signature_global(sig.span());
    assert!(account.validate(array![]) == starknet::VALIDATED);
}

#[test]
fn bench_validate_base_ratchet_backup() {
    let account = deploy();
    let sig = backup_sig();
    start_cheat_transaction_hash_global(blake::msg());
    start_cheat_signature_global(sig.span());
    let _calls = rotate_call(account);
}

#[test]
fn bench_validate_ratchet_backup() {
    let account = deploy();
    let sig = backup_sig();
    start_cheat_transaction_hash_global(blake::msg());
    start_cheat_signature_global(sig.span());
    assert!(account.validate(rotate_call(account)) == starknet::VALIDATED);
}

#[test]
fn bench_rotate_base_ratchet() {
    let account = deploy();
    start_cheat_transaction_hash_global(blake::msg());
    start_cheat_signature_global(backup_sig().span());
    account.validate(rotate_call_to(account, ratchet::id() + EPOCH_STEP, 9));
    start_cheat_caller_address(account.contract_address, account.contract_address);
}

#[test]
fn bench_rotate_ratchet() {
    let account = deploy();
    start_cheat_transaction_hash_global(blake::msg());
    start_cheat_signature_global(backup_sig().span());
    account.validate(rotate_call_to(account, ratchet::id() + EPOCH_STEP, 9));
    start_cheat_caller_address(account.contract_address, account.contract_address);
    account.rotate_ratchet(ratchet::id() + EPOCH_STEP, 9);
}

#[test]
fn test_ratchet_flow() {
    let account = deploy();
    let roots = ratchet::roots();
    send(account, *ratchet::msgs().at(0), ratchet::sig0());
    assert!(account.ratchet_state() == RatchetState { root: *roots.at(1), slot: 1 });
    send(account, *ratchet::msgs().at(2), ratchet::sig1());
    assert!(account.ratchet_state() == RatchetState { root: *roots.at(2), slot: 2 });
}

#[test]
fn test_ratchet_fee_bump_key_also_valid() {
    let account = deploy();
    send(account, *ratchet::msgs().at(1), ratchet::sig0_bump());
    assert!(account.ratchet_state().slot == 1);
}

#[test]
fn test_ratchet_rotate_by_self_resets_state() {
    let account = deploy();
    send(account, *ratchet::msgs().at(0), ratchet::sig0());
    backup_rotate(account, ratchet::id() + EPOCH_STEP, 9);
    assert!(account.ratchet_state() == RatchetState { root: 9, slot: 0 });
}

#[test]
fn test_ratchet_backup_retires_in_validate() {
    let account = deploy();
    start_cheat_transaction_hash_global(blake::msg());
    start_cheat_signature_global(backup_sig().span());
    account.validate(rotate_call(account));
    assert!(account.ratchet_state() == RatchetState { root: 0, slot: RETIRED_SLOT });
}

/// A backup transaction whose execute phase reverts still used a nonce. Its validate already
/// retired the ratchet, so the slot it left cannot be signed again under the old key.
#[test]
#[should_panic(expected: "ratchet exhausted or retired")]
fn test_ratchet_rejects_old_slot_after_reverted_rotation() {
    let account = deploy();
    start_cheat_transaction_hash_global(blake::msg());
    start_cheat_signature_global(backup_sig().span());
    account.validate(rotate_call(account));
    send(account, *ratchet::msgs().at(0), ratchet::sig0());
}

#[test]
#[should_panic(expected: "rotation needs a backup signature")]
fn test_ratchet_key_cannot_rotate() {
    let account = deploy();
    let calls = rotate_call_to(account, ratchet::id() + EPOCH_STEP, 9);
    start_cheat_transaction_hash_global(*ratchet::msgs().at(0));
    start_cheat_signature_global(ratchet::sig0().span());
    account.validate(calls);
    start_cheat_caller_address(account.contract_address, account.contract_address);
    account.rotate_ratchet(ratchet::id() + EPOCH_STEP, 9);
}

#[test]
#[should_panic(expected: "rotation needs a backup signature")]
fn test_ratchet_rotate_rejects_live_state() {
    let account = deploy();
    start_cheat_caller_address(account.contract_address, account.contract_address);
    account.rotate_ratchet(ratchet::id() + EPOCH_STEP, 9);
}

#[test]
#[should_panic(expected: "epoch not increasing")]
fn test_ratchet_rotate_rejects_same_epoch() {
    let account = deploy();
    backup_rotate(account, ratchet::id() + 1, 9);
}

#[test]
#[should_panic(expected: "epoch not increasing")]
fn test_ratchet_rotate_rejects_old_epoch() {
    let account = deploy();
    backup_rotate(account, ratchet::id() - EPOCH_STEP, 9);
}

#[test]
#[should_panic(expected: "invalid value encoding")]
fn test_ratchet_rotate_rejects_id_above_2_128() {
    let account = deploy();
    backup_rotate(account, 0x100000000000000000000000000000000 + ratchet::id(), 9);
}

#[test]
#[should_panic(expected: "invalid value encoding")]
fn test_ratchet_rotate_rejects_root_above_2_128() {
    let account = deploy();
    backup_rotate(account, ratchet::id() + EPOCH_STEP, 0x100000000000000000000000000000000);
}

#[test]
#[should_panic(expected: "invalid signature")]
fn test_ratchet_rejects_previous_epoch_key_after_rotation() {
    let account = deploy();
    backup_rotate(account, ratchet::id() + EPOCH_STEP, *ratchet::roots().at(0));
    send(account, *ratchet::msgs().at(0), ratchet::sig0());
}

#[test]
#[should_panic(expected: "invalid value encoding")]
fn test_ratchet_constructor_rejects_id_above_2_128() {
    deploy_with(0x100000000000000000000000000000000 + ratchet::id(), *ratchet::roots().at(0));
}

#[test]
#[should_panic(expected: "invalid signature")]
fn test_ratchet_rejects_flip_next_commitment() {
    let account = deploy();
    send(account, *ratchet::msgs().at(0), flip(ratchet::sig0(), 0, 1));
}

#[test]
#[should_panic(expected: "invalid signature")]
fn test_ratchet_rejects_flip_key_index() {
    let account = deploy();
    send(account, *ratchet::msgs().at(0), flip(ratchet::sig0(), 1, 1));
}

#[test]
#[should_panic(expected: "invalid signature")]
fn test_ratchet_rejects_flip_c() {
    let account = deploy();
    send(account, *ratchet::msgs().at(0), flip(ratchet::sig0(), 2, 1));
}

#[test]
#[should_panic(expected: "invalid signature")]
fn test_ratchet_rejects_flip_y_first() {
    let account = deploy();
    send(account, *ratchet::msgs().at(0), flip(ratchet::sig0(), 3, 1));
}

#[test]
#[should_panic(expected: "invalid signature")]
fn test_ratchet_rejects_flip_y_mid() {
    let account = deploy();
    send(account, *ratchet::msgs().at(0), flip(ratchet::sig0(), 19, 1));
}

#[test]
#[should_panic(expected: "invalid signature")]
fn test_ratchet_rejects_flip_y_last() {
    let account = deploy();
    send(account, *ratchet::msgs().at(0), flip(ratchet::sig0(), 34, 1));
}

#[test]
#[should_panic(expected: "invalid signature")]
fn test_ratchet_rejects_flip_path_first() {
    let account = deploy();
    send(account, *ratchet::msgs().at(0), flip(ratchet::sig0(), 35, 1));
}

#[test]
#[should_panic(expected: "invalid signature")]
fn test_ratchet_rejects_flip_path_last() {
    let account = deploy();
    send(account, *ratchet::msgs().at(0), flip(ratchet::sig0(), 37, 1));
}

#[test]
#[should_panic(expected: "invalid signature")]
fn test_ratchet_rejects_flip_next_commitment_high_bit() {
    let account = deploy();
    send(
        account,
        *ratchet::msgs().at(0),
        flip(ratchet::sig0(), 0, 0x80000000000000000000000000000000),
    );
}

#[test]
#[should_panic(expected: "invalid signature")]
fn test_ratchet_rejects_wrong_message() {
    let account = deploy();
    send(account, *ratchet::msgs().at(0) + 1, ratchet::sig0());
}

#[test]
#[should_panic(expected: "invalid signature")]
fn test_ratchet_rejects_burned_key_replay() {
    let account = deploy();
    send(account, *ratchet::msgs().at(0), ratchet::sig0());
    send(account, *ratchet::msgs().at(0), ratchet::sig0());
}

#[test]
#[should_panic(expected: "invalid signature")]
fn test_ratchet_rejects_burned_slot_bump_after_landing() {
    let account = deploy();
    send(account, *ratchet::msgs().at(0), ratchet::sig0());
    send(account, *ratchet::msgs().at(1), ratchet::sig0_bump());
}

#[test]
#[should_panic(expected: "invalid signature")]
fn test_ratchet_rejects_future_slot_signature() {
    let account = deploy();
    send(account, *ratchet::msgs().at(2), ratchet::sig1());
}

#[test]
#[should_panic(expected: "key index outside slot")]
fn test_ratchet_rejects_key_outside_slot() {
    let account = deploy();
    let sig = flip(ratchet::sig0(), 1, 8);
    send(account, *ratchet::msgs().at(0), sig);
}

#[test]
#[should_panic(expected: "key index outside slot")]
fn test_ratchet_rejects_key_index_above_u32() {
    let account = deploy();
    let sig = flip(ratchet::sig0(), 1, 0x10000000000);
    send(account, *ratchet::msgs().at(0), sig);
}

#[test]
#[should_panic(expected: "invalid value encoding")]
fn test_ratchet_rejects_value_above_2_128() {
    let account = deploy();
    let sig = flip(ratchet::sig0(), 0, 0x100000000000000000000000000000000);
    send(account, *ratchet::msgs().at(0), sig);
}

#[test]
#[should_panic(expected: "invalid signature")]
fn test_ratchet_rejects_unground_digit_sum() {
    let account = deploy();
    send(account, *ratchet::msgs().at(3), ratchet::unground());
}

#[test]
#[should_panic(expected: "invalid signature length")]
fn test_ratchet_rejects_truncated() {
    let account = deploy();
    let full = ratchet::sig0();
    let sig: Array<felt252> = full.span().slice(0, 37).into();
    send(account, *ratchet::msgs().at(0), sig);
}

#[test]
#[should_panic(expected: "invalid signature length")]
fn test_ratchet_rejects_empty() {
    let account = deploy();
    send(account, *ratchet::msgs().at(0), array![]);
}

#[test]
#[should_panic(expected: "backup key only rotates")]
fn test_ratchet_rejects_backup_without_rotate_call() {
    let account = deploy();
    send(account, blake::msg(), backup_sig());
}

/// Sends the genuine backup signature with `calls`; the signature is valid for the
/// transaction hash, so only the call restriction can reject it.
fn send_backup(account: IRatchetAccountDispatcher, calls: Array<Call>) -> felt252 {
    start_cheat_transaction_hash_global(blake::msg());
    start_cheat_signature_global(backup_sig().span());
    account.validate(calls)
}

#[test]
#[should_panic(expected: "backup key only rotates")]
fn test_ratchet_rejects_backup_other_selector_on_self() {
    let account = deploy();
    let calls = array![
        Call {
            to: account.contract_address,
            selector: selector!("ratchet_state"),
            calldata: array![].span(),
        },
    ];
    send_backup(account, calls);
}

#[test]
#[should_panic(expected: "backup key only rotates")]
fn test_ratchet_rejects_backup_rotate_on_other_contract() {
    let account = deploy();
    let calls = array![
        Call {
            to: 0x1234.try_into().unwrap(),
            selector: selector!("rotate_ratchet"),
            calldata: array![1, 2].span(),
        },
    ];
    send_backup(account, calls);
}

#[test]
#[should_panic(expected: "backup key only rotates")]
fn test_ratchet_rejects_backup_rotate_plus_second_call() {
    let account = deploy();
    let mut calls = rotate_call(account);
    calls
        .append(
            Call {
                to: account.contract_address,
                selector: selector!("ratchet_state"),
                calldata: array![].span(),
            },
        );
    send_backup(account, calls);
}

#[test]
#[should_panic(expected: "invalid backup signature")]
fn test_ratchet_rejects_backup_tampered() {
    let account = deploy();
    start_cheat_transaction_hash_global(blake::msg());
    let sig = flip(backup_sig(), 300, 1);
    start_cheat_signature_global(sig.span());
    account.validate(rotate_call(account));
}

#[test]
#[should_panic(expected: "only the account itself")]
fn test_ratchet_rejects_rotate_from_outside() {
    let account = deploy();
    account.rotate_ratchet(1, 2);
}

#[test]
#[should_panic(expected: "invalid signature")]
fn test_ratchet_rejects_wrong_key_id() {
    let account = deploy_with(ratchet::id() + 1, *ratchet::roots().at(0));
    send(account, *ratchet::msgs().at(0), ratchet::sig0());
}

#[test]
#[should_panic(expected: "invalid signature")]
fn test_ratchet_rejects_wrong_root() {
    let account = deploy_with(ratchet::id(), *ratchet::roots().at(1));
    send(account, *ratchet::msgs().at(0), ratchet::sig0());
}

#[test]
fn test_ratchet_accepts_signature_under_rotated_key() {
    let account = deploy_with(ratchet::id() - EPOCH_STEP, *ratchet::roots().at(1));
    backup_rotate(account, ratchet::id(), *ratchet::roots().at(0));
    send(account, *ratchet::msgs().at(0), ratchet::sig0());
    assert!(account.ratchet_state() == RatchetState { root: *ratchet::roots().at(1), slot: 1 });
}
