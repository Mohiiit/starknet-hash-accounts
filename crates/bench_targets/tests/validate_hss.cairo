//! Stateful HSS accounts: paired in-`__validate__` benchmarks (normal, switch and backup
//! signatures) and the rejection suite. Measured and baseline tests build identical inputs
//! and differ only by the measured `validate` call.

use openzeppelin_testing::declare_and_deploy;
use pqbench_hss::account::HssState;
use pqbench_slh_dsa::fixtures::blake;
use pqbench_targets::hss::{IHssAccountDispatcher, IHssAccountDispatcherTrait};
use snforge_std::{
    start_cheat_caller_address, start_cheat_signature_global, start_cheat_transaction_hash_global,
};
use starknet::ContractAddress;
use starknet::account::Call;

fn deploy(name: ByteArray, top: Array<felt252>) -> IHssAccountDispatcher {
    let bk = blake::public_key();
    let calldata = array![*top.at(0), *top.at(1), *bk.at(0), *bk.at(1)];
    IHssAccountDispatcher { contract_address: declare_and_deploy(name, calldata) }
}

fn send(account: IHssAccountDispatcher, tx_hash: felt252, sig: Array<felt252>) -> felt252 {
    start_cheat_transaction_hash_global(tx_hash);
    start_cheat_signature_global(sig.span());
    account.validate(array![])
}

fn rotate_call(to: ContractAddress) -> Array<Call> {
    array![Call { to, selector: selector!("rotate_hss_key"), calldata: array![1, 2].span() }]
}

#[test]
fn bench_validate_base_hss_lmots4_h10_switch() {
    let account = deploy("HssLmots4H10Account", pqbench_hss::fixtures::lmots4_h10::top_key());
    let sig = pqbench_hss::fixtures::lmots4_h10::switch();
    start_cheat_transaction_hash_global(*pqbench_hss::fixtures::lmots4_h10::msgs().at(0));
    start_cheat_signature_global(sig.span());
    let _ = account;
}

#[test]
fn bench_validate_hss_lmots4_h10_switch() {
    let account = deploy("HssLmots4H10Account", pqbench_hss::fixtures::lmots4_h10::top_key());
    let sig = pqbench_hss::fixtures::lmots4_h10::switch();
    start_cheat_transaction_hash_global(*pqbench_hss::fixtures::lmots4_h10::msgs().at(0));
    start_cheat_signature_global(sig.span());
    assert!(account.validate(array![]) == starknet::VALIDATED);
}

#[test]
fn bench_validate_base_hss_lmots4_h10_normal() {
    let account = deploy("HssLmots4H10Account", pqbench_hss::fixtures::lmots4_h10::top_key());
    let msgs = pqbench_hss::fixtures::lmots4_h10::msgs();
    send(account, *msgs.at(0), pqbench_hss::fixtures::lmots4_h10::switch());
    let sig = pqbench_hss::fixtures::lmots4_h10::normal();
    start_cheat_transaction_hash_global(*msgs.at(1));
    start_cheat_signature_global(sig.span());
}

#[test]
fn bench_validate_hss_lmots4_h10_normal() {
    let account = deploy("HssLmots4H10Account", pqbench_hss::fixtures::lmots4_h10::top_key());
    let msgs = pqbench_hss::fixtures::lmots4_h10::msgs();
    send(account, *msgs.at(0), pqbench_hss::fixtures::lmots4_h10::switch());
    let sig = pqbench_hss::fixtures::lmots4_h10::normal();
    start_cheat_transaction_hash_global(*msgs.at(1));
    start_cheat_signature_global(sig.span());
    assert!(account.validate(array![]) == starknet::VALIDATED);
}

#[test]
fn test_hss_lmots4_h10_flow() {
    let account = deploy("HssLmots4H10Account", pqbench_hss::fixtures::lmots4_h10::top_key());
    let msgs = pqbench_hss::fixtures::lmots4_h10::msgs();
    let g = pqbench_hss::fixtures::lmots4_h10::indices();
    let child = pqbench_hss::fixtures::lmots4_h10::child_key();
    send(account, *msgs.at(0), pqbench_hss::fixtures::lmots4_h10::switch());
    let st = account.hss_state();
    assert!(
        st == HssState {
            child_id: *child.at(0), child_root: *child.at(1), next_index: *g.at(0) + 1,
        },
    );
    send(account, *msgs.at(1), pqbench_hss::fixtures::lmots4_h10::normal());
    assert!(account.hss_state().next_index == *g.at(1) + 1);
    send(account, *msgs.at(2), pqbench_hss::fixtures::lmots4_h10::normal2());
    assert!(account.hss_state().next_index == *g.at(2) + 1);
}

#[test]
fn bench_validate_base_hss_wotsc4_h10_switch() {
    let account = deploy("HssWotsc4H10Account", pqbench_hss::fixtures::wotsc4_h10::top_key());
    let sig = pqbench_hss::fixtures::wotsc4_h10::switch();
    start_cheat_transaction_hash_global(*pqbench_hss::fixtures::wotsc4_h10::msgs().at(0));
    start_cheat_signature_global(sig.span());
    let _ = account;
}

#[test]
fn bench_validate_hss_wotsc4_h10_switch() {
    let account = deploy("HssWotsc4H10Account", pqbench_hss::fixtures::wotsc4_h10::top_key());
    let sig = pqbench_hss::fixtures::wotsc4_h10::switch();
    start_cheat_transaction_hash_global(*pqbench_hss::fixtures::wotsc4_h10::msgs().at(0));
    start_cheat_signature_global(sig.span());
    assert!(account.validate(array![]) == starknet::VALIDATED);
}

#[test]
fn bench_validate_base_hss_wotsc4_h10_normal() {
    let account = deploy("HssWotsc4H10Account", pqbench_hss::fixtures::wotsc4_h10::top_key());
    let msgs = pqbench_hss::fixtures::wotsc4_h10::msgs();
    send(account, *msgs.at(0), pqbench_hss::fixtures::wotsc4_h10::switch());
    let sig = pqbench_hss::fixtures::wotsc4_h10::normal();
    start_cheat_transaction_hash_global(*msgs.at(1));
    start_cheat_signature_global(sig.span());
}

#[test]
fn bench_validate_hss_wotsc4_h10_normal() {
    let account = deploy("HssWotsc4H10Account", pqbench_hss::fixtures::wotsc4_h10::top_key());
    let msgs = pqbench_hss::fixtures::wotsc4_h10::msgs();
    send(account, *msgs.at(0), pqbench_hss::fixtures::wotsc4_h10::switch());
    let sig = pqbench_hss::fixtures::wotsc4_h10::normal();
    start_cheat_transaction_hash_global(*msgs.at(1));
    start_cheat_signature_global(sig.span());
    assert!(account.validate(array![]) == starknet::VALIDATED);
}

#[test]
fn test_hss_wotsc4_h10_flow() {
    let account = deploy("HssWotsc4H10Account", pqbench_hss::fixtures::wotsc4_h10::top_key());
    let msgs = pqbench_hss::fixtures::wotsc4_h10::msgs();
    let g = pqbench_hss::fixtures::wotsc4_h10::indices();
    let child = pqbench_hss::fixtures::wotsc4_h10::child_key();
    send(account, *msgs.at(0), pqbench_hss::fixtures::wotsc4_h10::switch());
    let st = account.hss_state();
    assert!(
        st == HssState {
            child_id: *child.at(0), child_root: *child.at(1), next_index: *g.at(0) + 1,
        },
    );
    send(account, *msgs.at(1), pqbench_hss::fixtures::wotsc4_h10::normal());
    assert!(account.hss_state().next_index == *g.at(1) + 1);
    send(account, *msgs.at(2), pqbench_hss::fixtures::wotsc4_h10::normal2());
    assert!(account.hss_state().next_index == *g.at(2) + 1);
}

#[test]
fn bench_validate_base_hss_wotsc2_h10_switch() {
    let account = deploy("HssWotsc2H10Account", pqbench_hss::fixtures::wotsc2_h10::top_key());
    let sig = pqbench_hss::fixtures::wotsc2_h10::switch();
    start_cheat_transaction_hash_global(*pqbench_hss::fixtures::wotsc2_h10::msgs().at(0));
    start_cheat_signature_global(sig.span());
    let _ = account;
}

#[test]
fn bench_validate_hss_wotsc2_h10_switch() {
    let account = deploy("HssWotsc2H10Account", pqbench_hss::fixtures::wotsc2_h10::top_key());
    let sig = pqbench_hss::fixtures::wotsc2_h10::switch();
    start_cheat_transaction_hash_global(*pqbench_hss::fixtures::wotsc2_h10::msgs().at(0));
    start_cheat_signature_global(sig.span());
    assert!(account.validate(array![]) == starknet::VALIDATED);
}

#[test]
fn bench_validate_base_hss_wotsc2_h10_normal() {
    let account = deploy("HssWotsc2H10Account", pqbench_hss::fixtures::wotsc2_h10::top_key());
    let msgs = pqbench_hss::fixtures::wotsc2_h10::msgs();
    send(account, *msgs.at(0), pqbench_hss::fixtures::wotsc2_h10::switch());
    let sig = pqbench_hss::fixtures::wotsc2_h10::normal();
    start_cheat_transaction_hash_global(*msgs.at(1));
    start_cheat_signature_global(sig.span());
}

#[test]
fn bench_validate_hss_wotsc2_h10_normal() {
    let account = deploy("HssWotsc2H10Account", pqbench_hss::fixtures::wotsc2_h10::top_key());
    let msgs = pqbench_hss::fixtures::wotsc2_h10::msgs();
    send(account, *msgs.at(0), pqbench_hss::fixtures::wotsc2_h10::switch());
    let sig = pqbench_hss::fixtures::wotsc2_h10::normal();
    start_cheat_transaction_hash_global(*msgs.at(1));
    start_cheat_signature_global(sig.span());
    assert!(account.validate(array![]) == starknet::VALIDATED);
}

#[test]
fn test_hss_wotsc2_h10_flow() {
    let account = deploy("HssWotsc2H10Account", pqbench_hss::fixtures::wotsc2_h10::top_key());
    let msgs = pqbench_hss::fixtures::wotsc2_h10::msgs();
    let g = pqbench_hss::fixtures::wotsc2_h10::indices();
    let child = pqbench_hss::fixtures::wotsc2_h10::child_key();
    send(account, *msgs.at(0), pqbench_hss::fixtures::wotsc2_h10::switch());
    let st = account.hss_state();
    assert!(
        st == HssState {
            child_id: *child.at(0), child_root: *child.at(1), next_index: *g.at(0) + 1,
        },
    );
    send(account, *msgs.at(1), pqbench_hss::fixtures::wotsc2_h10::normal());
    assert!(account.hss_state().next_index == *g.at(1) + 1);
    send(account, *msgs.at(2), pqbench_hss::fixtures::wotsc2_h10::normal2());
    assert!(account.hss_state().next_index == *g.at(2) + 1);
}

#[test]
fn bench_validate_base_hss_lmots2_h10_switch() {
    let account = deploy("HssLmots2H10Account", pqbench_hss::fixtures::lmots2_h10::top_key());
    let sig = pqbench_hss::fixtures::lmots2_h10::switch();
    start_cheat_transaction_hash_global(*pqbench_hss::fixtures::lmots2_h10::msgs().at(0));
    start_cheat_signature_global(sig.span());
    let _ = account;
}

#[test]
fn bench_validate_hss_lmots2_h10_switch() {
    let account = deploy("HssLmots2H10Account", pqbench_hss::fixtures::lmots2_h10::top_key());
    let sig = pqbench_hss::fixtures::lmots2_h10::switch();
    start_cheat_transaction_hash_global(*pqbench_hss::fixtures::lmots2_h10::msgs().at(0));
    start_cheat_signature_global(sig.span());
    assert!(account.validate(array![]) == starknet::VALIDATED);
}

#[test]
fn bench_validate_base_hss_lmots2_h10_normal() {
    let account = deploy("HssLmots2H10Account", pqbench_hss::fixtures::lmots2_h10::top_key());
    let msgs = pqbench_hss::fixtures::lmots2_h10::msgs();
    send(account, *msgs.at(0), pqbench_hss::fixtures::lmots2_h10::switch());
    let sig = pqbench_hss::fixtures::lmots2_h10::normal();
    start_cheat_transaction_hash_global(*msgs.at(1));
    start_cheat_signature_global(sig.span());
}

#[test]
fn bench_validate_hss_lmots2_h10_normal() {
    let account = deploy("HssLmots2H10Account", pqbench_hss::fixtures::lmots2_h10::top_key());
    let msgs = pqbench_hss::fixtures::lmots2_h10::msgs();
    send(account, *msgs.at(0), pqbench_hss::fixtures::lmots2_h10::switch());
    let sig = pqbench_hss::fixtures::lmots2_h10::normal();
    start_cheat_transaction_hash_global(*msgs.at(1));
    start_cheat_signature_global(sig.span());
    assert!(account.validate(array![]) == starknet::VALIDATED);
}

#[test]
fn test_hss_lmots2_h10_flow() {
    let account = deploy("HssLmots2H10Account", pqbench_hss::fixtures::lmots2_h10::top_key());
    let msgs = pqbench_hss::fixtures::lmots2_h10::msgs();
    let g = pqbench_hss::fixtures::lmots2_h10::indices();
    let child = pqbench_hss::fixtures::lmots2_h10::child_key();
    send(account, *msgs.at(0), pqbench_hss::fixtures::lmots2_h10::switch());
    let st = account.hss_state();
    assert!(
        st == HssState {
            child_id: *child.at(0), child_root: *child.at(1), next_index: *g.at(0) + 1,
        },
    );
    send(account, *msgs.at(1), pqbench_hss::fixtures::lmots2_h10::normal());
    assert!(account.hss_state().next_index == *g.at(1) + 1);
    send(account, *msgs.at(2), pqbench_hss::fixtures::lmots2_h10::normal2());
    assert!(account.hss_state().next_index == *g.at(2) + 1);
}

#[test]
fn bench_validate_base_hss_backup() {
    let account = deploy("HssWotsc4H10Account", pqbench_hss::fixtures::wotsc4_h10::top_key());
    let mut sig = array![2];
    for f in blake::signature() {
        sig.append(f);
    }
    start_cheat_transaction_hash_global(blake::msg());
    start_cheat_signature_global(sig.span());
    let _calls = rotate_call(account.contract_address);
}

#[test]
fn bench_validate_hss_backup() {
    let account = deploy("HssWotsc4H10Account", pqbench_hss::fixtures::wotsc4_h10::top_key());
    let mut sig = array![2];
    for f in blake::signature() {
        sig.append(f);
    }
    start_cheat_transaction_hash_global(blake::msg());
    start_cheat_signature_global(sig.span());
    let calls = rotate_call(account.contract_address);
    assert!(account.validate(calls) == starknet::VALIDATED);
}

/// (chains per signature, tree height) of each tested set.
fn dims_wotsc4_h10() -> (u32, u32) {
    (30, 10)
}
fn dims_lmots4_h10() -> (u32, u32) {
    (35, 10)
}

/// `sig` with felt `idx` XORed with `mask` (as integers below 2^251).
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

/// `sig` with felt `idx` replaced by `value`.
fn set(sig: Array<felt252>, idx: u32, value: felt252) -> Array<felt252> {
    let mut out = array![];
    let mut i = 0;
    for f in sig {
        out.append(if i == idx {
            value
        } else {
            f
        });
        i += 1;
    }
    out
}

#[test]
#[should_panic(expected: "backup key only rotates")]
fn test_hss_backup_rejects_without_rotate_call() {
    let account = deploy("HssWotsc4H10Account", pqbench_hss::fixtures::wotsc4_h10::top_key());
    let mut sig = array![2];
    for f in blake::signature() {
        sig.append(f);
    }
    send(account, blake::msg(), sig);
}

#[test]
#[should_panic(expected: "backup key only rotates")]
fn test_hss_backup_rejects_other_call() {
    let account = deploy("HssWotsc4H10Account", pqbench_hss::fixtures::wotsc4_h10::top_key());
    let mut sig = array![2];
    for f in blake::signature() {
        sig.append(f);
    }
    start_cheat_transaction_hash_global(blake::msg());
    start_cheat_signature_global(sig.span());
    let calls = array![
        Call {
            to: account.contract_address,
            selector: selector!("transfer"),
            calldata: array![].span(),
        },
    ];
    account.validate(calls);
}

/// Sends the genuine backup signature with `calls`; the signature is valid for the
/// transaction hash, so only the call restriction can reject it.
fn send_backup(account: IHssAccountDispatcher, calls: Array<Call>) -> felt252 {
    let mut sig = array![2];
    for f in blake::signature() {
        sig.append(f);
    }
    start_cheat_transaction_hash_global(blake::msg());
    start_cheat_signature_global(sig.span());
    account.validate(calls)
}

#[test]
#[should_panic(expected: "backup key only rotates")]
fn test_hss_backup_rejects_rotate_on_other_contract() {
    let account = deploy("HssWotsc4H10Account", pqbench_hss::fixtures::wotsc4_h10::top_key());
    send_backup(account, rotate_call(0x1234.try_into().unwrap()));
}

#[test]
#[should_panic(expected: "backup key only rotates")]
fn test_hss_backup_rejects_rotate_plus_second_call() {
    let account = deploy("HssWotsc4H10Account", pqbench_hss::fixtures::wotsc4_h10::top_key());
    let mut calls = rotate_call(account.contract_address);
    calls
        .append(
            Call {
                to: account.contract_address,
                selector: selector!("hss_state"),
                calldata: array![].span(),
            },
        );
    send_backup(account, calls);
}

#[test]
#[should_panic(expected: "invalid backup signature")]
fn test_hss_backup_rejects_tampered() {
    let account = deploy("HssWotsc4H10Account", pqbench_hss::fixtures::wotsc4_h10::top_key());
    let mut sig = array![2];
    for f in blake::signature() {
        sig.append(f);
    }
    let sig = flip(sig, 200, 1);
    start_cheat_transaction_hash_global(blake::msg());
    start_cheat_signature_global(sig.span());
    account.validate(rotate_call(account.contract_address));
}

#[test]
#[should_panic(expected: "invalid backup signature")]
fn test_hss_backup_rejects_wrong_message() {
    let account = deploy("HssWotsc4H10Account", pqbench_hss::fixtures::wotsc4_h10::top_key());
    let mut sig = array![2];
    for f in blake::signature() {
        sig.append(f);
    }
    start_cheat_transaction_hash_global(blake::msg() + 1);
    start_cheat_signature_global(sig.span());
    account.validate(rotate_call(account.contract_address));
}

#[test]
#[should_panic(expected: "only the account itself")]
fn test_hss_rotate_rejects_outside_caller() {
    let account = deploy("HssWotsc4H10Account", pqbench_hss::fixtures::wotsc4_h10::top_key());
    account.rotate_hss_key(1, 2);
}

#[test]
fn test_hss_rotate_by_self_resets_state() {
    let account = deploy("HssWotsc4H10Account", pqbench_hss::fixtures::wotsc4_h10::top_key());
    send(
        account,
        *pqbench_hss::fixtures::wotsc4_h10::msgs().at(0),
        pqbench_hss::fixtures::wotsc4_h10::switch(),
    );
    start_cheat_caller_address(account.contract_address, account.contract_address);
    account.rotate_hss_key(1, 2);
    assert!(account.hss_state() == HssState { child_id: 0, child_root: 0, next_index: 0 });
}

#[test]
#[should_panic(expected: "invalid signature")]
fn test_hss_wotsc4_h10_rejects_normal_flip_index() {
    let account = deploy("HssWotsc4H10Account", pqbench_hss::fixtures::wotsc4_h10::top_key());
    let msgs = pqbench_hss::fixtures::wotsc4_h10::msgs();
    send(account, *msgs.at(0), pqbench_hss::fixtures::wotsc4_h10::switch());
    let (P, H) = dims_wotsc4_h10();
    let _ = H;
    let _ = P;
    let sig = pqbench_hss::fixtures::wotsc4_h10::normal();
    let sig = flip(sig, 1, 1);
    send(account, *msgs.at(1), sig);
}

#[test]
#[should_panic(expected: "invalid signature")]
fn test_hss_wotsc4_h10_rejects_normal_flip_c() {
    let account = deploy("HssWotsc4H10Account", pqbench_hss::fixtures::wotsc4_h10::top_key());
    let msgs = pqbench_hss::fixtures::wotsc4_h10::msgs();
    send(account, *msgs.at(0), pqbench_hss::fixtures::wotsc4_h10::switch());
    let (P, H) = dims_wotsc4_h10();
    let _ = H;
    let _ = P;
    let sig = pqbench_hss::fixtures::wotsc4_h10::normal();
    let sig = flip(sig, 2, 1);
    send(account, *msgs.at(1), sig);
}

#[test]
#[should_panic(expected: "invalid signature")]
fn test_hss_wotsc4_h10_rejects_normal_flip_y_first() {
    let account = deploy("HssWotsc4H10Account", pqbench_hss::fixtures::wotsc4_h10::top_key());
    let msgs = pqbench_hss::fixtures::wotsc4_h10::msgs();
    send(account, *msgs.at(0), pqbench_hss::fixtures::wotsc4_h10::switch());
    let (P, H) = dims_wotsc4_h10();
    let _ = H;
    let _ = P;
    let sig = pqbench_hss::fixtures::wotsc4_h10::normal();
    let sig = flip(sig, 3, 1);
    send(account, *msgs.at(1), sig);
}

#[test]
#[should_panic(expected: "invalid signature")]
fn test_hss_wotsc4_h10_rejects_normal_flip_y_mid() {
    let account = deploy("HssWotsc4H10Account", pqbench_hss::fixtures::wotsc4_h10::top_key());
    let msgs = pqbench_hss::fixtures::wotsc4_h10::msgs();
    send(account, *msgs.at(0), pqbench_hss::fixtures::wotsc4_h10::switch());
    let (P, H) = dims_wotsc4_h10();
    let _ = H;
    let _ = P;
    let sig = pqbench_hss::fixtures::wotsc4_h10::normal();
    let sig = flip(sig, 3 + P / 2, 1);
    send(account, *msgs.at(1), sig);
}

#[test]
#[should_panic(expected: "invalid signature")]
fn test_hss_wotsc4_h10_rejects_normal_flip_y_last() {
    let account = deploy("HssWotsc4H10Account", pqbench_hss::fixtures::wotsc4_h10::top_key());
    let msgs = pqbench_hss::fixtures::wotsc4_h10::msgs();
    send(account, *msgs.at(0), pqbench_hss::fixtures::wotsc4_h10::switch());
    let (P, H) = dims_wotsc4_h10();
    let _ = H;
    let _ = P;
    let sig = pqbench_hss::fixtures::wotsc4_h10::normal();
    let sig = flip(sig, 2 + P, 1);
    send(account, *msgs.at(1), sig);
}

#[test]
#[should_panic(expected: "invalid signature")]
fn test_hss_wotsc4_h10_rejects_normal_flip_path_first() {
    let account = deploy("HssWotsc4H10Account", pqbench_hss::fixtures::wotsc4_h10::top_key());
    let msgs = pqbench_hss::fixtures::wotsc4_h10::msgs();
    send(account, *msgs.at(0), pqbench_hss::fixtures::wotsc4_h10::switch());
    let (P, H) = dims_wotsc4_h10();
    let _ = H;
    let _ = P;
    let sig = pqbench_hss::fixtures::wotsc4_h10::normal();
    let sig = flip(sig, 3 + P, 1);
    send(account, *msgs.at(1), sig);
}

#[test]
#[should_panic(expected: "invalid signature")]
fn test_hss_wotsc4_h10_rejects_normal_flip_path_last() {
    let account = deploy("HssWotsc4H10Account", pqbench_hss::fixtures::wotsc4_h10::top_key());
    let msgs = pqbench_hss::fixtures::wotsc4_h10::msgs();
    send(account, *msgs.at(0), pqbench_hss::fixtures::wotsc4_h10::switch());
    let (P, H) = dims_wotsc4_h10();
    let _ = H;
    let _ = P;
    let sig = pqbench_hss::fixtures::wotsc4_h10::normal();
    let sig = flip(sig, 2 + P + H, 1);
    send(account, *msgs.at(1), sig);
}

#[test]
#[should_panic(expected: "invalid subtree signature")]
fn test_hss_wotsc4_h10_rejects_switch_flip_child_id() {
    let account = deploy("HssWotsc4H10Account", pqbench_hss::fixtures::wotsc4_h10::top_key());
    let msgs = pqbench_hss::fixtures::wotsc4_h10::msgs();
    let (P, H) = dims_wotsc4_h10();
    let _ = H;
    let HT = H;
    let sig = pqbench_hss::fixtures::wotsc4_h10::switch();
    let sig = flip(sig, 1, 1);
    send(account, *msgs.at(0), sig);
}

#[test]
#[should_panic(expected: "invalid subtree signature")]
fn test_hss_wotsc4_h10_rejects_switch_flip_child_root() {
    let account = deploy("HssWotsc4H10Account", pqbench_hss::fixtures::wotsc4_h10::top_key());
    let msgs = pqbench_hss::fixtures::wotsc4_h10::msgs();
    let (P, H) = dims_wotsc4_h10();
    let _ = H;
    let HT = H;
    let sig = pqbench_hss::fixtures::wotsc4_h10::switch();
    let sig = flip(sig, 2, 1);
    send(account, *msgs.at(0), sig);
}

#[test]
#[should_panic(expected: "invalid subtree signature")]
fn test_hss_wotsc4_h10_rejects_switch_flip_top_c() {
    let account = deploy("HssWotsc4H10Account", pqbench_hss::fixtures::wotsc4_h10::top_key());
    let msgs = pqbench_hss::fixtures::wotsc4_h10::msgs();
    let (P, H) = dims_wotsc4_h10();
    let _ = H;
    let HT = H;
    let sig = pqbench_hss::fixtures::wotsc4_h10::switch();
    let sig = flip(sig, 3, 1);
    send(account, *msgs.at(0), sig);
}

#[test]
#[should_panic(expected: "invalid subtree signature")]
fn test_hss_wotsc4_h10_rejects_switch_flip_top_y_first() {
    let account = deploy("HssWotsc4H10Account", pqbench_hss::fixtures::wotsc4_h10::top_key());
    let msgs = pqbench_hss::fixtures::wotsc4_h10::msgs();
    let (P, H) = dims_wotsc4_h10();
    let _ = H;
    let HT = H;
    let sig = pqbench_hss::fixtures::wotsc4_h10::switch();
    let sig = flip(sig, 4, 1);
    send(account, *msgs.at(0), sig);
}

#[test]
#[should_panic(expected: "invalid subtree signature")]
fn test_hss_wotsc4_h10_rejects_switch_flip_top_y_last() {
    let account = deploy("HssWotsc4H10Account", pqbench_hss::fixtures::wotsc4_h10::top_key());
    let msgs = pqbench_hss::fixtures::wotsc4_h10::msgs();
    let (P, H) = dims_wotsc4_h10();
    let _ = H;
    let HT = H;
    let sig = pqbench_hss::fixtures::wotsc4_h10::switch();
    let sig = flip(sig, 3 + P, 1);
    send(account, *msgs.at(0), sig);
}

#[test]
#[should_panic(expected: "invalid subtree signature")]
fn test_hss_wotsc4_h10_rejects_switch_flip_top_path_first() {
    let account = deploy("HssWotsc4H10Account", pqbench_hss::fixtures::wotsc4_h10::top_key());
    let msgs = pqbench_hss::fixtures::wotsc4_h10::msgs();
    let (P, H) = dims_wotsc4_h10();
    let _ = H;
    let HT = H;
    let sig = pqbench_hss::fixtures::wotsc4_h10::switch();
    let sig = flip(sig, 4 + P, 1);
    send(account, *msgs.at(0), sig);
}

#[test]
#[should_panic(expected: "invalid subtree signature")]
fn test_hss_wotsc4_h10_rejects_switch_flip_top_path_last() {
    let account = deploy("HssWotsc4H10Account", pqbench_hss::fixtures::wotsc4_h10::top_key());
    let msgs = pqbench_hss::fixtures::wotsc4_h10::msgs();
    let (P, H) = dims_wotsc4_h10();
    let _ = H;
    let HT = H;
    let sig = pqbench_hss::fixtures::wotsc4_h10::switch();
    let sig = flip(sig, 3 + P + HT, 1);
    send(account, *msgs.at(0), sig);
}

#[test]
#[should_panic(expected: "invalid signature")]
fn test_hss_wotsc4_h10_rejects_switch_flip_bottom_index() {
    let account = deploy("HssWotsc4H10Account", pqbench_hss::fixtures::wotsc4_h10::top_key());
    let msgs = pqbench_hss::fixtures::wotsc4_h10::msgs();
    let (P, H) = dims_wotsc4_h10();
    let HT = H;
    let sig = pqbench_hss::fixtures::wotsc4_h10::switch();
    let sig = flip(sig, 4 + P + HT, 1);
    send(account, *msgs.at(0), sig);
}

#[test]
#[should_panic(expected: "invalid signature")]
fn test_hss_wotsc4_h10_rejects_switch_flip_bottom_c() {
    let account = deploy("HssWotsc4H10Account", pqbench_hss::fixtures::wotsc4_h10::top_key());
    let msgs = pqbench_hss::fixtures::wotsc4_h10::msgs();
    let (P, H) = dims_wotsc4_h10();
    let HT = H;
    let sig = pqbench_hss::fixtures::wotsc4_h10::switch();
    let sig = flip(sig, 5 + P + HT, 1);
    send(account, *msgs.at(0), sig);
}

#[test]
#[should_panic(expected: "invalid signature")]
fn test_hss_wotsc4_h10_rejects_switch_flip_bottom_y_first() {
    let account = deploy("HssWotsc4H10Account", pqbench_hss::fixtures::wotsc4_h10::top_key());
    let msgs = pqbench_hss::fixtures::wotsc4_h10::msgs();
    let (P, H) = dims_wotsc4_h10();
    let HT = H;
    let sig = pqbench_hss::fixtures::wotsc4_h10::switch();
    let sig = flip(sig, 6 + P + HT, 1);
    send(account, *msgs.at(0), sig);
}

#[test]
#[should_panic(expected: "invalid signature")]
fn test_hss_wotsc4_h10_rejects_switch_flip_bottom_path_last() {
    let account = deploy("HssWotsc4H10Account", pqbench_hss::fixtures::wotsc4_h10::top_key());
    let msgs = pqbench_hss::fixtures::wotsc4_h10::msgs();
    let (P, H) = dims_wotsc4_h10();
    let HT = H;
    let sig = pqbench_hss::fixtures::wotsc4_h10::switch();
    let sig = flip(sig, 5 + 2 * P + HT + H, 1);
    send(account, *msgs.at(0), sig);
}

#[test]
#[should_panic(expected: "invalid signature")]
fn test_hss_wotsc4_h10_rejects_wrong_message() {
    let account = deploy("HssWotsc4H10Account", pqbench_hss::fixtures::wotsc4_h10::top_key());
    let msgs = pqbench_hss::fixtures::wotsc4_h10::msgs();
    send(account, *msgs.at(0), pqbench_hss::fixtures::wotsc4_h10::switch());
    send(account, *msgs.at(1) + 1, pqbench_hss::fixtures::wotsc4_h10::normal());
}

#[test]
#[should_panic(expected: "invalid signature")]
fn test_hss_wotsc4_h10_rejects_wrong_message_switch() {
    let account = deploy("HssWotsc4H10Account", pqbench_hss::fixtures::wotsc4_h10::top_key());
    let msgs = pqbench_hss::fixtures::wotsc4_h10::msgs();
    send(account, *msgs.at(0) + 1, pqbench_hss::fixtures::wotsc4_h10::switch());
}

#[test]
#[should_panic(expected: "invalid value encoding")]
fn test_hss_wotsc4_h10_rejects_value_above_2_128() {
    let account = deploy("HssWotsc4H10Account", pqbench_hss::fixtures::wotsc4_h10::top_key());
    let msgs = pqbench_hss::fixtures::wotsc4_h10::msgs();
    send(account, *msgs.at(0), pqbench_hss::fixtures::wotsc4_h10::switch());
    let sig = flip(
        pqbench_hss::fixtures::wotsc4_h10::normal(), 2, 0x100000000000000000000000000000000,
    );
    send(account, *msgs.at(1), sig);
}

#[test]
#[should_panic(expected: "leaf index already used")]
fn test_hss_wotsc4_h10_rejects_reused_index() {
    let account = deploy("HssWotsc4H10Account", pqbench_hss::fixtures::wotsc4_h10::top_key());
    let msgs = pqbench_hss::fixtures::wotsc4_h10::msgs();
    send(account, *msgs.at(0), pqbench_hss::fixtures::wotsc4_h10::switch());
    send(account, *msgs.at(1), pqbench_hss::fixtures::wotsc4_h10::normal());
    send(account, *msgs.at(1), pqbench_hss::fixtures::wotsc4_h10::normal());
}

#[test]
#[should_panic(expected: "leaf index already used")]
fn test_hss_wotsc4_h10_rejects_lower_index() {
    let account = deploy("HssWotsc4H10Account", pqbench_hss::fixtures::wotsc4_h10::top_key());
    let msgs = pqbench_hss::fixtures::wotsc4_h10::msgs();
    send(account, *msgs.at(0), pqbench_hss::fixtures::wotsc4_h10::switch());
    send(account, *msgs.at(2), pqbench_hss::fixtures::wotsc4_h10::normal2());
    send(account, *msgs.at(1), pqbench_hss::fixtures::wotsc4_h10::normal());
}

#[test]
#[should_panic(expected: "leaf index already used")]
fn test_hss_wotsc4_h10_rejects_replayed_switch() {
    let account = deploy("HssWotsc4H10Account", pqbench_hss::fixtures::wotsc4_h10::top_key());
    let msgs = pqbench_hss::fixtures::wotsc4_h10::msgs();
    send(account, *msgs.at(0), pqbench_hss::fixtures::wotsc4_h10::switch());
    send(account, *msgs.at(0), pqbench_hss::fixtures::wotsc4_h10::switch());
}

#[test]
#[should_panic(expected: "leaf index out of range")]
fn test_hss_wotsc4_h10_rejects_index_out_of_range() {
    let account = deploy("HssWotsc4H10Account", pqbench_hss::fixtures::wotsc4_h10::top_key());
    let msgs = pqbench_hss::fixtures::wotsc4_h10::msgs();
    send(account, *msgs.at(0), pqbench_hss::fixtures::wotsc4_h10::switch());
    let sig = set(pqbench_hss::fixtures::wotsc4_h10::normal(), 1, 0x100000);
    send(account, *msgs.at(1), sig);
}

#[test]
#[should_panic(expected: "leaf index out of range")]
fn test_hss_wotsc4_h10_rejects_index_above_u64() {
    let account = deploy("HssWotsc4H10Account", pqbench_hss::fixtures::wotsc4_h10::top_key());
    let msgs = pqbench_hss::fixtures::wotsc4_h10::msgs();
    send(account, *msgs.at(0), pqbench_hss::fixtures::wotsc4_h10::switch());
    let sig = set(pqbench_hss::fixtures::wotsc4_h10::normal(), 1, 0x10000000000000000);
    send(account, *msgs.at(1), sig);
}

#[test]
#[should_panic(expected: "no active subtree")]
fn test_hss_wotsc4_h10_rejects_normal_before_switch() {
    let account = deploy("HssWotsc4H10Account", pqbench_hss::fixtures::wotsc4_h10::top_key());
    let msgs = pqbench_hss::fixtures::wotsc4_h10::msgs();
    send(account, *msgs.at(1), pqbench_hss::fixtures::wotsc4_h10::normal());
}

#[test]
#[should_panic(expected: "leaf outside active subtree")]
fn test_hss_wotsc4_h10_rejects_leaf_outside_subtree() {
    let account = deploy("HssWotsc4H10Account", pqbench_hss::fixtures::wotsc4_h10::top_key());
    let msgs = pqbench_hss::fixtures::wotsc4_h10::msgs();
    send(account, *msgs.at(0), pqbench_hss::fixtures::wotsc4_h10::switch());
    let sig = set(pqbench_hss::fixtures::wotsc4_h10::normal(), 1, 4 * 1024);
    send(account, *msgs.at(1), sig);
}

#[test]
#[should_panic(expected: "subtree index not increasing")]
fn test_hss_wotsc4_h10_rejects_subtree_not_increasing() {
    let account = deploy("HssWotsc4H10Account", pqbench_hss::fixtures::wotsc4_h10::top_key());
    let msgs = pqbench_hss::fixtures::wotsc4_h10::msgs();
    send(account, *msgs.at(0), pqbench_hss::fixtures::wotsc4_h10::switch());
    let (P, H) = dims_wotsc4_h10();
    let HT = H;
    let g = *pqbench_hss::fixtures::wotsc4_h10::indices().at(0);
    let sig = set(pqbench_hss::fixtures::wotsc4_h10::switch(), 4 + P + HT, (g + 1).into());
    send(account, *msgs.at(0), sig);
}

#[test]
#[should_panic(expected: "unknown signature type")]
fn test_hss_wotsc4_h10_rejects_unknown_tag() {
    let account = deploy("HssWotsc4H10Account", pqbench_hss::fixtures::wotsc4_h10::top_key());
    let msgs = pqbench_hss::fixtures::wotsc4_h10::msgs();
    let sig = set(pqbench_hss::fixtures::wotsc4_h10::normal(), 0, 3);
    send(account, *msgs.at(1), sig);
}

#[test]
#[should_panic(expected: "invalid signature length")]
fn test_hss_wotsc4_h10_rejects_empty_signature() {
    let account = deploy("HssWotsc4H10Account", pqbench_hss::fixtures::wotsc4_h10::top_key());
    let msgs = pqbench_hss::fixtures::wotsc4_h10::msgs();
    send(account, *msgs.at(1), array![]);
}

#[test]
#[should_panic(expected: "invalid signature length")]
fn test_hss_wotsc4_h10_rejects_truncated() {
    let account = deploy("HssWotsc4H10Account", pqbench_hss::fixtures::wotsc4_h10::top_key());
    let msgs = pqbench_hss::fixtures::wotsc4_h10::msgs();
    send(account, *msgs.at(0), pqbench_hss::fixtures::wotsc4_h10::switch());
    let full = pqbench_hss::fixtures::wotsc4_h10::normal();
    let sig: Array<felt252> = full.span().slice(0, full.len() - 1).into();
    send(account, *msgs.at(1), sig);
}

#[test]
#[should_panic(expected: "invalid subtree signature")]
fn test_hss_wotsc4_h10_rejects_wrong_key() {
    let account = deploy(
        "HssWotsc4H10Account",
        array![
            *flip(pqbench_hss::fixtures::lmots4_h10::top_key(), 0, 1).at(0),
            *pqbench_hss::fixtures::lmots4_h10::top_key().at(1),
        ],
    );
    send(
        account,
        *pqbench_hss::fixtures::wotsc4_h10::msgs().at(0),
        pqbench_hss::fixtures::wotsc4_h10::switch(),
    );
}

#[test]
#[should_panic(expected: "invalid subtree signature")]
fn test_hss_wotsc4_h10_rejects_wrong_key_id() {
    let account = deploy(
        "HssWotsc4H10Account",
        array![
            *flip(pqbench_hss::fixtures::wotsc4_h10::top_key(), 0, 1).at(0),
            *pqbench_hss::fixtures::wotsc4_h10::top_key().at(1),
        ],
    );
    send(
        account,
        *pqbench_hss::fixtures::wotsc4_h10::msgs().at(0),
        pqbench_hss::fixtures::wotsc4_h10::switch(),
    );
}

#[test]
#[should_panic(expected: "invalid signature")]
fn test_hss_lmots4_h10_rejects_normal_flip_index() {
    let account = deploy("HssLmots4H10Account", pqbench_hss::fixtures::lmots4_h10::top_key());
    let msgs = pqbench_hss::fixtures::lmots4_h10::msgs();
    send(account, *msgs.at(0), pqbench_hss::fixtures::lmots4_h10::switch());
    let (P, H) = dims_lmots4_h10();
    let _ = H;
    let _ = P;
    let sig = pqbench_hss::fixtures::lmots4_h10::normal();
    let sig = flip(sig, 1, 1);
    send(account, *msgs.at(1), sig);
}

#[test]
#[should_panic(expected: "invalid signature")]
fn test_hss_lmots4_h10_rejects_normal_flip_c() {
    let account = deploy("HssLmots4H10Account", pqbench_hss::fixtures::lmots4_h10::top_key());
    let msgs = pqbench_hss::fixtures::lmots4_h10::msgs();
    send(account, *msgs.at(0), pqbench_hss::fixtures::lmots4_h10::switch());
    let (P, H) = dims_lmots4_h10();
    let _ = H;
    let _ = P;
    let sig = pqbench_hss::fixtures::lmots4_h10::normal();
    let sig = flip(sig, 2, 1);
    send(account, *msgs.at(1), sig);
}

#[test]
#[should_panic(expected: "invalid signature")]
fn test_hss_lmots4_h10_rejects_normal_flip_y_first() {
    let account = deploy("HssLmots4H10Account", pqbench_hss::fixtures::lmots4_h10::top_key());
    let msgs = pqbench_hss::fixtures::lmots4_h10::msgs();
    send(account, *msgs.at(0), pqbench_hss::fixtures::lmots4_h10::switch());
    let (P, H) = dims_lmots4_h10();
    let _ = H;
    let _ = P;
    let sig = pqbench_hss::fixtures::lmots4_h10::normal();
    let sig = flip(sig, 3, 1);
    send(account, *msgs.at(1), sig);
}

#[test]
#[should_panic(expected: "invalid signature")]
fn test_hss_lmots4_h10_rejects_normal_flip_y_mid() {
    let account = deploy("HssLmots4H10Account", pqbench_hss::fixtures::lmots4_h10::top_key());
    let msgs = pqbench_hss::fixtures::lmots4_h10::msgs();
    send(account, *msgs.at(0), pqbench_hss::fixtures::lmots4_h10::switch());
    let (P, H) = dims_lmots4_h10();
    let _ = H;
    let _ = P;
    let sig = pqbench_hss::fixtures::lmots4_h10::normal();
    let sig = flip(sig, 3 + P / 2, 1);
    send(account, *msgs.at(1), sig);
}

#[test]
#[should_panic(expected: "invalid signature")]
fn test_hss_lmots4_h10_rejects_normal_flip_y_last() {
    let account = deploy("HssLmots4H10Account", pqbench_hss::fixtures::lmots4_h10::top_key());
    let msgs = pqbench_hss::fixtures::lmots4_h10::msgs();
    send(account, *msgs.at(0), pqbench_hss::fixtures::lmots4_h10::switch());
    let (P, H) = dims_lmots4_h10();
    let _ = H;
    let _ = P;
    let sig = pqbench_hss::fixtures::lmots4_h10::normal();
    let sig = flip(sig, 2 + P, 1);
    send(account, *msgs.at(1), sig);
}

#[test]
#[should_panic(expected: "invalid signature")]
fn test_hss_lmots4_h10_rejects_normal_flip_path_first() {
    let account = deploy("HssLmots4H10Account", pqbench_hss::fixtures::lmots4_h10::top_key());
    let msgs = pqbench_hss::fixtures::lmots4_h10::msgs();
    send(account, *msgs.at(0), pqbench_hss::fixtures::lmots4_h10::switch());
    let (P, H) = dims_lmots4_h10();
    let _ = H;
    let _ = P;
    let sig = pqbench_hss::fixtures::lmots4_h10::normal();
    let sig = flip(sig, 3 + P, 1);
    send(account, *msgs.at(1), sig);
}

#[test]
#[should_panic(expected: "invalid signature")]
fn test_hss_lmots4_h10_rejects_normal_flip_path_last() {
    let account = deploy("HssLmots4H10Account", pqbench_hss::fixtures::lmots4_h10::top_key());
    let msgs = pqbench_hss::fixtures::lmots4_h10::msgs();
    send(account, *msgs.at(0), pqbench_hss::fixtures::lmots4_h10::switch());
    let (P, H) = dims_lmots4_h10();
    let _ = H;
    let _ = P;
    let sig = pqbench_hss::fixtures::lmots4_h10::normal();
    let sig = flip(sig, 2 + P + H, 1);
    send(account, *msgs.at(1), sig);
}

#[test]
#[should_panic(expected: "invalid subtree signature")]
fn test_hss_lmots4_h10_rejects_switch_flip_child_id() {
    let account = deploy("HssLmots4H10Account", pqbench_hss::fixtures::lmots4_h10::top_key());
    let msgs = pqbench_hss::fixtures::lmots4_h10::msgs();
    let (P, H) = dims_lmots4_h10();
    let _ = H;
    let HT = H;
    let sig = pqbench_hss::fixtures::lmots4_h10::switch();
    let sig = flip(sig, 1, 1);
    send(account, *msgs.at(0), sig);
}

#[test]
#[should_panic(expected: "invalid subtree signature")]
fn test_hss_lmots4_h10_rejects_switch_flip_child_root() {
    let account = deploy("HssLmots4H10Account", pqbench_hss::fixtures::lmots4_h10::top_key());
    let msgs = pqbench_hss::fixtures::lmots4_h10::msgs();
    let (P, H) = dims_lmots4_h10();
    let _ = H;
    let HT = H;
    let sig = pqbench_hss::fixtures::lmots4_h10::switch();
    let sig = flip(sig, 2, 1);
    send(account, *msgs.at(0), sig);
}

#[test]
#[should_panic(expected: "invalid subtree signature")]
fn test_hss_lmots4_h10_rejects_switch_flip_top_c() {
    let account = deploy("HssLmots4H10Account", pqbench_hss::fixtures::lmots4_h10::top_key());
    let msgs = pqbench_hss::fixtures::lmots4_h10::msgs();
    let (P, H) = dims_lmots4_h10();
    let _ = H;
    let HT = H;
    let sig = pqbench_hss::fixtures::lmots4_h10::switch();
    let sig = flip(sig, 3, 1);
    send(account, *msgs.at(0), sig);
}

#[test]
#[should_panic(expected: "invalid subtree signature")]
fn test_hss_lmots4_h10_rejects_switch_flip_top_y_first() {
    let account = deploy("HssLmots4H10Account", pqbench_hss::fixtures::lmots4_h10::top_key());
    let msgs = pqbench_hss::fixtures::lmots4_h10::msgs();
    let (P, H) = dims_lmots4_h10();
    let _ = H;
    let HT = H;
    let sig = pqbench_hss::fixtures::lmots4_h10::switch();
    let sig = flip(sig, 4, 1);
    send(account, *msgs.at(0), sig);
}

#[test]
#[should_panic(expected: "invalid subtree signature")]
fn test_hss_lmots4_h10_rejects_switch_flip_top_y_last() {
    let account = deploy("HssLmots4H10Account", pqbench_hss::fixtures::lmots4_h10::top_key());
    let msgs = pqbench_hss::fixtures::lmots4_h10::msgs();
    let (P, H) = dims_lmots4_h10();
    let _ = H;
    let HT = H;
    let sig = pqbench_hss::fixtures::lmots4_h10::switch();
    let sig = flip(sig, 3 + P, 1);
    send(account, *msgs.at(0), sig);
}

#[test]
#[should_panic(expected: "invalid subtree signature")]
fn test_hss_lmots4_h10_rejects_switch_flip_top_path_first() {
    let account = deploy("HssLmots4H10Account", pqbench_hss::fixtures::lmots4_h10::top_key());
    let msgs = pqbench_hss::fixtures::lmots4_h10::msgs();
    let (P, H) = dims_lmots4_h10();
    let _ = H;
    let HT = H;
    let sig = pqbench_hss::fixtures::lmots4_h10::switch();
    let sig = flip(sig, 4 + P, 1);
    send(account, *msgs.at(0), sig);
}

#[test]
#[should_panic(expected: "invalid subtree signature")]
fn test_hss_lmots4_h10_rejects_switch_flip_top_path_last() {
    let account = deploy("HssLmots4H10Account", pqbench_hss::fixtures::lmots4_h10::top_key());
    let msgs = pqbench_hss::fixtures::lmots4_h10::msgs();
    let (P, H) = dims_lmots4_h10();
    let _ = H;
    let HT = H;
    let sig = pqbench_hss::fixtures::lmots4_h10::switch();
    let sig = flip(sig, 3 + P + HT, 1);
    send(account, *msgs.at(0), sig);
}

#[test]
#[should_panic(expected: "invalid signature")]
fn test_hss_lmots4_h10_rejects_switch_flip_bottom_index() {
    let account = deploy("HssLmots4H10Account", pqbench_hss::fixtures::lmots4_h10::top_key());
    let msgs = pqbench_hss::fixtures::lmots4_h10::msgs();
    let (P, H) = dims_lmots4_h10();
    let HT = H;
    let sig = pqbench_hss::fixtures::lmots4_h10::switch();
    let sig = flip(sig, 4 + P + HT, 1);
    send(account, *msgs.at(0), sig);
}

#[test]
#[should_panic(expected: "invalid signature")]
fn test_hss_lmots4_h10_rejects_switch_flip_bottom_c() {
    let account = deploy("HssLmots4H10Account", pqbench_hss::fixtures::lmots4_h10::top_key());
    let msgs = pqbench_hss::fixtures::lmots4_h10::msgs();
    let (P, H) = dims_lmots4_h10();
    let HT = H;
    let sig = pqbench_hss::fixtures::lmots4_h10::switch();
    let sig = flip(sig, 5 + P + HT, 1);
    send(account, *msgs.at(0), sig);
}

#[test]
#[should_panic(expected: "invalid signature")]
fn test_hss_lmots4_h10_rejects_switch_flip_bottom_y_first() {
    let account = deploy("HssLmots4H10Account", pqbench_hss::fixtures::lmots4_h10::top_key());
    let msgs = pqbench_hss::fixtures::lmots4_h10::msgs();
    let (P, H) = dims_lmots4_h10();
    let HT = H;
    let sig = pqbench_hss::fixtures::lmots4_h10::switch();
    let sig = flip(sig, 6 + P + HT, 1);
    send(account, *msgs.at(0), sig);
}

#[test]
#[should_panic(expected: "invalid signature")]
fn test_hss_lmots4_h10_rejects_switch_flip_bottom_path_last() {
    let account = deploy("HssLmots4H10Account", pqbench_hss::fixtures::lmots4_h10::top_key());
    let msgs = pqbench_hss::fixtures::lmots4_h10::msgs();
    let (P, H) = dims_lmots4_h10();
    let HT = H;
    let sig = pqbench_hss::fixtures::lmots4_h10::switch();
    let sig = flip(sig, 5 + 2 * P + HT + H, 1);
    send(account, *msgs.at(0), sig);
}

#[test]
#[should_panic(expected: "invalid signature")]
fn test_hss_lmots4_h10_rejects_wrong_message() {
    let account = deploy("HssLmots4H10Account", pqbench_hss::fixtures::lmots4_h10::top_key());
    let msgs = pqbench_hss::fixtures::lmots4_h10::msgs();
    send(account, *msgs.at(0), pqbench_hss::fixtures::lmots4_h10::switch());
    send(account, *msgs.at(1) + 1, pqbench_hss::fixtures::lmots4_h10::normal());
}

#[test]
#[should_panic(expected: "invalid signature")]
fn test_hss_lmots4_h10_rejects_wrong_message_switch() {
    let account = deploy("HssLmots4H10Account", pqbench_hss::fixtures::lmots4_h10::top_key());
    let msgs = pqbench_hss::fixtures::lmots4_h10::msgs();
    send(account, *msgs.at(0) + 1, pqbench_hss::fixtures::lmots4_h10::switch());
}

#[test]
#[should_panic(expected: "invalid value encoding")]
fn test_hss_lmots4_h10_rejects_value_above_2_128() {
    let account = deploy("HssLmots4H10Account", pqbench_hss::fixtures::lmots4_h10::top_key());
    let msgs = pqbench_hss::fixtures::lmots4_h10::msgs();
    send(account, *msgs.at(0), pqbench_hss::fixtures::lmots4_h10::switch());
    let sig = flip(
        pqbench_hss::fixtures::lmots4_h10::normal(), 2, 0x100000000000000000000000000000000,
    );
    send(account, *msgs.at(1), sig);
}

#[test]
#[should_panic(expected: "leaf index already used")]
fn test_hss_lmots4_h10_rejects_reused_index() {
    let account = deploy("HssLmots4H10Account", pqbench_hss::fixtures::lmots4_h10::top_key());
    let msgs = pqbench_hss::fixtures::lmots4_h10::msgs();
    send(account, *msgs.at(0), pqbench_hss::fixtures::lmots4_h10::switch());
    send(account, *msgs.at(1), pqbench_hss::fixtures::lmots4_h10::normal());
    send(account, *msgs.at(1), pqbench_hss::fixtures::lmots4_h10::normal());
}

#[test]
#[should_panic(expected: "leaf index already used")]
fn test_hss_lmots4_h10_rejects_lower_index() {
    let account = deploy("HssLmots4H10Account", pqbench_hss::fixtures::lmots4_h10::top_key());
    let msgs = pqbench_hss::fixtures::lmots4_h10::msgs();
    send(account, *msgs.at(0), pqbench_hss::fixtures::lmots4_h10::switch());
    send(account, *msgs.at(2), pqbench_hss::fixtures::lmots4_h10::normal2());
    send(account, *msgs.at(1), pqbench_hss::fixtures::lmots4_h10::normal());
}

#[test]
#[should_panic(expected: "leaf index already used")]
fn test_hss_lmots4_h10_rejects_replayed_switch() {
    let account = deploy("HssLmots4H10Account", pqbench_hss::fixtures::lmots4_h10::top_key());
    let msgs = pqbench_hss::fixtures::lmots4_h10::msgs();
    send(account, *msgs.at(0), pqbench_hss::fixtures::lmots4_h10::switch());
    send(account, *msgs.at(0), pqbench_hss::fixtures::lmots4_h10::switch());
}

#[test]
#[should_panic(expected: "leaf index out of range")]
fn test_hss_lmots4_h10_rejects_index_out_of_range() {
    let account = deploy("HssLmots4H10Account", pqbench_hss::fixtures::lmots4_h10::top_key());
    let msgs = pqbench_hss::fixtures::lmots4_h10::msgs();
    send(account, *msgs.at(0), pqbench_hss::fixtures::lmots4_h10::switch());
    let sig = set(pqbench_hss::fixtures::lmots4_h10::normal(), 1, 0x100000);
    send(account, *msgs.at(1), sig);
}

#[test]
#[should_panic(expected: "leaf index out of range")]
fn test_hss_lmots4_h10_rejects_index_above_u64() {
    let account = deploy("HssLmots4H10Account", pqbench_hss::fixtures::lmots4_h10::top_key());
    let msgs = pqbench_hss::fixtures::lmots4_h10::msgs();
    send(account, *msgs.at(0), pqbench_hss::fixtures::lmots4_h10::switch());
    let sig = set(pqbench_hss::fixtures::lmots4_h10::normal(), 1, 0x10000000000000000);
    send(account, *msgs.at(1), sig);
}

#[test]
#[should_panic(expected: "no active subtree")]
fn test_hss_lmots4_h10_rejects_normal_before_switch() {
    let account = deploy("HssLmots4H10Account", pqbench_hss::fixtures::lmots4_h10::top_key());
    let msgs = pqbench_hss::fixtures::lmots4_h10::msgs();
    send(account, *msgs.at(1), pqbench_hss::fixtures::lmots4_h10::normal());
}

#[test]
#[should_panic(expected: "leaf outside active subtree")]
fn test_hss_lmots4_h10_rejects_leaf_outside_subtree() {
    let account = deploy("HssLmots4H10Account", pqbench_hss::fixtures::lmots4_h10::top_key());
    let msgs = pqbench_hss::fixtures::lmots4_h10::msgs();
    send(account, *msgs.at(0), pqbench_hss::fixtures::lmots4_h10::switch());
    let sig = set(pqbench_hss::fixtures::lmots4_h10::normal(), 1, 4 * 1024);
    send(account, *msgs.at(1), sig);
}

#[test]
#[should_panic(expected: "subtree index not increasing")]
fn test_hss_lmots4_h10_rejects_subtree_not_increasing() {
    let account = deploy("HssLmots4H10Account", pqbench_hss::fixtures::lmots4_h10::top_key());
    let msgs = pqbench_hss::fixtures::lmots4_h10::msgs();
    send(account, *msgs.at(0), pqbench_hss::fixtures::lmots4_h10::switch());
    let (P, H) = dims_lmots4_h10();
    let HT = H;
    let g = *pqbench_hss::fixtures::lmots4_h10::indices().at(0);
    let sig = set(pqbench_hss::fixtures::lmots4_h10::switch(), 4 + P + HT, (g + 1).into());
    send(account, *msgs.at(0), sig);
}

#[test]
#[should_panic(expected: "unknown signature type")]
fn test_hss_lmots4_h10_rejects_unknown_tag() {
    let account = deploy("HssLmots4H10Account", pqbench_hss::fixtures::lmots4_h10::top_key());
    let msgs = pqbench_hss::fixtures::lmots4_h10::msgs();
    let sig = set(pqbench_hss::fixtures::lmots4_h10::normal(), 0, 3);
    send(account, *msgs.at(1), sig);
}

#[test]
#[should_panic(expected: "invalid signature length")]
fn test_hss_lmots4_h10_rejects_empty_signature() {
    let account = deploy("HssLmots4H10Account", pqbench_hss::fixtures::lmots4_h10::top_key());
    let msgs = pqbench_hss::fixtures::lmots4_h10::msgs();
    send(account, *msgs.at(1), array![]);
}

#[test]
#[should_panic(expected: "invalid signature length")]
fn test_hss_lmots4_h10_rejects_truncated() {
    let account = deploy("HssLmots4H10Account", pqbench_hss::fixtures::lmots4_h10::top_key());
    let msgs = pqbench_hss::fixtures::lmots4_h10::msgs();
    send(account, *msgs.at(0), pqbench_hss::fixtures::lmots4_h10::switch());
    let full = pqbench_hss::fixtures::lmots4_h10::normal();
    let sig: Array<felt252> = full.span().slice(0, full.len() - 1).into();
    send(account, *msgs.at(1), sig);
}

#[test]
#[should_panic(expected: "invalid subtree signature")]
fn test_hss_lmots4_h10_rejects_wrong_key() {
    let account = deploy(
        "HssLmots4H10Account",
        array![
            *flip(pqbench_hss::fixtures::wotsc4_h10::top_key(), 0, 1).at(0),
            *pqbench_hss::fixtures::wotsc4_h10::top_key().at(1),
        ],
    );
    send(
        account,
        *pqbench_hss::fixtures::lmots4_h10::msgs().at(0),
        pqbench_hss::fixtures::lmots4_h10::switch(),
    );
}

#[test]
#[should_panic(expected: "invalid subtree signature")]
fn test_hss_lmots4_h10_rejects_wrong_key_id() {
    let account = deploy(
        "HssLmots4H10Account",
        array![
            *flip(pqbench_hss::fixtures::lmots4_h10::top_key(), 0, 1).at(0),
            *pqbench_hss::fixtures::lmots4_h10::top_key().at(1),
        ],
    );
    send(
        account,
        *pqbench_hss::fixtures::lmots4_h10::msgs().at(0),
        pqbench_hss::fixtures::lmots4_h10::switch(),
    );
}

#[test]
fn bench_validate_base_hss_wotsc4_h10_b6_switch() {
    let account = deploy("HssWotsc4H10B6Account", pqbench_hss::fixtures::wotsc4_h10_b6::top_key());
    let sig = pqbench_hss::fixtures::wotsc4_h10_b6::switch();
    start_cheat_transaction_hash_global(*pqbench_hss::fixtures::wotsc4_h10_b6::msgs().at(0));
    start_cheat_signature_global(sig.span());
    let _ = account;
}

#[test]
fn bench_validate_hss_wotsc4_h10_b6_switch() {
    let account = deploy("HssWotsc4H10B6Account", pqbench_hss::fixtures::wotsc4_h10_b6::top_key());
    let sig = pqbench_hss::fixtures::wotsc4_h10_b6::switch();
    start_cheat_transaction_hash_global(*pqbench_hss::fixtures::wotsc4_h10_b6::msgs().at(0));
    start_cheat_signature_global(sig.span());
    assert!(account.validate(array![]) == starknet::VALIDATED);
}

#[test]
fn bench_validate_base_hss_wotsc4_h10_b6_normal() {
    let account = deploy("HssWotsc4H10B6Account", pqbench_hss::fixtures::wotsc4_h10_b6::top_key());
    let msgs = pqbench_hss::fixtures::wotsc4_h10_b6::msgs();
    send(account, *msgs.at(0), pqbench_hss::fixtures::wotsc4_h10_b6::switch());
    let sig = pqbench_hss::fixtures::wotsc4_h10_b6::normal();
    start_cheat_transaction_hash_global(*msgs.at(1));
    start_cheat_signature_global(sig.span());
}

#[test]
fn bench_validate_hss_wotsc4_h10_b6_normal() {
    let account = deploy("HssWotsc4H10B6Account", pqbench_hss::fixtures::wotsc4_h10_b6::top_key());
    let msgs = pqbench_hss::fixtures::wotsc4_h10_b6::msgs();
    send(account, *msgs.at(0), pqbench_hss::fixtures::wotsc4_h10_b6::switch());
    let sig = pqbench_hss::fixtures::wotsc4_h10_b6::normal();
    start_cheat_transaction_hash_global(*msgs.at(1));
    start_cheat_signature_global(sig.span());
    assert!(account.validate(array![]) == starknet::VALIDATED);
}

#[test]
fn test_hss_wotsc4_h10_b6_flow() {
    let account = deploy("HssWotsc4H10B6Account", pqbench_hss::fixtures::wotsc4_h10_b6::top_key());
    let msgs = pqbench_hss::fixtures::wotsc4_h10_b6::msgs();
    let g = pqbench_hss::fixtures::wotsc4_h10_b6::indices();
    let child = pqbench_hss::fixtures::wotsc4_h10_b6::child_key();
    send(account, *msgs.at(0), pqbench_hss::fixtures::wotsc4_h10_b6::switch());
    let st = account.hss_state();
    assert!(
        st == HssState {
            child_id: *child.at(0), child_root: *child.at(1), next_index: *g.at(0) + 1,
        },
    );
    send(account, *msgs.at(1), pqbench_hss::fixtures::wotsc4_h10_b6::normal());
    assert!(account.hss_state().next_index == *g.at(1) + 1);
    send(account, *msgs.at(2), pqbench_hss::fixtures::wotsc4_h10_b6::normal2());
    assert!(account.hss_state().next_index == *g.at(2) + 1);
}

#[test]
fn bench_validate_base_hss_wotsc2_h8_switch() {
    let account = deploy("HssWotsc2H8Account", pqbench_hss::fixtures::wotsc2_h8::top_key());
    let sig = pqbench_hss::fixtures::wotsc2_h8::switch();
    start_cheat_transaction_hash_global(*pqbench_hss::fixtures::wotsc2_h8::msgs().at(0));
    start_cheat_signature_global(sig.span());
    let _ = account;
}

#[test]
fn bench_validate_hss_wotsc2_h8_switch() {
    let account = deploy("HssWotsc2H8Account", pqbench_hss::fixtures::wotsc2_h8::top_key());
    let sig = pqbench_hss::fixtures::wotsc2_h8::switch();
    start_cheat_transaction_hash_global(*pqbench_hss::fixtures::wotsc2_h8::msgs().at(0));
    start_cheat_signature_global(sig.span());
    assert!(account.validate(array![]) == starknet::VALIDATED);
}

#[test]
fn bench_validate_base_hss_wotsc2_h8_normal() {
    let account = deploy("HssWotsc2H8Account", pqbench_hss::fixtures::wotsc2_h8::top_key());
    let msgs = pqbench_hss::fixtures::wotsc2_h8::msgs();
    send(account, *msgs.at(0), pqbench_hss::fixtures::wotsc2_h8::switch());
    let sig = pqbench_hss::fixtures::wotsc2_h8::normal();
    start_cheat_transaction_hash_global(*msgs.at(1));
    start_cheat_signature_global(sig.span());
}

#[test]
fn bench_validate_hss_wotsc2_h8_normal() {
    let account = deploy("HssWotsc2H8Account", pqbench_hss::fixtures::wotsc2_h8::top_key());
    let msgs = pqbench_hss::fixtures::wotsc2_h8::msgs();
    send(account, *msgs.at(0), pqbench_hss::fixtures::wotsc2_h8::switch());
    let sig = pqbench_hss::fixtures::wotsc2_h8::normal();
    start_cheat_transaction_hash_global(*msgs.at(1));
    start_cheat_signature_global(sig.span());
    assert!(account.validate(array![]) == starknet::VALIDATED);
}

#[test]
fn test_hss_wotsc2_h8_flow() {
    let account = deploy("HssWotsc2H8Account", pqbench_hss::fixtures::wotsc2_h8::top_key());
    let msgs = pqbench_hss::fixtures::wotsc2_h8::msgs();
    let g = pqbench_hss::fixtures::wotsc2_h8::indices();
    let child = pqbench_hss::fixtures::wotsc2_h8::child_key();
    send(account, *msgs.at(0), pqbench_hss::fixtures::wotsc2_h8::switch());
    let st = account.hss_state();
    assert!(
        st == HssState {
            child_id: *child.at(0), child_root: *child.at(1), next_index: *g.at(0) + 1,
        },
    );
    send(account, *msgs.at(1), pqbench_hss::fixtures::wotsc2_h8::normal());
    assert!(account.hss_state().next_index == *g.at(1) + 1);
    send(account, *msgs.at(2), pqbench_hss::fixtures::wotsc2_h8::normal2());
    assert!(account.hss_state().next_index == *g.at(2) + 1);
}

#[test]
fn bench_validate_base_hss_wotsc4_h10_b6_normal2() {
    let account = deploy("HssWotsc4H10B6Account", pqbench_hss::fixtures::wotsc4_h10_b6::top_key());
    let msgs = pqbench_hss::fixtures::wotsc4_h10_b6::msgs();
    send(account, *msgs.at(0), pqbench_hss::fixtures::wotsc4_h10_b6::switch());
    let sig = pqbench_hss::fixtures::wotsc4_h10_b6::normal2();
    start_cheat_transaction_hash_global(*msgs.at(2));
    start_cheat_signature_global(sig.span());
}

#[test]
fn bench_validate_hss_wotsc4_h10_b6_normal2() {
    let account = deploy("HssWotsc4H10B6Account", pqbench_hss::fixtures::wotsc4_h10_b6::top_key());
    let msgs = pqbench_hss::fixtures::wotsc4_h10_b6::msgs();
    send(account, *msgs.at(0), pqbench_hss::fixtures::wotsc4_h10_b6::switch());
    let sig = pqbench_hss::fixtures::wotsc4_h10_b6::normal2();
    start_cheat_transaction_hash_global(*msgs.at(2));
    start_cheat_signature_global(sig.span());
    assert!(account.validate(array![]) == starknet::VALIDATED);
}

#[test]
fn bench_validate_base_hss_lmots4_h10_normal2() {
    let account = deploy("HssLmots4H10Account", pqbench_hss::fixtures::lmots4_h10::top_key());
    let msgs = pqbench_hss::fixtures::lmots4_h10::msgs();
    send(account, *msgs.at(0), pqbench_hss::fixtures::lmots4_h10::switch());
    let sig = pqbench_hss::fixtures::lmots4_h10::normal2();
    start_cheat_transaction_hash_global(*msgs.at(2));
    start_cheat_signature_global(sig.span());
}

#[test]
fn bench_validate_hss_lmots4_h10_normal2() {
    let account = deploy("HssLmots4H10Account", pqbench_hss::fixtures::lmots4_h10::top_key());
    let msgs = pqbench_hss::fixtures::lmots4_h10::msgs();
    send(account, *msgs.at(0), pqbench_hss::fixtures::lmots4_h10::switch());
    let sig = pqbench_hss::fixtures::lmots4_h10::normal2();
    start_cheat_transaction_hash_global(*msgs.at(2));
    start_cheat_signature_global(sig.span());
    assert!(account.validate(array![]) == starknet::VALIDATED);
}

#[test]
fn bench_validate_base_hss_wotsc2_h10_normal2() {
    let account = deploy("HssWotsc2H10Account", pqbench_hss::fixtures::wotsc2_h10::top_key());
    let msgs = pqbench_hss::fixtures::wotsc2_h10::msgs();
    send(account, *msgs.at(0), pqbench_hss::fixtures::wotsc2_h10::switch());
    let sig = pqbench_hss::fixtures::wotsc2_h10::normal2();
    start_cheat_transaction_hash_global(*msgs.at(2));
    start_cheat_signature_global(sig.span());
}

#[test]
fn bench_validate_hss_wotsc2_h10_normal2() {
    let account = deploy("HssWotsc2H10Account", pqbench_hss::fixtures::wotsc2_h10::top_key());
    let msgs = pqbench_hss::fixtures::wotsc2_h10::msgs();
    send(account, *msgs.at(0), pqbench_hss::fixtures::wotsc2_h10::switch());
    let sig = pqbench_hss::fixtures::wotsc2_h10::normal2();
    start_cheat_transaction_hash_global(*msgs.at(2));
    start_cheat_signature_global(sig.span());
    assert!(account.validate(array![]) == starknet::VALIDATED);
}

/// Chains are correct for the digits of Q, so only the WOTS+C encoding check rejects it:
/// digit sum not S (z = 0).
#[test]
#[should_panic(expected: "invalid signature")]
fn test_hss_wotsc4_h10_b6_rejects_unground() {
    let account = deploy("HssWotsc4H10B6Account", pqbench_hss::fixtures::wotsc4_h10_b6::top_key());
    send(
        account,
        *pqbench_hss::fixtures::wotsc4_h10_b6::msgs().at(0),
        pqbench_hss::fixtures::wotsc4_h10_b6::switch(),
    );
    send(
        account,
        pqbench_hss::fixtures::wotsc4_h10_b6::unground_msg(),
        pqbench_hss::fixtures::wotsc4_h10_b6::unground(),
    );
}

/// Chains are correct for the digits of Q, so only the WOTS+C encoding check rejects it:
/// kept digits sum to S but a dropped digit is nonzero (z = 2).
#[test]
#[should_panic(expected: "invalid signature")]
fn test_hss_wotsc4_h10_rejects_unground() {
    let account = deploy("HssWotsc4H10Account", pqbench_hss::fixtures::wotsc4_h10::top_key());
    send(
        account,
        *pqbench_hss::fixtures::wotsc4_h10::msgs().at(0),
        pqbench_hss::fixtures::wotsc4_h10::switch(),
    );
    send(
        account,
        pqbench_hss::fixtures::wotsc4_h10::unground_msg(),
        pqbench_hss::fixtures::wotsc4_h10::unground(),
    );
}

/// Chains are correct for the digits of Q, so only the WOTS+C encoding check rejects it:
/// digit sum not S (z = 0).
#[test]
#[should_panic(expected: "invalid signature")]
fn test_hss_wotsc2_h10_rejects_unground() {
    let account = deploy("HssWotsc2H10Account", pqbench_hss::fixtures::wotsc2_h10::top_key());
    send(
        account,
        *pqbench_hss::fixtures::wotsc2_h10::msgs().at(0),
        pqbench_hss::fixtures::wotsc2_h10::switch(),
    );
    send(
        account,
        pqbench_hss::fixtures::wotsc2_h10::unground_msg(),
        pqbench_hss::fixtures::wotsc2_h10::unground(),
    );
}
