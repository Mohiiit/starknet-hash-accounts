//! Standard LMS accounts (NIST SP 800-208 SHAKE256/192 sets): paired in-`__validate__`
//! benchmarks and the rejection suite. Measured and baseline tests build identical inputs and
//! differ only by the measured `validate` call.

use openzeppelin_testing::declare_and_deploy;
use pqbench_lms::fixtures::{hss_w1, ratchet_w1, ratchet_w2, ratchet_w4};
use pqbench_lms::hss::HssState;
use pqbench_lms::ratchet::RatchetKey;
use pqbench_targets::lms_std::{
    IStdHssAccountDispatcher, IStdHssAccountDispatcherTrait, IStdRatchetAccountDispatcher,
    IStdRatchetAccountDispatcherTrait,
};
use snforge_std::{start_cheat_signature_global, start_cheat_transaction_hash_global};

fn deploy_ratchet(name: ByteArray, id: felt252, root: felt252) -> IStdRatchetAccountDispatcher {
    IStdRatchetAccountDispatcher { contract_address: declare_and_deploy(name, array![id, root]) }
}

fn w1() -> IStdRatchetAccountDispatcher {
    deploy_ratchet("StdRatchetW1Account", *ratchet_w1::ids().at(0), *ratchet_w1::roots().at(0))
}

fn w2() -> IStdRatchetAccountDispatcher {
    deploy_ratchet("StdRatchetW2Account", *ratchet_w2::ids().at(0), *ratchet_w2::roots().at(0))
}

fn w4() -> IStdRatchetAccountDispatcher {
    deploy_ratchet("StdRatchetW4Account", *ratchet_w4::ids().at(0), *ratchet_w4::roots().at(0))
}

fn hss() -> IStdHssAccountDispatcher {
    IStdHssAccountDispatcher {
        contract_address: declare_and_deploy(
            "StdHssW1Account", array![hss_w1::top_id(), hss_w1::top_root()],
        ),
    }
}

fn send(account: IStdRatchetAccountDispatcher, tx_hash: felt252, sig: Array<felt252>) -> felt252 {
    start_cheat_transaction_hash_global(tx_hash);
    start_cheat_signature_global(sig.span());
    account.validate(array![])
}

fn send_hss(account: IStdHssAccountDispatcher, tx_hash: felt252, sig: Array<felt252>) -> felt252 {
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

/// `sig` with felt `idx` replaced by `v`.
fn set(sig: Array<felt252>, idx: u32, v: felt252) -> Array<felt252> {
    let mut out = array![];
    let mut i = 0;
    for f in sig {
        out.append(if i == idx {
            v
        } else {
            f
        });
        i += 1;
    }
    out
}

/// `sig` with `delta` added to felt `idx`.
fn add(sig: Array<felt252>, idx: u32, delta: felt252) -> Array<felt252> {
    let v = *sig.at(idx);
    set(sig, idx, v + delta)
}

const TWO_POW_128: felt252 = 0x100000000000000000000000000000000;
const TWO_POW_192: felt252 = 0x1000000000000000000000000000000000000000000000000;

#[test]
fn bench_validate_base_std_ratchet_w1() {
    let account = w1();
    let sig = ratchet_w1::sig0();
    start_cheat_transaction_hash_global(*ratchet_w1::msgs().at(0));
    start_cheat_signature_global(sig.span());
    let _ = account;
}

#[test]
fn bench_validate_std_ratchet_w1() {
    let account = w1();
    let sig = ratchet_w1::sig0();
    start_cheat_transaction_hash_global(*ratchet_w1::msgs().at(0));
    start_cheat_signature_global(sig.span());
    assert!(account.validate(array![]) == starknet::VALIDATED);
}

#[test]
fn bench_validate_base_std_ratchet_w1_second() {
    let account = w1();
    send(account, *ratchet_w1::msgs().at(0), ratchet_w1::sig0());
    let sig = ratchet_w1::sig1();
    start_cheat_transaction_hash_global(*ratchet_w1::msgs().at(2));
    start_cheat_signature_global(sig.span());
    let _ = account;
}

#[test]
fn bench_validate_std_ratchet_w1_second() {
    let account = w1();
    send(account, *ratchet_w1::msgs().at(0), ratchet_w1::sig0());
    let sig = ratchet_w1::sig1();
    start_cheat_transaction_hash_global(*ratchet_w1::msgs().at(2));
    start_cheat_signature_global(sig.span());
    assert!(account.validate(array![]) == starknet::VALIDATED);
}

#[test]
fn bench_validate_base_std_ratchet_w1_lo() {
    let account = w1();
    let sig = ratchet_w1::sig_lo();
    start_cheat_transaction_hash_global(*ratchet_w1::msgs().at(3));
    start_cheat_signature_global(sig.span());
    let _ = account;
}

#[test]
fn bench_validate_std_ratchet_w1_lo() {
    let account = w1();
    let sig = ratchet_w1::sig_lo();
    start_cheat_transaction_hash_global(*ratchet_w1::msgs().at(3));
    start_cheat_signature_global(sig.span());
    assert!(account.validate(array![]) == starknet::VALIDATED);
}

#[test]
fn bench_validate_base_std_ratchet_w1_hi() {
    let account = w1();
    let sig = ratchet_w1::sig_hi();
    start_cheat_transaction_hash_global(*ratchet_w1::msgs().at(4));
    start_cheat_signature_global(sig.span());
    let _ = account;
}

#[test]
fn bench_validate_std_ratchet_w1_hi() {
    let account = w1();
    let sig = ratchet_w1::sig_hi();
    start_cheat_transaction_hash_global(*ratchet_w1::msgs().at(4));
    start_cheat_signature_global(sig.span());
    assert!(account.validate(array![]) == starknet::VALIDATED);
}

#[test]
fn bench_validate_base_std_ratchet_w1_ground() {
    let account = w1();
    let sig = ratchet_w1::sig_ground();
    start_cheat_transaction_hash_global(*ratchet_w1::msgs().at(5));
    start_cheat_signature_global(sig.span());
    let _ = account;
}

#[test]
fn bench_validate_std_ratchet_w1_ground() {
    let account = w1();
    let sig = ratchet_w1::sig_ground();
    start_cheat_transaction_hash_global(*ratchet_w1::msgs().at(5));
    start_cheat_signature_global(sig.span());
    assert!(account.validate(array![]) == starknet::VALIDATED);
}

#[test]
fn bench_validate_base_std_ratchet_w2() {
    let account = w2();
    let sig = ratchet_w2::sig0();
    start_cheat_transaction_hash_global(*ratchet_w2::msgs().at(0));
    start_cheat_signature_global(sig.span());
    let _ = account;
}

#[test]
fn bench_validate_std_ratchet_w2() {
    let account = w2();
    let sig = ratchet_w2::sig0();
    start_cheat_transaction_hash_global(*ratchet_w2::msgs().at(0));
    start_cheat_signature_global(sig.span());
    assert!(account.validate(array![]) == starknet::VALIDATED);
}

#[test]
fn bench_validate_base_std_ratchet_w2_lo() {
    let account = w2();
    let sig = ratchet_w2::sig_lo();
    start_cheat_transaction_hash_global(*ratchet_w2::msgs().at(3));
    start_cheat_signature_global(sig.span());
    let _ = account;
}

#[test]
fn bench_validate_std_ratchet_w2_lo() {
    let account = w2();
    let sig = ratchet_w2::sig_lo();
    start_cheat_transaction_hash_global(*ratchet_w2::msgs().at(3));
    start_cheat_signature_global(sig.span());
    assert!(account.validate(array![]) == starknet::VALIDATED);
}

#[test]
fn bench_validate_base_std_ratchet_w2_hi() {
    let account = w2();
    let sig = ratchet_w2::sig_hi();
    start_cheat_transaction_hash_global(*ratchet_w2::msgs().at(4));
    start_cheat_signature_global(sig.span());
    let _ = account;
}

#[test]
fn bench_validate_std_ratchet_w2_hi() {
    let account = w2();
    let sig = ratchet_w2::sig_hi();
    start_cheat_transaction_hash_global(*ratchet_w2::msgs().at(4));
    start_cheat_signature_global(sig.span());
    assert!(account.validate(array![]) == starknet::VALIDATED);
}

#[test]
fn bench_validate_base_std_ratchet_w4() {
    let account = w4();
    let sig = ratchet_w4::sig0();
    start_cheat_transaction_hash_global(*ratchet_w4::msgs().at(0));
    start_cheat_signature_global(sig.span());
    let _ = account;
}

#[test]
fn bench_validate_std_ratchet_w4() {
    let account = w4();
    let sig = ratchet_w4::sig0();
    start_cheat_transaction_hash_global(*ratchet_w4::msgs().at(0));
    start_cheat_signature_global(sig.span());
    assert!(account.validate(array![]) == starknet::VALIDATED);
}

#[test]
fn bench_validate_base_std_ratchet_w4_lo() {
    let account = w4();
    let sig = ratchet_w4::sig_lo();
    start_cheat_transaction_hash_global(*ratchet_w4::msgs().at(3));
    start_cheat_signature_global(sig.span());
    let _ = account;
}

#[test]
fn bench_validate_std_ratchet_w4_lo() {
    let account = w4();
    let sig = ratchet_w4::sig_lo();
    start_cheat_transaction_hash_global(*ratchet_w4::msgs().at(3));
    start_cheat_signature_global(sig.span());
    assert!(account.validate(array![]) == starknet::VALIDATED);
}

#[test]
fn bench_validate_base_std_ratchet_w4_hi() {
    let account = w4();
    let sig = ratchet_w4::sig_hi();
    start_cheat_transaction_hash_global(*ratchet_w4::msgs().at(4));
    start_cheat_signature_global(sig.span());
    let _ = account;
}

#[test]
fn bench_validate_std_ratchet_w4_hi() {
    let account = w4();
    let sig = ratchet_w4::sig_hi();
    start_cheat_transaction_hash_global(*ratchet_w4::msgs().at(4));
    start_cheat_signature_global(sig.span());
    assert!(account.validate(array![]) == starknet::VALIDATED);
}

#[test]
fn bench_validate_base_std_hss_w1_switch() {
    let account = hss();
    let sig = hss_w1::switch();
    start_cheat_transaction_hash_global(*hss_w1::msgs().at(0));
    start_cheat_signature_global(sig.span());
    let _ = account;
}

#[test]
fn bench_validate_std_hss_w1_switch() {
    let account = hss();
    let sig = hss_w1::switch();
    start_cheat_transaction_hash_global(*hss_w1::msgs().at(0));
    start_cheat_signature_global(sig.span());
    assert!(account.validate(array![]) == starknet::VALIDATED);
}

#[test]
fn bench_validate_base_std_hss_w1_normal() {
    let account = hss();
    send_hss(account, *hss_w1::msgs().at(0), hss_w1::switch());
    let sig = hss_w1::normal();
    start_cheat_transaction_hash_global(*hss_w1::msgs().at(1));
    start_cheat_signature_global(sig.span());
    let _ = account;
}

#[test]
fn bench_validate_std_hss_w1_normal() {
    let account = hss();
    send_hss(account, *hss_w1::msgs().at(0), hss_w1::switch());
    let sig = hss_w1::normal();
    start_cheat_transaction_hash_global(*hss_w1::msgs().at(1));
    start_cheat_signature_global(sig.span());
    assert!(account.validate(array![]) == starknet::VALIDATED);
}

#[test]
fn bench_validate_base_std_hss_w1_normal_second() {
    let account = hss();
    send_hss(account, *hss_w1::msgs().at(0), hss_w1::switch());
    let sig = hss_w1::normal2();
    start_cheat_transaction_hash_global(*hss_w1::msgs().at(2));
    start_cheat_signature_global(sig.span());
    let _ = account;
}

#[test]
fn bench_validate_std_hss_w1_normal_second() {
    let account = hss();
    send_hss(account, *hss_w1::msgs().at(0), hss_w1::switch());
    let sig = hss_w1::normal2();
    start_cheat_transaction_hash_global(*hss_w1::msgs().at(2));
    start_cheat_signature_global(sig.span());
    assert!(account.validate(array![]) == starknet::VALIDATED);
}

#[test]
fn bench_validate_base_std_hss_w1_switch_second() {
    let account = hss();
    send_hss(account, *hss_w1::msgs().at(0), hss_w1::switch());
    send_hss(account, *hss_w1::msgs().at(1), hss_w1::normal());
    let sig = hss_w1::switch2();
    start_cheat_transaction_hash_global(*hss_w1::msgs().at(3));
    start_cheat_signature_global(sig.span());
    let _ = account;
}

#[test]
fn bench_validate_std_hss_w1_switch_second() {
    let account = hss();
    send_hss(account, *hss_w1::msgs().at(0), hss_w1::switch());
    send_hss(account, *hss_w1::msgs().at(1), hss_w1::normal());
    let sig = hss_w1::switch2();
    start_cheat_transaction_hash_global(*hss_w1::msgs().at(3));
    start_cheat_signature_global(sig.span());
    assert!(account.validate(array![]) == starknet::VALIDATED);
}

#[test]
fn test_std_ratchet_w1_flow() {
    let account = w1();
    send(account, *ratchet_w1::msgs().at(0), ratchet_w1::sig0());
    let k1 = RatchetKey { id: *ratchet_w1::ids().at(1), root: *ratchet_w1::roots().at(1) };
    assert!(account.ratchet_key() == k1);
    send(account, *ratchet_w1::msgs().at(2), ratchet_w1::sig1());
    let k2 = RatchetKey { id: *ratchet_w1::ids().at(2), root: *ratchet_w1::roots().at(2) };
    assert!(account.ratchet_key() == k2);
}

#[test]
fn test_std_ratchet_w1_resign_other_leaf() {
    let account = w1();
    send(account, *ratchet_w1::msgs().at(1), ratchet_w1::sig0_bump());
    assert!(account.ratchet_key().root == *ratchet_w1::roots().at(1));
}

#[test]
fn test_std_ratchet_w2_flow() {
    let account = w2();
    send(account, *ratchet_w2::msgs().at(0), ratchet_w2::sig0());
    send(account, *ratchet_w2::msgs().at(2), ratchet_w2::sig1());
    assert!(account.ratchet_key().root == *ratchet_w2::roots().at(2));
}

#[test]
fn test_std_ratchet_w4_flow() {
    let account = w4();
    send(account, *ratchet_w4::msgs().at(0), ratchet_w4::sig0());
    send(account, *ratchet_w4::msgs().at(2), ratchet_w4::sig1());
    assert!(account.ratchet_key().root == *ratchet_w4::roots().at(2));
}

#[test]
#[should_panic(expected: "invalid signature")]
fn test_std_ratchet_rejects_changed_message() {
    send(w1(), *ratchet_w1::msgs().at(0) + 1, ratchet_w1::sig0());
}

#[test]
#[should_panic(expected: "invalid signature")]
fn test_std_ratchet_rejects_wrong_key() {
    let account = deploy_ratchet(
        "StdRatchetW1Account", *ratchet_w1::ids().at(1), *ratchet_w1::roots().at(1),
    );
    send(account, *ratchet_w1::msgs().at(0), ratchet_w1::sig0());
}

#[test]
#[should_panic(expected: "invalid signature")]
fn test_std_ratchet_rejects_wrong_identifier() {
    let account = deploy_ratchet(
        "StdRatchetW1Account", *ratchet_w1::ids().at(1), *ratchet_w1::roots().at(0),
    );
    send(account, *ratchet_w1::msgs().at(0), ratchet_w1::sig0());
}

#[test]
#[should_panic(expected: "wrong LM-OTS typecode")]
fn test_std_ratchet_rejects_wrong_ots_typecode() {
    // LMOTS_SHAKE_N24_W2 in a W1 signature.
    send(w1(), *ratchet_w1::msgs().at(0), set(ratchet_w1::sig0(), 3, 0x0E));
}

#[test]
#[should_panic(expected: "wrong LM-OTS typecode")]
fn test_std_ratchet_rejects_sha256_ots_typecode() {
    // LMOTS_SHA256_N24_W1.
    send(w1(), *ratchet_w1::msgs().at(0), set(ratchet_w1::sig0(), 3, 0x05));
}

#[test]
#[should_panic(expected: "wrong LMS typecode")]
fn test_std_ratchet_rejects_wrong_lms_typecode() {
    // LMS_SHAKE_M24_H10 in an H5 signature.
    send(w1(), *ratchet_w1::msgs().at(0), set(ratchet_w1::sig0(), 205, 0x15));
}

#[test]
#[should_panic(expected: "wrong LMS typecode")]
fn test_std_ratchet_w2_rejects_wrong_lms_typecode() {
    send(w2(), *ratchet_w2::msgs().at(0), set(ratchet_w2::sig0(), 106, 0x0A));
}

#[test]
#[should_panic(expected: "wrong LM-OTS typecode")]
fn test_std_ratchet_w4_rejects_wrong_ots_typecode() {
    send(w4(), *ratchet_w4::msgs().at(0), set(ratchet_w4::sig0(), 3, 0x0D));
}

#[test]
#[should_panic(expected: "leaf index out of range")]
fn test_std_ratchet_rejects_leaf_outside_slot() {
    send(w1(), *ratchet_w1::msgs().at(0), set(ratchet_w1::sig0(), 2, 32));
}

#[test]
#[should_panic(expected: "leaf index out of range")]
fn test_std_ratchet_rejects_leaf_above_u32() {
    send(w1(), *ratchet_w1::msgs().at(0), set(ratchet_w1::sig0(), 2, 0x100000000));
}

/// A replayed signature of a spent slot fails because the stored root has moved on.
#[test]
#[should_panic(expected: "invalid signature")]
fn test_std_ratchet_rejects_replay() {
    let account = w1();
    send(account, *ratchet_w1::msgs().at(0), ratchet_w1::sig0());
    send(account, *ratchet_w1::msgs().at(0), ratchet_w1::sig0());
}

/// Another leaf of a spent slot fails for the same reason.
#[test]
#[should_panic(expected: "invalid signature")]
fn test_std_ratchet_rejects_other_leaf_of_spent_slot() {
    let account = w1();
    send(account, *ratchet_w1::msgs().at(0), ratchet_w1::sig0());
    send(account, *ratchet_w1::msgs().at(1), ratchet_w1::sig0_bump());
}

#[test]
#[should_panic(expected: "invalid signature length")]
fn test_std_ratchet_rejects_short_signature() {
    let sig = ratchet_w1::sig0();
    send(w1(), *ratchet_w1::msgs().at(0), sig.span().slice(0, 210).into());
}

#[test]
#[should_panic(expected: "invalid signature length")]
fn test_std_ratchet_rejects_long_signature() {
    let mut sig = ratchet_w1::sig0();
    sig.append(0);
    send(w1(), *ratchet_w1::msgs().at(0), sig);
}

#[test]
#[should_panic(expected: "invalid value encoding")]
fn test_std_ratchet_rejects_value_above_2_192() {
    // y[0] + 2^192 has the same low 192 bits: it must not alias y[0].
    send(w1(), *ratchet_w1::msgs().at(0), add(ratchet_w1::sig0(), 5, TWO_POW_192));
}

#[test]
#[should_panic(expected: "invalid value encoding")]
fn test_std_ratchet_rejects_path_above_2_192() {
    send(w1(), *ratchet_w1::msgs().at(0), add(ratchet_w1::sig0(), 206, TWO_POW_192));
}

#[test]
#[should_panic(expected: "invalid value encoding")]
fn test_std_ratchet_rejects_next_id_above_2_128() {
    send(w1(), *ratchet_w1::msgs().at(0), add(ratchet_w1::sig0(), 0, TWO_POW_128));
}

#[test]
#[should_panic(expected: "invalid value encoding")]
fn test_std_ratchet_rejects_next_root_above_2_192() {
    send(w1(), *ratchet_w1::msgs().at(0), add(ratchet_w1::sig0(), 1, TWO_POW_192));
}

#[test]
#[should_panic(expected: "invalid signature")]
fn test_std_ratchet_rejects_flip_next_id() {
    send(w1(), *ratchet_w1::msgs().at(0), flip(ratchet_w1::sig0(), 0, 0x1));
}

#[test]
#[should_panic(expected: "invalid signature")]
fn test_std_ratchet_rejects_flip_next_root() {
    send(w1(), *ratchet_w1::msgs().at(0), flip(ratchet_w1::sig0(), 1, 0x1));
}

#[test]
#[should_panic(expected: "invalid signature")]
fn test_std_ratchet_rejects_flip_leaf_index() {
    send(w1(), *ratchet_w1::msgs().at(0), flip(ratchet_w1::sig0(), 2, 0x1));
}

#[test]
#[should_panic(expected: "invalid signature")]
fn test_std_ratchet_rejects_flip_c() {
    send(w1(), *ratchet_w1::msgs().at(0), flip(ratchet_w1::sig0(), 4, 0x100));
}

#[test]
#[should_panic(expected: "invalid signature")]
fn test_std_ratchet_rejects_flip_y_first() {
    send(w1(), *ratchet_w1::msgs().at(0), flip(ratchet_w1::sig0(), 5, 0x1));
}

#[test]
#[should_panic(expected: "invalid signature")]
fn test_std_ratchet_rejects_flip_y_mid() {
    send(w1(), *ratchet_w1::msgs().at(0), flip(ratchet_w1::sig0(), 100, 0x10000));
}

#[test]
#[should_panic(expected: "invalid signature")]
fn test_std_ratchet_rejects_flip_y_last_message() {
    send(w1(), *ratchet_w1::msgs().at(0), flip(ratchet_w1::sig0(), 196, 0x1));
}

#[test]
#[should_panic(expected: "invalid signature")]
fn test_std_ratchet_rejects_flip_y_checksum() {
    send(w1(), *ratchet_w1::msgs().at(0), flip(ratchet_w1::sig0(), 204, 0x1));
}

#[test]
#[should_panic(expected: "invalid signature")]
fn test_std_ratchet_rejects_flip_path_first() {
    send(w1(), *ratchet_w1::msgs().at(0), flip(ratchet_w1::sig0(), 206, 0x1));
}

#[test]
#[should_panic(expected: "invalid signature")]
fn test_std_ratchet_rejects_flip_path_last() {
    send(w1(), *ratchet_w1::msgs().at(0), flip(ratchet_w1::sig0(), 210, 0x800000));
}

#[test]
#[should_panic(expected: "invalid signature")]
fn test_std_ratchet_w2_rejects_flip_y() {
    send(w2(), *ratchet_w2::msgs().at(0), flip(ratchet_w2::sig0(), 50, 1));
}

#[test]
#[should_panic(expected: "invalid signature")]
fn test_std_ratchet_w4_rejects_flip_y() {
    send(w4(), *ratchet_w4::msgs().at(0), flip(ratchet_w4::sig0(), 30, 1));
}

#[test]
fn test_std_hss_flow() {
    let account = hss();
    send_hss(account, *hss_w1::msgs().at(0), hss_w1::switch());
    let s = account.hss_state();
    assert!(
        s.child_id == *hss_w1::child_ids().at(0) && s.child_root == *hss_w1::child_roots().at(0),
    );
    assert!(s.next_index == 3 * 32 + 1);
    send_hss(account, *hss_w1::msgs().at(1), hss_w1::normal());
    send_hss(account, *hss_w1::msgs().at(2), hss_w1::normal2());
    assert!(account.hss_state().next_index == 3 * 32 + 5);
    send_hss(account, *hss_w1::msgs().at(3), hss_w1::switch2());
    assert!(
        account
            .hss_state() == HssState {
                child_id: *hss_w1::child_ids().at(1),
                child_root: *hss_w1::child_roots().at(1),
                next_index: 5 * 32 + 3,
            },
    );
}

#[test]
#[should_panic(expected: "no active subtree")]
fn test_std_hss_rejects_normal_before_switch() {
    send_hss(hss(), *hss_w1::msgs().at(1), hss_w1::normal());
}

#[test]
#[should_panic(expected: "leaf index already used")]
fn test_std_hss_rejects_reused_leaf() {
    let account = hss();
    send_hss(account, *hss_w1::msgs().at(0), hss_w1::switch());
    send_hss(account, *hss_w1::msgs().at(1), hss_w1::normal());
    send_hss(account, *hss_w1::msgs().at(1), hss_w1::normal());
}

#[test]
#[should_panic(expected: "leaf index already used")]
fn test_std_hss_rejects_earlier_leaf() {
    let account = hss();
    send_hss(account, *hss_w1::msgs().at(0), hss_w1::switch());
    send_hss(account, *hss_w1::msgs().at(2), hss_w1::normal2());
    send_hss(account, *hss_w1::msgs().at(1), hss_w1::normal());
}

#[test]
#[should_panic(expected: "subtree index not increasing")]
fn test_std_hss_rejects_reinstalled_subtree() {
    let account = hss();
    send_hss(account, *hss_w1::msgs().at(0), hss_w1::switch());
    send_hss(account, *hss_w1::msgs().at(0), hss_w1::switch());
}

#[test]
#[should_panic(expected: "invalid subtree signature")]
fn test_std_hss_rejects_flip_top_y() {
    send_hss(hss(), *hss_w1::msgs().at(0), flip(hss_w1::switch(), 10, 1));
}

#[test]
#[should_panic(expected: "invalid subtree signature")]
fn test_std_hss_rejects_flip_child_root() {
    send_hss(hss(), *hss_w1::msgs().at(0), flip(hss_w1::switch(), 216, 1));
}

#[test]
#[should_panic(expected: "invalid signature")]
fn test_std_hss_rejects_flip_bottom_y() {
    send_hss(hss(), *hss_w1::msgs().at(0), flip(hss_w1::switch(), 300, 1));
}

#[test]
#[should_panic(expected: "invalid signature")]
fn test_std_hss_rejects_changed_message() {
    let account = hss();
    send_hss(account, *hss_w1::msgs().at(0), hss_w1::switch());
    send_hss(account, *hss_w1::msgs().at(1) + 1, hss_w1::normal());
}

#[test]
#[should_panic(expected: "wrong LMS typecode")]
fn test_std_hss_rejects_top_typecode() {
    // The top tree is LMS_SHAKE_M24_H10; an H5 typecode there is rejected.
    send_hss(hss(), *hss_w1::msgs().at(0), set(hss_w1::switch(), 204, 0x14));
}

#[test]
#[should_panic(expected: "unknown signature type")]
fn test_std_hss_rejects_unknown_tag() {
    send_hss(hss(), *hss_w1::msgs().at(0), set(hss_w1::switch(), 0, 7));
}

#[test]
#[should_panic(expected: "invalid signature length")]
fn test_std_hss_rejects_long_normal() {
    let account = hss();
    send_hss(account, *hss_w1::msgs().at(0), hss_w1::switch());
    let mut sig = hss_w1::normal();
    sig.append(0);
    send_hss(account, *hss_w1::msgs().at(1), sig);
}

#[test]
#[should_panic(expected: "invalid signature length")]
fn test_std_hss_rejects_long_switch() {
    let mut sig = hss_w1::switch();
    sig.append(0);
    send_hss(hss(), *hss_w1::msgs().at(0), sig);
}
