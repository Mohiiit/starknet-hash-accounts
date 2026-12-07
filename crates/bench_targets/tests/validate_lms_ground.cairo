//! Ground ratchet account (`pqbench_lms::ground`): paired in-`__validate__` benchmarks and
//! the rejection suite. Measured and baseline tests build identical inputs and differ only by
//! the measured `validate` call.

use openzeppelin_testing::declare_and_deploy;
use pqbench_lms::fixtures::ratchet_w1g;
use pqbench_lms::ratchet::RatchetKey;
use pqbench_targets::lms_std::{IStdRatchetAccountDispatcher, IStdRatchetAccountDispatcherTrait};
use snforge_std::{start_cheat_signature_global, start_cheat_transaction_hash_global};

/// A cap no W1 signature reaches: the account then rejects only on the signature itself.
const NO_CAP: felt252 = 200;

fn deploy(slot: u32, cap: felt252) -> IStdRatchetAccountDispatcher {
    IStdRatchetAccountDispatcher {
        contract_address: declare_and_deploy(
            "StdRatchetW1GroundAccount",
            array![*ratchet_w1g::ids().at(slot), *ratchet_w1g::roots().at(slot), cap],
        ),
    }
}

fn capped() -> IStdRatchetAccountDispatcher {
    deploy(0, ratchet_w1g::cap())
}

fn send(account: IStdRatchetAccountDispatcher, tx: u32, sig: Array<felt252>) -> felt252 {
    start_cheat_transaction_hash_global(*ratchet_w1g::msgs().at(tx));
    start_cheat_signature_global(sig.span());
    account.validate(array![])
}

fn arm(tx: u32, sig: Array<felt252>) {
    start_cheat_transaction_hash_global(*ratchet_w1g::msgs().at(tx));
    start_cheat_signature_global(sig.span());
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

/// `sig` with felt `idx` XORed with `mask`.
fn flip(sig: Array<felt252>, idx: u32, mask: u256) -> Array<felt252> {
    let v: u256 = (*sig.at(idx)).into();
    set(sig, idx, (v ^ mask).try_into().unwrap())
}

// Felt positions: [I', T'[1], G, q, ots_type, C, h0, F[0..200], lms_type, path[0..5]].
const G: u32 = 2;
const Q: u32 = 3;
const OTS: u32 = 4;
const C: u32 = 5;
const H0: u32 = 6;
const F0: u32 = 7;
const LMS: u32 = 207;
const PATH0: u32 = 208;

// ---- Benchmarks ----------------------------------------------------------------------------

#[test]
fn bench_validate_base_std_ground() {
    let account = capped();
    arm(0, ratchet_w1g::sig0());
    let _ = account;
}

#[test]
fn bench_validate_std_ground() {
    let account = capped();
    arm(0, ratchet_w1g::sig0());
    assert!(account.validate(array![]) == starknet::VALIDATED);
}

#[test]
fn bench_validate_base_std_ground_cap() {
    let account = capped();
    arm(3, ratchet_w1g::sig_cap());
    let _ = account;
}

#[test]
fn bench_validate_std_ground_cap() {
    let account = capped();
    arm(3, ratchet_w1g::sig_cap());
    assert!(account.validate(array![]) == starknet::VALIDATED);
}

#[test]
fn bench_validate_base_std_ground_65() {
    let account = deploy(0, NO_CAP);
    arm(5, ratchet_w1g::sig_line_65());
    let _ = account;
}

#[test]
fn bench_validate_std_ground_65() {
    let account = deploy(0, NO_CAP);
    arm(5, ratchet_w1g::sig_line_65());
    assert!(account.validate(array![]) == starknet::VALIDATED);
}

#[test]
fn bench_validate_base_std_ground_71() {
    let account = deploy(0, NO_CAP);
    arm(6, ratchet_w1g::sig_line_71());
    let _ = account;
}

#[test]
fn bench_validate_std_ground_71() {
    let account = deploy(0, NO_CAP);
    arm(6, ratchet_w1g::sig_line_71());
    assert!(account.validate(array![]) == starknet::VALIDATED);
}

#[test]
fn bench_validate_base_std_ground_82() {
    let account = deploy(0, NO_CAP);
    arm(8, ratchet_w1g::sig_line_82());
    let _ = account;
}

#[test]
fn bench_validate_std_ground_82() {
    let account = deploy(0, NO_CAP);
    arm(8, ratchet_w1g::sig_line_82());
    assert!(account.validate(array![]) == starknet::VALIDATED);
}

#[test]
fn bench_validate_base_std_ground_89() {
    let account = deploy(0, NO_CAP);
    arm(9, ratchet_w1g::sig_line_89());
    let _ = account;
}

#[test]
fn bench_validate_std_ground_89() {
    let account = deploy(0, NO_CAP);
    arm(9, ratchet_w1g::sig_line_89());
    assert!(account.validate(array![]) == starknet::VALIDATED);
}

#[test]
fn bench_validate_base_std_ground_102() {
    let account = deploy(0, NO_CAP);
    arm(10, ratchet_w1g::sig_line_102());
    let _ = account;
}

#[test]
fn bench_validate_std_ground_102() {
    let account = deploy(0, NO_CAP);
    arm(10, ratchet_w1g::sig_line_102());
    assert!(account.validate(array![]) == starknet::VALIDATED);
}

// ---- Genuine signatures and flows ----------------------------------------------------------

#[test]
fn test_ground_accepts_and_moves_to_next_slot() {
    let account = capped();
    assert!(send(account, 0, ratchet_w1g::sig0()) == starknet::VALIDATED);
    let key = account.ratchet_key();
    assert!(key == RatchetKey { id: *ratchet_w1g::ids().at(1), root: *ratchet_w1g::roots().at(1) });
    assert!(send(account, 2, ratchet_w1g::sig1()) == starknet::VALIDATED);
    let key = account.ratchet_key();
    assert!(key == RatchetKey { id: *ratchet_w1g::ids().at(2), root: *ratchet_w1g::roots().at(2) });
}

#[test]
fn test_ground_accepts_re_sign_with_another_leaf() {
    assert!(send(capped(), 1, ratchet_w1g::sig_bump()) == starknet::VALIDATED);
}

#[test]
fn test_ground_accepts_exactly_the_cap() {
    assert!(send(capped(), 3, ratchet_w1g::sig_cap()) == starknet::VALIDATED);
}

#[test]
#[should_panic(expected: "too many chain steps")]
fn test_ground_rejects_one_below_the_cap() {
    // sig_cap needs exactly the cap's steps; an account capped one lower refuses it.
    send(deploy(0, ratchet_w1g::cap() - 1), 3, ratchet_w1g::sig_cap());
}

#[test]
#[should_panic(expected: "too many chain steps")]
fn test_ground_rejects_over_the_cap() {
    send(capped(), 4, ratchet_w1g::sig_over());
}

#[test]
fn test_ground_over_the_cap_is_a_valid_signature() {
    // The cap is the only reason sig_over is refused.
    assert!(send(deploy(0, NO_CAP), 4, ratchet_w1g::sig_over()) == starknet::VALIDATED);
}

#[test]
#[should_panic(expected: "invalid signature")]
fn test_ground_rejects_replay() {
    let account = deploy(0, NO_CAP);
    send(account, 0, ratchet_w1g::sig0());
    send(account, 0, ratchet_w1g::sig0());
}

#[test]
#[should_panic(expected: "invalid signature")]
fn test_ground_rejects_spent_slot_leaf() {
    let account = deploy(0, NO_CAP);
    send(account, 0, ratchet_w1g::sig0());
    send(account, 1, ratchet_w1g::sig_bump());
}

#[test]
#[should_panic(expected: "invalid signature")]
fn test_ground_rejects_changed_message() {
    start_cheat_transaction_hash_global(*ratchet_w1g::msgs().at(0) + 1);
    start_cheat_signature_global(ratchet_w1g::sig0().span());
    deploy(0, NO_CAP).validate(array![]);
}

#[test]
#[should_panic(expected: "invalid signature")]
fn test_ground_rejects_wrong_key() {
    send(deploy(1, NO_CAP), 0, ratchet_w1g::sig0());
}

#[test]
#[should_panic(expected: "invalid signature")]
fn test_ground_rejects_changed_g() {
    send(deploy(0, NO_CAP), 0, flip(ratchet_w1g::sig0(), G, 1));
}

#[test]
#[should_panic(expected: "invalid signature")]
fn test_ground_rejects_changed_next_key() {
    send(deploy(0, NO_CAP), 0, flip(ratchet_w1g::sig0(), 1, 1));
}

#[test]
#[should_panic(expected: "invalid signature")]
fn test_ground_rejects_changed_c() {
    send(deploy(0, NO_CAP), 0, flip(ratchet_w1g::sig0(), C, 1));
}

#[test]
#[should_panic(expected: "invalid signature")]
fn test_ground_rejects_changed_h0() {
    send(deploy(0, NO_CAP), 0, flip(ratchet_w1g::sig0(), H0, 1));
}

#[test]
#[should_panic(expected: "invalid signature")]
fn test_ground_rejects_changed_first_value() {
    send(deploy(0, NO_CAP), 0, flip(ratchet_w1g::sig0(), F0, 1));
}

#[test]
#[should_panic(expected: "invalid signature")]
fn test_ground_rejects_changed_top_byte_of_first_value() {
    // The top 16 bits of F[0] are the first bytes of y[1].
    send(
        deploy(0, NO_CAP),
        0,
        flip(ratchet_w1g::sig0(), F0, 0x100000000000000000000000000000000000000000000),
    );
}

#[test]
#[should_panic(expected: "invalid signature")]
fn test_ground_rejects_changed_middle_value() {
    send(deploy(0, NO_CAP), 0, flip(ratchet_w1g::sig0(), F0 + 100, 0x10000000000000000));
}

#[test]
#[should_panic(expected: "invalid signature")]
fn test_ground_rejects_changed_checksum_value() {
    send(deploy(0, NO_CAP), 0, flip(ratchet_w1g::sig0(), F0 + 195, 0x80));
}

#[test]
#[should_panic(expected: "invalid signature")]
fn test_ground_rejects_changed_last_value() {
    send(
        deploy(0, NO_CAP),
        0,
        flip(ratchet_w1g::sig0(), F0 + 199, 0x800000000000000000000000000000000000000000),
    );
}

#[test]
#[should_panic(expected: "invalid signature")]
fn test_ground_rejects_changed_path() {
    send(deploy(0, NO_CAP), 0, flip(ratchet_w1g::sig0(), PATH0 + 4, 1));
}

#[test]
#[should_panic(expected: "invalid signature")]
fn test_ground_rejects_other_leaf_index() {
    send(deploy(0, NO_CAP), 0, set(ratchet_w1g::sig0(), Q, 1));
}

#[test]
#[should_panic(expected: "leaf index out of range")]
fn test_ground_rejects_leaf_32() {
    send(deploy(0, NO_CAP), 0, set(ratchet_w1g::sig0(), Q, 32));
}

#[test]
#[should_panic(expected: "wrong LM-OTS typecode")]
fn test_ground_rejects_wrong_ots_typecode() {
    send(deploy(0, NO_CAP), 0, set(ratchet_w1g::sig0(), OTS, 0x0E));
}

#[test]
#[should_panic(expected: "wrong LMS typecode")]
fn test_ground_rejects_wrong_lms_typecode() {
    send(deploy(0, NO_CAP), 0, set(ratchet_w1g::sig0(), LMS, 0x15));
}

#[test]
#[should_panic(expected: "invalid signature length")]
fn test_ground_rejects_short_signature() {
    let sig = ratchet_w1g::sig0();
    let mut short = array![];
    for f in sig.span().slice(0, sig.len() - 1) {
        short.append(*f);
    }
    send(deploy(0, NO_CAP), 0, short);
}

#[test]
#[should_panic(expected: "invalid value encoding")]
fn test_ground_rejects_wide_g() {
    let g = *ratchet_w1g::sig0().at(G);
    send(deploy(0, NO_CAP), 0, set(ratchet_w1g::sig0(), G, g + 0x10000000000000000));
}

#[test]
#[should_panic(expected: "invalid value encoding")]
fn test_ground_rejects_wide_h0() {
    let h = *ratchet_w1g::sig0().at(H0);
    send(deploy(0, NO_CAP), 0, set(ratchet_w1g::sig0(), H0, h + 0x10000));
}

#[test]
#[should_panic(expected: "invalid value encoding")]
fn test_ground_rejects_wide_value() {
    let f = *ratchet_w1g::sig0().at(F0 + 7);
    send(
        deploy(0, NO_CAP),
        0,
        set(ratchet_w1g::sig0(), F0 + 7, f + 0x1000000000000000000000000000000000000000000000000),
    );
}

#[test]
#[should_panic(expected: "invalid value encoding")]
fn test_ground_rejects_wide_last_value() {
    let f = *ratchet_w1g::sig0().at(F0 + 199);
    send(
        deploy(0, NO_CAP),
        0,
        set(ratchet_w1g::sig0(), F0 + 199, f + 0x100000000000000000000000000000000000000000000),
    );
}
