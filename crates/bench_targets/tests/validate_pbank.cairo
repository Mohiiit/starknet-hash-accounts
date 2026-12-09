//! Poseidon key bank accounts: paired in-`validate` benchmarks and the rejection suite.
//! Measured and baseline tests build identical inputs and differ only by the measured
//! `validate` call.

use openzeppelin_testing::declare_and_deploy;
use pqbench_poseidon_wots::fixtures::{pb3, pb4, pb4_forgery};
use pqbench_targets::pbank::{IPBankAccountDispatcher, IPBankAccountDispatcherTrait};
use snforge_std::{
    start_cheat_nonce_global, start_cheat_signature_global, start_cheat_transaction_hash_global,
};

fn deploy(name: ByteArray, seed: felt252, top_root: felt252) -> IPBankAccountDispatcher {
    IPBankAccountDispatcher { contract_address: declare_and_deploy(name, array![seed, top_root]) }
}

fn pb4_nonce() -> IPBankAccountDispatcher {
    deploy("PBank4NonceAccount", pb4::SEED, pb4::TOP_ROOT)
}

fn pb4_index() -> IPBankAccountDispatcher {
    deploy("PBank4IndexAccount", pb4::SEED, pb4::TOP_ROOT)
}

fn pb3_nonce() -> IPBankAccountDispatcher {
    deploy("PBank3NonceAccount", pb3::SEED, pb3::TOP_ROOT)
}

fn cheat(nonce: u64, tx_hash: felt252, sig: @Array<felt252>) {
    start_cheat_nonce_global(nonce.into());
    start_cheat_transaction_hash_global(tx_hash);
    start_cheat_signature_global(sig.span());
}

fn send(account: IPBankAccountDispatcher, nonce: u64, tx_hash: felt252, sig: Array<felt252>) {
    cheat(nonce, tx_hash, @sig);
    assert!(account.validate(array![]) == starknet::VALIDATED);
}

/// The indexed form of a nonce-tied signature: the leaf `q` inserted before the normal part.
fn indexed(sig: Array<felt252>, q: u32, top_len: u32) -> Array<felt252> {
    let mut out = array![];
    let mut i = 0;
    for v in sig.span() {
        if i == top_len {
            out.append(q.into());
        }
        out.append(*v);
        i += 1;
    }
    out
}

const PB4_TOP_LEN: u32 = 2 + 32 + 10;

// ---------------------------------------------------------------- PB4, nonce-tied: benches

#[test]
fn bench_validate_base_pbank4_switch() {
    let account = pb4_nonce();
    cheat(pb4::SWITCH0_NONCE, pb4::SWITCH0_MSG, @pb4::switch0());
    let _ = account;
}

#[test]
fn bench_validate_pbank4_switch() {
    let account = pb4_nonce();
    cheat(pb4::SWITCH0_NONCE, pb4::SWITCH0_MSG, @pb4::switch0());
    assert!(account.validate(array![]) == starknet::VALIDATED);
}

#[test]
fn bench_validate_base_pbank4_normal() {
    let account = pb4_nonce();
    send(account, pb4::SWITCH0_NONCE, pb4::SWITCH0_MSG, pb4::switch0());
    cheat(pb4::NORMAL1_NONCE, pb4::NORMAL1_MSG, @pb4::normal1());
}

#[test]
fn bench_validate_pbank4_normal() {
    let account = pb4_nonce();
    send(account, pb4::SWITCH0_NONCE, pb4::SWITCH0_MSG, pb4::switch0());
    cheat(pb4::NORMAL1_NONCE, pb4::NORMAL1_MSG, @pb4::normal1());
    assert!(account.validate(array![]) == starknet::VALIDATED);
}

#[test]
fn bench_validate_base_pbank4_normal2() {
    let account = pb4_nonce();
    send(account, pb4::SWITCH0_NONCE, pb4::SWITCH0_MSG, pb4::switch0());
    cheat(pb4::LAST_NONCE, pb4::LAST_MSG, @pb4::last());
}

#[test]
fn bench_validate_pbank4_normal2() {
    let account = pb4_nonce();
    send(account, pb4::SWITCH0_NONCE, pb4::SWITCH0_MSG, pb4::switch0());
    cheat(pb4::LAST_NONCE, pb4::LAST_MSG, @pb4::last());
    assert!(account.validate(array![]) == starknet::VALIDATED);
}

// ---------------------------------------------------------------- PB4, nonce-tied: flow

#[test]
fn test_pbank4_flow() {
    let account = pb4_nonce();
    assert!(account.bank_root(0) == 0);
    send(account, pb4::SWITCH0_NONCE, pb4::SWITCH0_MSG, pb4::switch0());
    assert!(account.bank_root(0) == pb4::BANK0_ROOT);
    send(account, pb4::NORMAL1_NONCE, pb4::NORMAL1_MSG, pb4::normal1());
    // A fee bump at nonce 2: either spare key is accepted (the protocol lands only one).
    send(account, pb4::BUMP2A_NONCE, pb4::BUMP2A_MSG, pb4::bump2a());
    send(account, pb4::BUMP2B_NONCE, pb4::BUMP2B_MSG, pb4::bump2b());
    send(account, pb4::LAST_NONCE, pb4::LAST_MSG, pb4::last());
    send(account, pb4::SWITCH1_NONCE, pb4::SWITCH1_MSG, pb4::switch1());
    assert!(account.bank_root(1) == pb4::BANK1_ROOT);
    send(account, pb4::NORMAL_B1_NONCE, pb4::NORMAL_B1_MSG, pb4::normal_b1());
    assert!(account.bank_root(1) == pb4::BANK1_ROOT);
}

#[test]
fn test_pbank4_normal_writes_nothing() {
    let account = pb4_nonce();
    send(account, pb4::SWITCH0_NONCE, pb4::SWITCH0_MSG, pb4::switch0());
    send(account, pb4::NORMAL1_NONCE, pb4::NORMAL1_MSG, pb4::normal1());
    assert!(account.bank_root(0) == pb4::BANK0_ROOT && account.bank_root(1) == 0);
    assert!(account.next_index() == 0);
}

// ---------------------------------------------------------------- PB4, nonce-tied: rejections

#[test]
#[should_panic(expected: "bank not installed")]
fn test_pbank4_rejects_normal_before_switch() {
    let account = pb4_nonce();
    send(account, pb4::NORMAL1_NONCE, pb4::NORMAL1_MSG, pb4::normal1());
}

#[test]
#[should_panic(expected: 'invalid signature')]
fn test_pbank4_rejects_wrong_message() {
    let account = pb4_nonce();
    send(account, pb4::SWITCH0_NONCE, pb4::SWITCH0_MSG, pb4::switch0());
    send(account, pb4::NORMAL1_NONCE, pb4::NORMAL1_MSG + 1, pb4::normal1());
}

#[test]
#[should_panic]
fn test_pbank4_rejects_other_nonce() {
    // The signature for nonce 1 checked at nonce 4 points at another leaf.
    let account = pb4_nonce();
    send(account, pb4::SWITCH0_NONCE, pb4::SWITCH0_MSG, pb4::switch0());
    send(account, 4, pb4::NORMAL1_MSG, pb4::normal1());
}

#[test]
#[should_panic]
fn test_pbank4_rejects_changed_spare_index() {
    // C + 1 names the next spare key of the same nonce, so the digest and leaf both change.
    let account = pb4_nonce();
    send(account, pb4::SWITCH0_NONCE, pb4::SWITCH0_MSG, pb4::switch0());
    let mut sig = pb4::normal1();
    let mut out = array![*sig.at(0) + 1];
    for v in sig.span().slice(1, sig.len() - 1) {
        out.append(*v);
    }
    send(account, pb4::NORMAL1_NONCE, pb4::NORMAL1_MSG, out);
}

#[test]
#[should_panic(expected: "invalid signature")]
fn test_pbank4_rejects_flipped_chain_value() {
    let account = pb4_nonce();
    send(account, pb4::SWITCH0_NONCE, pb4::SWITCH0_MSG, pb4::switch0());
    let sig = pb4::normal1();
    let mut out = array![];
    let mut i = 0;
    for v in sig.span() {
        out.append(if i == 7 {
            *v + 1
        } else {
            *v
        });
        i += 1;
    }
    send(account, pb4::NORMAL1_NONCE, pb4::NORMAL1_MSG, out);
}

#[test]
#[should_panic(expected: "invalid signature")]
fn test_pbank4_rejects_flipped_path_node() {
    let account = pb4_nonce();
    send(account, pb4::SWITCH0_NONCE, pb4::SWITCH0_MSG, pb4::switch0());
    let sig = pb4::normal1();
    let mut out = array![];
    let mut i = 0;
    for v in sig.span() {
        out.append(if i == 40 {
            *v + 1
        } else {
            *v
        });
        i += 1;
    }
    send(account, pb4::NORMAL1_NONCE, pb4::NORMAL1_MSG, out);
}

#[test]
#[should_panic(expected: "invalid signature length")]
fn test_pbank4_rejects_short_signature() {
    let account = pb4_nonce();
    send(account, pb4::SWITCH0_NONCE, pb4::SWITCH0_MSG, pb4::switch0());
    let sig = pb4::normal1();
    send(account, pb4::NORMAL1_NONCE, pb4::NORMAL1_MSG, sig.span().slice(0, 42).into());
}

#[test]
#[should_panic(expected: "bank already installed")]
fn test_pbank4_rejects_reinstalling_bank() {
    let account = pb4_nonce();
    send(account, pb4::SWITCH0_NONCE, pb4::SWITCH0_MSG, pb4::switch0());
    send(account, pb4::SWITCH0_NONCE, pb4::SWITCH0_MSG, pb4::switch0());
}

#[test]
#[should_panic(expected: "bank not installed")]
fn test_pbank4_rejects_bank1_normal_before_switch1() {
    let account = pb4_nonce();
    send(account, pb4::SWITCH0_NONCE, pb4::SWITCH0_MSG, pb4::switch0());
    send(account, pb4::NORMAL_B1_NONCE, pb4::NORMAL_B1_MSG, pb4::normal_b1());
}

#[test]
#[should_panic(expected: 'invalid bank signature')]
fn test_pbank4_rejects_switch_with_wrong_bank_root() {
    let account = pb4_nonce();
    let sig = pb4::switch0();
    let mut out = array![*sig.at(0) + 1];
    for v in sig.span().slice(1, sig.len() - 1) {
        out.append(*v);
    }
    send(account, pb4::SWITCH0_NONCE, pb4::SWITCH0_MSG, out);
}

#[test]
#[should_panic(expected: 'invalid bank signature')]
fn test_pbank4_rejects_switch_top_for_other_bank() {
    // switch1's top part signs bank 1; at nonce 0 the account checks it as bank 0.
    let account = pb4_nonce();
    send(account, pb4::SWITCH0_NONCE, pb4::SWITCH0_MSG, pb4::switch1());
}

#[test]
#[should_panic(expected: 'invalid bank signature')]
fn test_pbank4_rejects_bank_past_top_tree() {
    // Nonce 1024 * 256 is bank 1024: the top tree has only 1,024 leaves.
    let account = pb4_nonce();
    send(account, 1024 * 256, pb4::SWITCH1_MSG, pb4::switch1());
}

#[test]
fn test_pbank4_reuse_pair_both_verify() {
    // Two messages signed with ONE key at nonce 3 (a device bug). Each verifies on its own:
    // the account cannot tell, and the nonce lane does not prevent it. See the forgery test.
    let account = pb4_nonce();
    send(account, pb4::SWITCH0_NONCE, pb4::SWITCH0_MSG, pb4::switch0());
    send(account, pb4::REUSE_A_NONCE, pb4::REUSE_A_MSG, pb4::reuse_a());
    send(account, pb4::REUSE_B_NONCE, pb4::REUSE_B_MSG, pb4::reuse_b());
}

#[test]
fn test_pbank4_forgery_from_reused_key() {
    // The device signed several messages with one key at nonce 3 (it lost its per-nonce
    // counter). From those signatures alone, scripts/forge_pbank.py built a signature for
    // the attacker's own payment at the same nonce. The account accepts it.
    let account = pb4_nonce();
    send(account, pb4::SWITCH0_NONCE, pb4::SWITCH0_MSG, pb4::switch0());
    send(account, pb4_forgery::NONCE, pb4_forgery::EVIL_MSG, pb4_forgery::forged());
}

// ---------------------------------------------------------------- PB4, indexed: benches + flow

#[test]
fn bench_validate_base_pbank4_index_normal() {
    let account = pb4_index();
    send(account, 0, pb4::SWITCH0_MSG, indexed(pb4::switch0(), 0, PB4_TOP_LEN));
    cheat(1, pb4::NORMAL1_MSG, @indexed(pb4::normal1(), 4, 0));
}

#[test]
fn bench_validate_pbank4_index_normal() {
    let account = pb4_index();
    send(account, 0, pb4::SWITCH0_MSG, indexed(pb4::switch0(), 0, PB4_TOP_LEN));
    cheat(1, pb4::NORMAL1_MSG, @indexed(pb4::normal1(), 4, 0));
    assert!(account.validate(array![]) == starknet::VALIDATED);
}

#[test]
fn test_pbank4_index_flow() {
    let account = pb4_index();
    send(account, 0, pb4::SWITCH0_MSG, indexed(pb4::switch0(), 0, PB4_TOP_LEN));
    assert!(account.next_index() == 1);
    send(account, 1, pb4::NORMAL1_MSG, indexed(pb4::normal1(), 4, 0));
    assert!(account.next_index() == 5);
    send(account, 2, pb4::LAST_MSG, indexed(pb4::last(), 1023, 0));
    assert!(account.next_index() == 1024);
    send(account, 3, pb4::SWITCH1_MSG, indexed(pb4::switch1(), 0, PB4_TOP_LEN));
    assert!(account.bank_root(1) == pb4::BANK1_ROOT);
    assert!(account.next_index() == 1025);
}

#[test]
#[should_panic(expected: "leaf index already used")]
fn test_pbank4_index_rejects_used_leaf() {
    let account = pb4_index();
    send(account, 0, pb4::SWITCH0_MSG, indexed(pb4::switch0(), 0, PB4_TOP_LEN));
    send(account, 1, pb4::NORMAL1_MSG, indexed(pb4::normal1(), 4, 0));
    send(account, 2, pb4::NORMAL1_MSG, indexed(pb4::normal1(), 4, 0));
}

// ---------------------------------------------------------------- PB3, nonce-tied

#[test]
fn bench_validate_base_pbank3_normal() {
    let account = pb3_nonce();
    send(account, pb3::SWITCH0_NONCE, pb3::SWITCH0_MSG, pb3::switch0());
    cheat(pb3::NORMAL1_NONCE, pb3::NORMAL1_MSG, @pb3::normal1());
}

#[test]
fn bench_validate_pbank3_normal() {
    let account = pb3_nonce();
    send(account, pb3::SWITCH0_NONCE, pb3::SWITCH0_MSG, pb3::switch0());
    cheat(pb3::NORMAL1_NONCE, pb3::NORMAL1_MSG, @pb3::normal1());
    assert!(account.validate(array![]) == starknet::VALIDATED);
}

#[test]
fn bench_validate_base_pbank3_switch() {
    let account = pb3_nonce();
    cheat(pb3::SWITCH0_NONCE, pb3::SWITCH0_MSG, @pb3::switch0());
    let _ = account;
}

#[test]
fn bench_validate_pbank3_switch() {
    let account = pb3_nonce();
    cheat(pb3::SWITCH0_NONCE, pb3::SWITCH0_MSG, @pb3::switch0());
    assert!(account.validate(array![]) == starknet::VALIDATED);
}

#[test]
fn test_pbank3_flow() {
    let account = pb3_nonce();
    send(account, pb3::SWITCH0_NONCE, pb3::SWITCH0_MSG, pb3::switch0());
    send(account, pb3::NORMAL1_NONCE, pb3::NORMAL1_MSG, pb3::normal1());
    send(account, pb3::BUMP2A_NONCE, pb3::BUMP2A_MSG, pb3::bump2a());
    send(account, pb3::BUMP2B_NONCE, pb3::BUMP2B_MSG, pb3::bump2b());
    send(account, pb3::LAST_NONCE, pb3::LAST_MSG, pb3::last());
    send(account, pb3::SWITCH1_NONCE, pb3::SWITCH1_MSG, pb3::switch1());
    send(account, pb3::NORMAL_B1_NONCE, pb3::NORMAL_B1_MSG, pb3::normal_b1());
    assert!(account.bank_root(1) == pb3::BANK1_ROOT);
}

#[test]
#[should_panic(expected: 'invalid signature')]
fn test_pbank3_rejects_wrong_message() {
    let account = pb3_nonce();
    send(account, pb3::SWITCH0_NONCE, pb3::SWITCH0_MSG, pb3::switch0());
    send(account, pb3::NORMAL1_NONCE, pb3::NORMAL1_MSG + 1, pb3::normal1());
}
