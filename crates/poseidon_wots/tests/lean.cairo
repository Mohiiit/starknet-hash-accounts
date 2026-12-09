//! Lean BLAKE2s key bank: the reference signer's signatures verify, tampering fails, and the
//! paired bare-verify benchmark.

use pqbench_poseidon_wots::fixtures::lb4;
use pqbench_poseidon_wots::lean::{decode, encode, pay_root, spare_index, top_bank_root};

fn check(msg: felt252, sig: Array<felt252>, root: felt252, b: u32, r: u32) -> bool {
    let s = decode(lb4::SEED).unwrap();
    let mut sp = sig.span();
    let c = *sp.pop_front().unwrap();
    let q = r * 4 + spare_index(c).unwrap();
    match pay_root(@s, decode(root).unwrap(), b, q, msg, c, ref sp) {
        Some(v) => encode(v) == root,
        None => false,
    }
}

#[test]
fn bench_baseline_lean_bank() {
    let sig = lb4::normal1();
    let s = decode(lb4::SEED).unwrap();
    assert!(sig.len() == 43 && encode(s) == lb4::SEED);
}

#[test]
fn bench_verify_lean_bank() {
    assert!(check(lb4::NORMAL1_MSG, lb4::normal1(), lb4::BANK0_ROOT, 0, 1));
}

#[test]
fn test_lean_bank_cases() {
    assert!(check(lb4::BUMP2A_MSG, lb4::bump2a(), lb4::BANK0_ROOT, 0, 2));
    assert!(check(lb4::BUMP2B_MSG, lb4::bump2b(), lb4::BANK0_ROOT, 0, 2));
    assert!(check(lb4::LAST_MSG, lb4::last(), lb4::BANK0_ROOT, 0, 255));
    assert!(check(lb4::NORMAL_B1_MSG, lb4::normal_b1(), lb4::BANK1_ROOT, 1, 1));
}

#[test]
fn test_lean_bank_rejects_tampering() {
    assert!(!check(lb4::NORMAL1_MSG + 1, lb4::normal1(), lb4::BANK0_ROOT, 0, 1));
    assert!(!check(lb4::NORMAL1_MSG, lb4::normal1(), lb4::BANK0_ROOT, 0, 2));
    let sig = lb4::normal1();
    let mut bad = array![];
    let mut i = 0;
    for v in sig.span() {
        bad.append(if i == 9 {
            *v + 1
        } else {
            *v
        });
        i += 1;
    }
    assert!(!check(lb4::NORMAL1_MSG, bad, lb4::BANK0_ROOT, 0, 1));
}

#[test]
fn test_lean_bank_top_signs_bank_roots() {
    let s = decode(lb4::SEED).unwrap();
    let top = decode(lb4::TOP_ROOT).unwrap();
    let sig = lb4::switch0();
    let mut sp = sig.span();
    assert!(top_bank_root(@s, top, 0, ref sp) == Some(lb4::BANK0_ROOT));
    let sig1 = lb4::switch1();
    let mut sp1 = sig1.span();
    assert!(top_bank_root(@s, top, 1, ref sp1) == Some(lb4::BANK1_ROOT));
    let mut sp2 = lb4::switch1().span();
    assert!(top_bank_root(@s, top, 0, ref sp2).is_none());
}
