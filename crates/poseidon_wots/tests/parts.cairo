use core::poseidon::{hades_permutation, poseidon_hash_span};
use pqbench_poseidon_wots::bank::{TAG_PAY, TAG_Q, climb, digits, leaf_from_sig, seed_shift};
use pqbench_poseidon_wots::fixtures::pb4;
use pqbench_poseidon_wots::params::Pb4;

fn digest() -> felt252 {
    let m = poseidon_hash_span(
        array![TAG_PAY, pb4::SEED, pb4::BANK0_ROOT, 0, 4, pb4::NORMAL1_MSG].span(),
    );
    let sig = pb4::normal1();
    let (q, _, _) = hades_permutation(m, *sig.at(0), TAG_Q);
    q
}

#[test]
fn part_base() {
    let sig = pb4::normal1();
    let d = digest();
    assert!(sig.len() == 43 && d != 0);
}

#[test]
fn part_digits() {
    let sig = pb4::normal1();
    let d = digest();
    let ds = digits::<Pb4>(d).unwrap();
    assert!(sig.len() == 43 && ds.len() == 32);
}

#[test]
fn part_leaf() {
    let sig = pb4::normal1();
    let d = digest();
    let mut ys = sig.span().slice(1, 32);
    let leaf = leaf_from_sig::<Pb4>(seed_shift(pb4::SEED), 0, 0, 4, d, ref ys).unwrap();
    assert!(leaf != 0);
}

#[test]
fn part_leaf_and_climb() {
    let sig = pb4::normal1();
    let d = digest();
    let mut ys = sig.span().slice(1, 42);
    let sh = seed_shift(pb4::SEED);
    let leaf = leaf_from_sig::<Pb4>(sh, 0, 0, 4, d, ref ys).unwrap();
    let root = climb(sh, 0, 0, 4, leaf, 10, ref ys);
    assert!(root == pb4::BANK0_ROOT);
}
