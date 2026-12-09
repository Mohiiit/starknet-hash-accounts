//! Bare verification of one Poseidon key bank payment signature (bank 0, leaf 4), through
//! the stateless `PqSignatureVerifier` surface. The accounts are benchmarked in
//! `pqbench_targets` (tests/validate_pbank.cairo).

use pqbench_interface::PqSignatureVerifier;
use pqbench_poseidon_wots::PoseidonWotsVerifier;
use pqbench_poseidon_wots::fixtures::pb4;

fn inputs() -> (Array<felt252>, Array<felt252>) {
    let mut sig = array![4];
    for v in pb4::normal1().span() {
        sig.append(*v);
    }
    (array![pb4::SEED, pb4::BANK0_ROOT], sig)
}

#[test]
fn bench_baseline_poseidon_wots() {
    let (pk, sig) = inputs();
    assert!(pk.len() == 2 && sig.len() == 44);
}

#[test]
fn bench_verify_poseidon_wots() {
    let (pk, sig) = inputs();
    assert!(PoseidonWotsVerifier::verify(pb4::NORMAL1_MSG, pk.span(), sig.span()));
}

#[test]
fn test_verify_rejects_wrong_message() {
    let (pk, sig) = inputs();
    assert!(!PoseidonWotsVerifier::verify(pb4::NORMAL1_MSG + 1, pk.span(), sig.span()));
}
