//! Benchmark scenarios and correctness gate for the SLH-DSA-128s verifiers.
//!
//! Paired-test subtraction: `bench_verify_*` and `bench_baseline_*` build identical inputs;
//! only the former calls `verify`.
//!
//! Correctness: the SHA-256 backend accepts genuine NIST ACVP vectors and rejects the
//! ACVP negative vectors; both backends accept their fixture and reject a flipped bit in
//! the signature, a tampered message, the wrong public key and bad lengths.

use pqbench_interface::PqSignatureVerifier;
use pqbench_slh_dsa::fixtures::{blake, nist, sha2};
use pqbench_slh_dsa::hash::Sha2Backend;
use pqbench_slh_dsa::params::Fips128s;
use pqbench_slh_dsa::verify::verify_internal;
use pqbench_slh_dsa::{SlhDsaBlake2s128sVerifier, SlhDsaSha2128sVerifier};

#[test]
fn bench_baseline_slh_dsa_sha2_128s() {
    let pk = sha2::public_key();
    let sig = sha2::signature();
    assert!(pk.len() == 2 && sig.len() == 491);
}

#[test]
fn bench_verify_slh_dsa_sha2_128s() {
    let pk = sha2::public_key();
    let sig = sha2::signature();
    let valid = SlhDsaSha2128sVerifier::verify(sha2::msg(), pk.span(), sig.span());
    assert!(valid);
}

#[test]
fn bench_baseline_slh_dsa_blake2s_128s() {
    let pk = blake::public_key();
    let sig = blake::signature();
    assert!(pk.len() == 2 && sig.len() == 491);
}

#[test]
fn bench_verify_slh_dsa_blake2s_128s() {
    let pk = blake::public_key();
    let sig = blake::signature();
    let valid = SlhDsaBlake2s128sVerifier::verify(blake::msg(), pk.span(), sig.span());
    assert!(valid);
}

/// Copy of `src` with `src[index]` replaced by `value`.
fn with_felt_replaced(mut src: Span<felt252>, index: u32, value: felt252) -> Array<felt252> {
    let mut out: Array<felt252> = array![];
    let mut i: u32 = 0;
    while let Some(f) = src.pop_front() {
        if i == index {
            out.append(value);
        } else {
            out.append(*f);
        }
        i += 1;
    }
    out
}

/// Flips bit `bit` (0 = least significant) of felt `index`.
fn flip_bit(src: Span<felt252>, index: u32, bit: u32) -> Array<felt252> {
    let v: u256 = (*src.at(index)).into();
    let mut mask: u256 = 1;
    let mut i = 0;
    while i != bit {
        mask = mask * 2;
        i += 1;
    }
    let flipped = v ^ mask;
    with_felt_replaced(src, index, flipped.try_into().unwrap())
}

// ---------------------------------------------------------------------------------------------
// NIST ACVP vectors (SHA-256 backend, internal interface).
// ---------------------------------------------------------------------------------------------

#[test]
fn test_nist_acvp_tc427_valid_verifies() {
    let msg = nist::msg_valid();
    let pk = nist::public_key_valid();
    let sig = nist::signature_valid();
    assert!(verify_internal::<Fips128s, Sha2Backend>(msg.span(), pk.span(), sig.span()));
}

#[test]
fn test_nist_acvp_tc425_modified_sigfors_rejected() {
    let msg = nist::msg_sigfors();
    let pk = nist::public_key_sigfors();
    let sig = nist::signature_sigfors();
    assert!(!verify_internal::<Fips128s, Sha2Backend>(msg.span(), pk.span(), sig.span()));
}

#[test]
fn test_nist_acvp_tc421_modified_sight_rejected() {
    let msg = nist::msg_sight();
    let pk = nist::public_key_sight();
    let sig = nist::signature_sight();
    assert!(!verify_internal::<Fips128s, Sha2Backend>(msg.span(), pk.span(), sig.span()));
}

#[test]
fn test_nist_acvp_tc427_tampered_message_rejected() {
    let mut msg = nist::msg_valid();
    msg.append(0);
    let pk = nist::public_key_valid();
    let sig = nist::signature_valid();
    assert!(!verify_internal::<Fips128s, Sha2Backend>(msg.span(), pk.span(), sig.span()));
}

// ---------------------------------------------------------------------------------------------
// Tamper tests, both backends.
// ---------------------------------------------------------------------------------------------

#[test]
fn test_sha2_rejects_flipped_signature_bits() {
    let pk = sha2::public_key();
    let sig = sha2::signature();
    // R, a FORS secret value, a FORS auth node, a WOTS+ chain value (layer 0 and layer 6),
    // and the last XMSS auth node.
    assert!(
        !SlhDsaSha2128sVerifier::verify(sha2::msg(), pk.span(), flip_bit(sig.span(), 0, 5).span()),
    );
    assert!(
        !SlhDsaSha2128sVerifier::verify(sha2::msg(), pk.span(), flip_bit(sig.span(), 1, 0).span()),
    );
    assert!(
        !SlhDsaSha2128sVerifier::verify(
            sha2::msg(), pk.span(), flip_bit(sig.span(), 100, 127).span(),
        ),
    );
    assert!(
        !SlhDsaSha2128sVerifier::verify(
            sha2::msg(), pk.span(), flip_bit(sig.span(), 190, 64).span(),
        ),
    );
    assert!(
        !SlhDsaSha2128sVerifier::verify(
            sha2::msg(), pk.span(), flip_bit(sig.span(), 460, 31).span(),
        ),
    );
    assert!(
        !SlhDsaSha2128sVerifier::verify(
            sha2::msg(), pk.span(), flip_bit(sig.span(), 490, 1).span(),
        ),
    );
}

#[test]
fn test_sha2_rejects_tampered_message() {
    let pk = sha2::public_key();
    let sig = sha2::signature();
    assert!(!SlhDsaSha2128sVerifier::verify(sha2::msg() + 1, pk.span(), sig.span()));
    assert!(!SlhDsaSha2128sVerifier::verify('OTHER_MSG', pk.span(), sig.span()));
}

#[test]
fn test_sha2_rejects_wrong_public_key() {
    let sig = sha2::signature();
    // The BLAKE2s fixture's key, a flipped PK.root bit, a flipped PK.seed bit.
    assert!(!SlhDsaSha2128sVerifier::verify(sha2::msg(), blake::public_key().span(), sig.span()));
    let pk = sha2::public_key();
    assert!(
        !SlhDsaSha2128sVerifier::verify(sha2::msg(), flip_bit(pk.span(), 1, 0).span(), sig.span()),
    );
    assert!(
        !SlhDsaSha2128sVerifier::verify(sha2::msg(), flip_bit(pk.span(), 0, 77).span(), sig.span()),
    );
}

#[test]
fn test_sha2_rejects_bad_encoding_and_lengths() {
    let pk = sha2::public_key();
    let sig = sha2::signature();
    // A felt at 2^128 + original value (non-canonical encoding).
    let v = *sig.span().at(3);
    let big = with_felt_replaced(sig.span(), 3, v + 0x100000000000000000000000000000000);
    assert!(!SlhDsaSha2128sVerifier::verify(sha2::msg(), pk.span(), big.span()));
    assert!(!SlhDsaSha2128sVerifier::verify(sha2::msg(), pk.span(), sig.span().slice(0, 490)));
    assert!(!SlhDsaSha2128sVerifier::verify(sha2::msg(), pk.span().slice(0, 1), sig.span()));
    assert!(!SlhDsaSha2128sVerifier::verify(sha2::msg(), array![].span(), array![].span()));
}

#[test]
fn test_blake_rejects_flipped_signature_bits() {
    let pk = blake::public_key();
    let sig = blake::signature();
    assert!(
        !SlhDsaBlake2s128sVerifier::verify(
            blake::msg(), pk.span(), flip_bit(sig.span(), 0, 5).span(),
        ),
    );
    assert!(
        !SlhDsaBlake2s128sVerifier::verify(
            blake::msg(), pk.span(), flip_bit(sig.span(), 1, 0).span(),
        ),
    );
    assert!(
        !SlhDsaBlake2s128sVerifier::verify(
            blake::msg(), pk.span(), flip_bit(sig.span(), 100, 127).span(),
        ),
    );
    assert!(
        !SlhDsaBlake2s128sVerifier::verify(
            blake::msg(), pk.span(), flip_bit(sig.span(), 190, 64).span(),
        ),
    );
    assert!(
        !SlhDsaBlake2s128sVerifier::verify(
            blake::msg(), pk.span(), flip_bit(sig.span(), 460, 31).span(),
        ),
    );
    assert!(
        !SlhDsaBlake2s128sVerifier::verify(
            blake::msg(), pk.span(), flip_bit(sig.span(), 490, 1).span(),
        ),
    );
}

#[test]
fn test_blake_rejects_tampered_message() {
    let pk = blake::public_key();
    let sig = blake::signature();
    assert!(!SlhDsaBlake2s128sVerifier::verify(blake::msg() + 1, pk.span(), sig.span()));
    assert!(!SlhDsaBlake2s128sVerifier::verify('OTHER_MSG', pk.span(), sig.span()));
}

#[test]
fn test_blake_rejects_wrong_public_key() {
    let sig = blake::signature();
    assert!(
        !SlhDsaBlake2s128sVerifier::verify(blake::msg(), sha2::public_key().span(), sig.span()),
    );
    let pk = blake::public_key();
    assert!(
        !SlhDsaBlake2s128sVerifier::verify(
            blake::msg(), flip_bit(pk.span(), 1, 0).span(), sig.span(),
        ),
    );
    assert!(
        !SlhDsaBlake2s128sVerifier::verify(
            blake::msg(), flip_bit(pk.span(), 0, 77).span(), sig.span(),
        ),
    );
}

#[test]
fn test_backends_do_not_cross_verify() {
    // A valid SHA-256 signature is not a valid BLAKE2s signature and vice versa.
    assert!(
        !SlhDsaBlake2s128sVerifier::verify(
            sha2::msg(), sha2::public_key().span(), sha2::signature().span(),
        ),
    );
    assert!(
        !SlhDsaSha2128sVerifier::verify(
            blake::msg(), blake::public_key().span(), blake::signature().span(),
        ),
    );
}

/// A second BLAKE2s signature with more WOTS+ chain steps (same key): measures how verify
/// cost scales with the signature-dependent chain work.
#[test]
fn slope_verify_slh_dsa_blake2s_128s_hi() {
    let pk = blake::public_key();
    let sig = pqbench_slh_dsa::fixtures::blake_hi::signature();
    let valid = SlhDsaBlake2s128sVerifier::verify(
        pqbench_slh_dsa::fixtures::blake_hi::msg(), pk.span(), sig.span(),
    );
    assert!(valid);
}

#[test]
fn test_blake_rejects_bad_encoding_and_lengths() {
    let pk = blake::public_key();
    let sig = blake::signature();
    let v = *sig.span().at(3);
    let big = with_felt_replaced(sig.span(), 3, v + 0x100000000000000000000000000000000);
    assert!(!SlhDsaBlake2s128sVerifier::verify(blake::msg(), pk.span(), big.span()));
    let big_pk = with_felt_replaced(
        pk.span(), 1, *pk.span().at(1) + 0x100000000000000000000000000000000,
    );
    assert!(!SlhDsaBlake2s128sVerifier::verify(blake::msg(), big_pk.span(), sig.span()));
    assert!(!SlhDsaBlake2s128sVerifier::verify(blake::msg(), pk.span(), sig.span().slice(0, 490)));
    assert!(!SlhDsaBlake2s128sVerifier::verify(blake::msg(), pk.span().slice(0, 1), sig.span()));
    assert!(!SlhDsaBlake2s128sVerifier::verify(blake::msg(), array![].span(), array![].span()));
}
