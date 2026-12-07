//! Benchmark scenarios and correctness gate for the Poseidon backend, the FIPS 205 128f
//! parameter set and the NIST SP 800-230 category 1 parameter set (SLH-DSA-*-128-24).
//!
//! Paired-test subtraction: `bench_verify_*` and `bench_baseline_*` build identical inputs;
//! only the former calls `verify`.
//!
//! Correctness: each combination accepts its fixture, and fails with "invalid signature"
//! for a flipped bit in every signature region, a tampered message and a wrong public key.
//! The 128-24 BLAKE2s and Poseidon fixtures come from a structural test signer (real
//! secrets and chains, random unopened subtrees); the 128-24 SHA-256 path is also checked
//! against NIST ACVP vectors and an independent full-tree signature.
//! The Poseidon permutation and sponge used here are pinned by known-answer values that
//! the Python reference reproduces.

use core::poseidon::{hades_permutation, poseidon_hash_span};
use pqbench_interface::PqSignatureVerifier;
use pqbench_slh_dsa::fixtures::{
    blake, blake_128_24, blake_128_24_hi, blake_128f, ext_sha2_128_24, nist_128_24, nist_128f,
    poseidon_128_24, poseidon_128_24_hi, poseidon_128s, sha2, sha2_128_24,
};
use pqbench_slh_dsa::hash::Sha2Backend;
use pqbench_slh_dsa::params::{Fips128f, Sp800230Cat1, within_signature_budget};
use pqbench_slh_dsa::verify::verify_internal;
use pqbench_slh_dsa::{
    SlhDsaBlake2s128_24Verifier, SlhDsaBlake2s128fVerifier, SlhDsaPoseidon128_24Verifier,
    SlhDsaPoseidon128sVerifier, SlhDsaSha2128_24Verifier,
};

/// Verifies with `V` and panics with "invalid signature" on failure, as an account does.
fn check<impl V: PqSignatureVerifier>(msg: felt252, pk: Span<felt252>, sig: Span<felt252>) {
    assert!(V::verify(msg, pk, sig), "invalid signature");
}

/// Copy of `src` with bit `bit` (0 = least significant) of felt `index` flipped.
fn flip_bit(src: Span<felt252>, index: u32, bit: u32) -> Array<felt252> {
    let v: u256 = (*src.at(index)).into();
    let mut mask: u256 = 1;
    let mut i = 0;
    while i != bit {
        mask = mask * 2;
        i += 1;
    }
    let flipped: felt252 = (v ^ mask).try_into().unwrap();
    let mut out: Array<felt252> = array![];
    let mut j: u32 = 0;
    for f in src {
        out.append(if j == index {
            flipped
        } else {
            *f
        });
        j += 1;
    }
    out
}

#[test]
fn test_poseidon_kat() {
    // Values computed by work/poseidon_ref.py; the first is a published vector.
    let (a, b, c) = hades_permutation(9, 0xb, 2);
    assert!(a == 0x510f3a3faf4084e3b1e95fd44c30746271b48723f7ea9c8be6a9b6b5408e7e6);
    assert!(b == 0x4f511749bd4101266904288021211333fb0a514cb15381af087462fa46e6bd9);
    assert!(c == 0x186f6dd1a6e79cb1b66d505574c349272cd35c07c223351a0990410798bb9d8);
    let (a, b, c) = hades_permutation(1, 2, 3);
    assert!(a == 0xfa8c9b6742b6176139365833d001e30e932a9bf7456d009b1b174f36d558c5);
    assert!(b == 0x4f04deca4cb7f9f2bd16b1d25b817ca2d16fba2151e4252a2e2111cde08bfe6);
    assert!(c == 0x58dde0a2a785b395ee2dc7b60b79e9472ab826e9bb5383a8018b59772964892);
    assert!(
        poseidon_hash_span(
            [1, 2, 3].span(),
        ) == 0x2f0d8840bcf3bc629598d8a6cc80cb7c0d9e52d93dab244bbf9cd0dca0ad082,
    );
    assert!(
        poseidon_hash_span(
            [].span(),
        ) == 0x2272be0f580fd156823304800919530eaa97430e972d7213ee13f4fbf7a5dbc,
    );
    let (a, _, _) = hades_permutation(
        -1, 0x400000000000000000000000000000000000000000000000000000000000000, 7,
    );
    assert!(a == 0x7e2a02fab0c87230da5f31f7d93bb3d1eadc9ae1836f956aa00a1d5b4a0ce6a);
}

// ---------------------------------------------------------------------------------------------
// poseidon_128s
// ---------------------------------------------------------------------------------------------

#[test]
fn bench_baseline_slh_dsa_poseidon_128s() {
    let pk = poseidon_128s::public_key();
    let sig = poseidon_128s::signature();
    assert!(pk.len() == 2 && sig.len() == 491);
}

#[test]
fn bench_verify_slh_dsa_poseidon_128s() {
    let pk = poseidon_128s::public_key();
    let sig = poseidon_128s::signature();
    let valid = SlhDsaPoseidon128sVerifier::verify(poseidon_128s::msg(), pk.span(), sig.span());
    assert!(valid);
}

#[test]
#[should_panic(expected: "invalid signature")]
fn test_poseidon_128s_rejects_flipped_r() {
    let sig = flip_bit(poseidon_128s::signature().span(), 0, 0);
    check::<
        SlhDsaPoseidon128sVerifier,
    >(poseidon_128s::msg(), poseidon_128s::public_key().span(), sig.span());
}

#[test]
#[should_panic(expected: "invalid signature")]
fn test_poseidon_128s_rejects_flipped_fors_secret() {
    let sig = flip_bit(poseidon_128s::signature().span(), 1, 3);
    check::<
        SlhDsaPoseidon128sVerifier,
    >(poseidon_128s::msg(), poseidon_128s::public_key().span(), sig.span());
}

#[test]
#[should_panic(expected: "invalid signature")]
fn test_poseidon_128s_rejects_flipped_fors_auth() {
    let sig = flip_bit(poseidon_128s::signature().span(), 100, 200);
    check::<
        SlhDsaPoseidon128sVerifier,
    >(poseidon_128s::msg(), poseidon_128s::public_key().span(), sig.span());
}

#[test]
#[should_panic(expected: "invalid signature")]
fn test_poseidon_128s_rejects_flipped_wots_layer0() {
    let sig = flip_bit(poseidon_128s::signature().span(), 190, 64);
    check::<
        SlhDsaPoseidon128sVerifier,
    >(poseidon_128s::msg(), poseidon_128s::public_key().span(), sig.span());
}

#[test]
#[should_panic(expected: "invalid signature")]
fn test_poseidon_128s_rejects_flipped_xmss_auth_layer0() {
    let sig = flip_bit(poseidon_128s::signature().span(), 220, 9);
    check::<
        SlhDsaPoseidon128sVerifier,
    >(poseidon_128s::msg(), poseidon_128s::public_key().span(), sig.span());
}

#[test]
#[should_panic(expected: "invalid signature")]
fn test_poseidon_128s_rejects_flipped_wots_layer6() {
    let sig = flip_bit(poseidon_128s::signature().span(), 460, 31);
    check::<
        SlhDsaPoseidon128sVerifier,
    >(poseidon_128s::msg(), poseidon_128s::public_key().span(), sig.span());
}

#[test]
#[should_panic(expected: "invalid signature")]
fn test_poseidon_128s_rejects_flipped_xmss_auth_layer6() {
    let sig = flip_bit(poseidon_128s::signature().span(), 490, 250);
    check::<
        SlhDsaPoseidon128sVerifier,
    >(poseidon_128s::msg(), poseidon_128s::public_key().span(), sig.span());
}

#[test]
#[should_panic(expected: "invalid signature")]
fn test_poseidon_128s_rejects_tampered_message() {
    check::<
        SlhDsaPoseidon128sVerifier,
    >(
        poseidon_128s::msg() + 1,
        poseidon_128s::public_key().span(),
        poseidon_128s::signature().span(),
    );
}

#[test]
#[should_panic(expected: "invalid signature")]
fn test_poseidon_128s_rejects_flipped_pk_root() {
    let pk = flip_bit(poseidon_128s::public_key().span(), 1, 0);
    check::<
        SlhDsaPoseidon128sVerifier,
    >(poseidon_128s::msg(), pk.span(), poseidon_128s::signature().span());
}

#[test]
#[should_panic(expected: "invalid signature")]
fn test_poseidon_128s_rejects_flipped_pk_seed() {
    let pk = flip_bit(poseidon_128s::public_key().span(), 0, 77);
    check::<
        SlhDsaPoseidon128sVerifier,
    >(poseidon_128s::msg(), pk.span(), poseidon_128s::signature().span());
}

#[test]
#[should_panic(expected: "invalid signature")]
fn test_poseidon_128s_rejects_other_key() {
    check::<
        SlhDsaPoseidon128sVerifier,
    >(poseidon_128s::msg(), blake::public_key().span(), poseidon_128s::signature().span());
}

#[test]
#[should_panic(expected: "invalid signature")]
fn test_poseidon_128s_rejects_short_signature() {
    check::<
        SlhDsaPoseidon128sVerifier,
    >(
        poseidon_128s::msg(),
        poseidon_128s::public_key().span(),
        poseidon_128s::signature().span().slice(0, 490),
    );
}

// ---------------------------------------------------------------------------------------------
// sha2_128_24
// ---------------------------------------------------------------------------------------------

#[test]
fn bench_baseline_slh_dsa_sha2_128_24() {
    let pk = sha2_128_24::public_key();
    let sig = sha2_128_24::signature();
    assert!(pk.len() == 2 && sig.len() == 241);
}

#[test]
fn bench_verify_slh_dsa_sha2_128_24() {
    let pk = sha2_128_24::public_key();
    let sig = sha2_128_24::signature();
    let valid = SlhDsaSha2128_24Verifier::verify(sha2_128_24::msg(), pk.span(), sig.span());
    assert!(valid);
}

#[test]
#[should_panic(expected: "invalid signature")]
fn test_sha2_128_24_rejects_flipped_r() {
    let sig = flip_bit(sha2_128_24::signature().span(), 0, 0);
    check::<
        SlhDsaSha2128_24Verifier,
    >(sha2_128_24::msg(), sha2_128_24::public_key().span(), sig.span());
}

#[test]
#[should_panic(expected: "invalid signature")]
fn test_sha2_128_24_rejects_flipped_fors_secret() {
    let sig = flip_bit(sha2_128_24::signature().span(), 1, 3);
    check::<
        SlhDsaSha2128_24Verifier,
    >(sha2_128_24::msg(), sha2_128_24::public_key().span(), sig.span());
}

#[test]
#[should_panic(expected: "invalid signature")]
fn test_sha2_128_24_rejects_flipped_fors_auth() {
    let sig = flip_bit(sha2_128_24::signature().span(), 140, 127);
    check::<
        SlhDsaSha2128_24Verifier,
    >(sha2_128_24::msg(), sha2_128_24::public_key().span(), sig.span());
}

#[test]
#[should_panic(expected: "invalid signature")]
fn test_sha2_128_24_rejects_flipped_wots() {
    let sig = flip_bit(sha2_128_24::signature().span(), 160, 64);
    check::<
        SlhDsaSha2128_24Verifier,
    >(sha2_128_24::msg(), sha2_128_24::public_key().span(), sig.span());
}

#[test]
#[should_panic(expected: "invalid signature")]
fn test_sha2_128_24_rejects_flipped_xmss_auth() {
    let sig = flip_bit(sha2_128_24::signature().span(), 240, 9);
    check::<
        SlhDsaSha2128_24Verifier,
    >(sha2_128_24::msg(), sha2_128_24::public_key().span(), sig.span());
}

#[test]
#[should_panic(expected: "invalid signature")]
fn test_sha2_128_24_rejects_tampered_message() {
    check::<
        SlhDsaSha2128_24Verifier,
    >(sha2_128_24::msg() + 1, sha2_128_24::public_key().span(), sha2_128_24::signature().span());
}

#[test]
#[should_panic(expected: "invalid signature")]
fn test_sha2_128_24_rejects_flipped_pk_root() {
    let pk = flip_bit(sha2_128_24::public_key().span(), 1, 0);
    check::<
        SlhDsaSha2128_24Verifier,
    >(sha2_128_24::msg(), pk.span(), sha2_128_24::signature().span());
}

#[test]
#[should_panic(expected: "invalid signature")]
fn test_sha2_128_24_rejects_flipped_pk_seed() {
    let pk = flip_bit(sha2_128_24::public_key().span(), 0, 77);
    check::<
        SlhDsaSha2128_24Verifier,
    >(sha2_128_24::msg(), pk.span(), sha2_128_24::signature().span());
}

#[test]
#[should_panic(expected: "invalid signature")]
fn test_sha2_128_24_rejects_other_key() {
    check::<
        SlhDsaSha2128_24Verifier,
    >(sha2_128_24::msg(), blake_128_24::public_key().span(), sha2_128_24::signature().span());
}

#[test]
#[should_panic(expected: "invalid signature")]
fn test_sha2_128_24_rejects_short_signature() {
    check::<
        SlhDsaSha2128_24Verifier,
    >(
        sha2_128_24::msg(),
        sha2_128_24::public_key().span(),
        sha2_128_24::signature().span().slice(0, 240),
    );
}

// ---------------------------------------------------------------------------------------------
// blake2s_128_24
// ---------------------------------------------------------------------------------------------

#[test]
fn bench_baseline_slh_dsa_blake2s_128_24() {
    let pk = blake_128_24::public_key();
    let sig = blake_128_24::signature();
    assert!(pk.len() == 2 && sig.len() == 241);
}

#[test]
fn bench_verify_slh_dsa_blake2s_128_24() {
    let pk = blake_128_24::public_key();
    let sig = blake_128_24::signature();
    let valid = SlhDsaBlake2s128_24Verifier::verify(blake_128_24::msg(), pk.span(), sig.span());
    assert!(valid);
}

#[test]
#[should_panic(expected: "invalid signature")]
fn test_blake2s_128_24_rejects_flipped_r() {
    let sig = flip_bit(blake_128_24::signature().span(), 0, 0);
    check::<
        SlhDsaBlake2s128_24Verifier,
    >(blake_128_24::msg(), blake_128_24::public_key().span(), sig.span());
}

#[test]
#[should_panic(expected: "invalid signature")]
fn test_blake2s_128_24_rejects_flipped_fors_secret() {
    let sig = flip_bit(blake_128_24::signature().span(), 1, 3);
    check::<
        SlhDsaBlake2s128_24Verifier,
    >(blake_128_24::msg(), blake_128_24::public_key().span(), sig.span());
}

#[test]
#[should_panic(expected: "invalid signature")]
fn test_blake2s_128_24_rejects_flipped_fors_auth() {
    let sig = flip_bit(blake_128_24::signature().span(), 140, 127);
    check::<
        SlhDsaBlake2s128_24Verifier,
    >(blake_128_24::msg(), blake_128_24::public_key().span(), sig.span());
}

#[test]
#[should_panic(expected: "invalid signature")]
fn test_blake2s_128_24_rejects_flipped_wots() {
    let sig = flip_bit(blake_128_24::signature().span(), 160, 64);
    check::<
        SlhDsaBlake2s128_24Verifier,
    >(blake_128_24::msg(), blake_128_24::public_key().span(), sig.span());
}

#[test]
#[should_panic(expected: "invalid signature")]
fn test_blake2s_128_24_rejects_flipped_xmss_auth() {
    let sig = flip_bit(blake_128_24::signature().span(), 240, 9);
    check::<
        SlhDsaBlake2s128_24Verifier,
    >(blake_128_24::msg(), blake_128_24::public_key().span(), sig.span());
}

#[test]
#[should_panic(expected: "invalid signature")]
fn test_blake2s_128_24_rejects_tampered_message() {
    check::<
        SlhDsaBlake2s128_24Verifier,
    >(blake_128_24::msg() + 1, blake_128_24::public_key().span(), blake_128_24::signature().span());
}

#[test]
#[should_panic(expected: "invalid signature")]
fn test_blake2s_128_24_rejects_flipped_pk_root() {
    let pk = flip_bit(blake_128_24::public_key().span(), 1, 0);
    check::<
        SlhDsaBlake2s128_24Verifier,
    >(blake_128_24::msg(), pk.span(), blake_128_24::signature().span());
}

#[test]
#[should_panic(expected: "invalid signature")]
fn test_blake2s_128_24_rejects_flipped_pk_seed() {
    let pk = flip_bit(blake_128_24::public_key().span(), 0, 77);
    check::<
        SlhDsaBlake2s128_24Verifier,
    >(blake_128_24::msg(), pk.span(), blake_128_24::signature().span());
}

#[test]
#[should_panic(expected: "invalid signature")]
fn test_blake2s_128_24_rejects_other_key() {
    check::<
        SlhDsaBlake2s128_24Verifier,
    >(blake_128_24::msg(), sha2_128_24::public_key().span(), blake_128_24::signature().span());
}

#[test]
#[should_panic(expected: "invalid signature")]
fn test_blake2s_128_24_rejects_short_signature() {
    check::<
        SlhDsaBlake2s128_24Verifier,
    >(
        blake_128_24::msg(),
        blake_128_24::public_key().span(),
        blake_128_24::signature().span().slice(0, 240),
    );
}

// ---------------------------------------------------------------------------------------------
// poseidon_128_24
// ---------------------------------------------------------------------------------------------

#[test]
fn bench_baseline_slh_dsa_poseidon_128_24() {
    let pk = poseidon_128_24::public_key();
    let sig = poseidon_128_24::signature();
    assert!(pk.len() == 2 && sig.len() == 241);
}

#[test]
fn bench_verify_slh_dsa_poseidon_128_24() {
    let pk = poseidon_128_24::public_key();
    let sig = poseidon_128_24::signature();
    let valid = SlhDsaPoseidon128_24Verifier::verify(poseidon_128_24::msg(), pk.span(), sig.span());
    assert!(valid);
}

#[test]
#[should_panic(expected: "invalid signature")]
fn test_poseidon_128_24_rejects_flipped_r() {
    let sig = flip_bit(poseidon_128_24::signature().span(), 0, 0);
    check::<
        SlhDsaPoseidon128_24Verifier,
    >(poseidon_128_24::msg(), poseidon_128_24::public_key().span(), sig.span());
}

#[test]
#[should_panic(expected: "invalid signature")]
fn test_poseidon_128_24_rejects_flipped_fors_secret() {
    let sig = flip_bit(poseidon_128_24::signature().span(), 1, 3);
    check::<
        SlhDsaPoseidon128_24Verifier,
    >(poseidon_128_24::msg(), poseidon_128_24::public_key().span(), sig.span());
}

#[test]
#[should_panic(expected: "invalid signature")]
fn test_poseidon_128_24_rejects_flipped_fors_auth() {
    let sig = flip_bit(poseidon_128_24::signature().span(), 140, 200);
    check::<
        SlhDsaPoseidon128_24Verifier,
    >(poseidon_128_24::msg(), poseidon_128_24::public_key().span(), sig.span());
}

#[test]
#[should_panic(expected: "invalid signature")]
fn test_poseidon_128_24_rejects_flipped_wots() {
    let sig = flip_bit(poseidon_128_24::signature().span(), 160, 64);
    check::<
        SlhDsaPoseidon128_24Verifier,
    >(poseidon_128_24::msg(), poseidon_128_24::public_key().span(), sig.span());
}

#[test]
#[should_panic(expected: "invalid signature")]
fn test_poseidon_128_24_rejects_flipped_xmss_auth() {
    let sig = flip_bit(poseidon_128_24::signature().span(), 240, 250);
    check::<
        SlhDsaPoseidon128_24Verifier,
    >(poseidon_128_24::msg(), poseidon_128_24::public_key().span(), sig.span());
}

#[test]
#[should_panic(expected: "invalid signature")]
fn test_poseidon_128_24_rejects_tampered_message() {
    check::<
        SlhDsaPoseidon128_24Verifier,
    >(
        poseidon_128_24::msg() + 1,
        poseidon_128_24::public_key().span(),
        poseidon_128_24::signature().span(),
    );
}

#[test]
#[should_panic(expected: "invalid signature")]
fn test_poseidon_128_24_rejects_flipped_pk_root() {
    let pk = flip_bit(poseidon_128_24::public_key().span(), 1, 0);
    check::<
        SlhDsaPoseidon128_24Verifier,
    >(poseidon_128_24::msg(), pk.span(), poseidon_128_24::signature().span());
}

#[test]
#[should_panic(expected: "invalid signature")]
fn test_poseidon_128_24_rejects_flipped_pk_seed() {
    let pk = flip_bit(poseidon_128_24::public_key().span(), 0, 77);
    check::<
        SlhDsaPoseidon128_24Verifier,
    >(poseidon_128_24::msg(), pk.span(), poseidon_128_24::signature().span());
}

#[test]
#[should_panic(expected: "invalid signature")]
fn test_poseidon_128_24_rejects_other_key() {
    check::<
        SlhDsaPoseidon128_24Verifier,
    >(poseidon_128_24::msg(), blake::public_key().span(), poseidon_128_24::signature().span());
}

#[test]
#[should_panic(expected: "invalid signature")]
fn test_poseidon_128_24_rejects_short_signature() {
    check::<
        SlhDsaPoseidon128_24Verifier,
    >(
        poseidon_128_24::msg(),
        poseidon_128_24::public_key().span(),
        poseidon_128_24::signature().span().slice(0, 240),
    );
}

#[test]
#[should_panic(expected: "invalid signature")]
fn test_poseidon_rejects_pk_seed_at_or_above_2_128() {
    let pk = poseidon_128_24::public_key();
    let big = array![*pk.at(0) + 0x100000000000000000000000000000000, *pk.at(1)];
    check::<
        SlhDsaPoseidon128_24Verifier,
    >(poseidon_128_24::msg(), big.span(), poseidon_128_24::signature().span());
}

#[test]
#[should_panic(expected: "invalid signature")]
fn test_128_24_rejects_128s_signature() {
    check::<
        SlhDsaSha2128_24Verifier,
    >(sha2::msg(), sha2::public_key().span(), sha2::signature().span());
}

#[test]
#[should_panic(expected: "invalid signature")]
fn test_poseidon_rejects_blake_signature() {
    check::<
        SlhDsaPoseidon128_24Verifier,
    >(blake_128_24::msg(), blake_128_24::public_key().span(), blake_128_24::signature().span());
}

/// Second signatures with a different WOTS+ chain-step count (structural test signer, a
/// different key): measures how verify cost scales with the signature-dependent chain work.
#[test]
fn slope_verify_slh_dsa_poseidon_128_24_hi() {
    let pk = poseidon_128_24_hi::public_key();
    let sig = poseidon_128_24_hi::signature();
    assert!(SlhDsaPoseidon128_24Verifier::verify(poseidon_128_24_hi::msg(), pk.span(), sig.span()));
}

#[test]
fn slope_verify_slh_dsa_blake2s_128_24_hi() {
    let pk = blake_128_24_hi::public_key();
    let sig = blake_128_24_hi::signature();
    assert!(SlhDsaBlake2s128_24Verifier::verify(blake_128_24_hi::msg(), pk.span(), sig.span()));
}

// ---------------------------------------------------------------------------------------------
// The 2^24 signature-budget check used by the 128-24 accounts.
// ---------------------------------------------------------------------------------------------

#[test]
fn bench_baseline_nonce_budget() {
    let nonce = starknet::get_tx_info().unbox().nonce;
    assert!(nonce != 0x1000001);
}

#[test]
fn bench_nonce_budget() {
    let nonce = starknet::get_tx_info().unbox().nonce;
    assert!(nonce != 0x1000001);
    assert!(within_signature_budget(nonce));
}

#[test]
fn test_nonce_budget_edges() {
    assert!(within_signature_budget(0));
    assert!(within_signature_budget(0xffffff));
    assert!(!within_signature_budget(0x1000000));
    assert!(!within_signature_budget(0x10000000000000000));
    assert!(!within_signature_budget(-1));
}

// ---------------------------------------------------------------------------------------------
// Independent SLH-DSA-SHA2-128-24 known-answer signature (full trees, another implementation).
// ---------------------------------------------------------------------------------------------

#[test]
fn test_external_sha2_128_24_kat_verifies() {
    let msg = ext_sha2_128_24::msg();
    assert!(
        verify_internal::<
            Sp800230Cat1, Sha2Backend,
        >(msg.span(), ext_sha2_128_24::public_key().span(), ext_sha2_128_24::signature().span()),
    );
}

#[test]
fn test_external_sha2_128_24_kat_rejects_tampering() {
    let pk = ext_sha2_128_24::public_key();
    let sig = ext_sha2_128_24::signature();
    let mut msg = ext_sha2_128_24::msg();
    msg.append(0);
    assert!(!verify_internal::<Sp800230Cat1, Sha2Backend>(msg.span(), pk.span(), sig.span()));
    let msg = ext_sha2_128_24::msg();
    let flipped = flip_bit(sig.span(), 200, 3);
    assert!(!verify_internal::<Sp800230Cat1, Sha2Backend>(msg.span(), pk.span(), flipped.span()));
}

/// One Poseidon WOTS+ chain with 15 steps against one with 0 steps: the cost of a chain step.
#[test]
fn slope_poseidon_chain_15_steps() {
    let v = pqbench_slh_dsa::hash::TweakableHash::<
        pqbench_slh_dsa::poseidon::PoseidonBackend,
    >::chain(@0x1234, @0x5678, 3, poseidon_128s::msg(), 0, 15);
    assert!(v != 0);
}

#[test]
fn slope_poseidon_chain_0_steps() {
    let v = pqbench_slh_dsa::hash::TweakableHash::<
        pqbench_slh_dsa::poseidon::PoseidonBackend,
    >::chain(@0x1234, @0x5678, 3, poseidon_128s::msg(), 15, 15);
    assert!(v != 0);
}

// ---------------------------------------------------------------------------------------------
// blake2s_128f
// ---------------------------------------------------------------------------------------------

#[test]
fn bench_baseline_slh_dsa_blake2s_128f() {
    let pk = blake_128f::public_key();
    let sig = blake_128f::signature();
    assert!(pk.len() == 2 && sig.len() == 1068);
}

#[test]
fn bench_verify_slh_dsa_blake2s_128f() {
    let pk = blake_128f::public_key();
    let sig = blake_128f::signature();
    let valid = SlhDsaBlake2s128fVerifier::verify(blake_128f::msg(), pk.span(), sig.span());
    assert!(valid);
}

#[test]
#[should_panic(expected: "invalid signature")]
fn test_blake2s_128f_rejects_flipped_r() {
    let sig = flip_bit(blake_128f::signature().span(), 0, 0);
    check::<
        SlhDsaBlake2s128fVerifier,
    >(blake_128f::msg(), blake_128f::public_key().span(), sig.span());
}

#[test]
#[should_panic(expected: "invalid signature")]
fn test_blake2s_128f_rejects_flipped_fors_secret() {
    let sig = flip_bit(blake_128f::signature().span(), 1, 3);
    check::<
        SlhDsaBlake2s128fVerifier,
    >(blake_128f::msg(), blake_128f::public_key().span(), sig.span());
}

#[test]
#[should_panic(expected: "invalid signature")]
fn test_blake2s_128f_rejects_flipped_fors_auth() {
    let sig = flip_bit(blake_128f::signature().span(), 100, 127);
    check::<
        SlhDsaBlake2s128fVerifier,
    >(blake_128f::msg(), blake_128f::public_key().span(), sig.span());
}

#[test]
#[should_panic(expected: "invalid signature")]
fn test_blake2s_128f_rejects_flipped_wots_layer0() {
    let sig = flip_bit(blake_128f::signature().span(), 240, 64);
    check::<
        SlhDsaBlake2s128fVerifier,
    >(blake_128f::msg(), blake_128f::public_key().span(), sig.span());
}

#[test]
#[should_panic(expected: "invalid signature")]
fn test_blake2s_128f_rejects_flipped_xmss_auth_layer0() {
    let sig = flip_bit(blake_128f::signature().span(), 268, 9);
    check::<
        SlhDsaBlake2s128fVerifier,
    >(blake_128f::msg(), blake_128f::public_key().span(), sig.span());
}

#[test]
#[should_panic(expected: "invalid signature")]
fn test_blake2s_128f_rejects_flipped_wots_layer21() {
    let sig = flip_bit(blake_128f::signature().span(), 1040, 31);
    check::<
        SlhDsaBlake2s128fVerifier,
    >(blake_128f::msg(), blake_128f::public_key().span(), sig.span());
}

#[test]
#[should_panic(expected: "invalid signature")]
fn test_blake2s_128f_rejects_flipped_xmss_auth_layer21() {
    let sig = flip_bit(blake_128f::signature().span(), 1067, 1);
    check::<
        SlhDsaBlake2s128fVerifier,
    >(blake_128f::msg(), blake_128f::public_key().span(), sig.span());
}

#[test]
#[should_panic(expected: "invalid signature")]
fn test_blake2s_128f_rejects_tampered_message() {
    check::<
        SlhDsaBlake2s128fVerifier,
    >(blake_128f::msg() + 1, blake_128f::public_key().span(), blake_128f::signature().span());
}

#[test]
#[should_panic(expected: "invalid signature")]
fn test_blake2s_128f_rejects_flipped_pk_root() {
    let pk = flip_bit(blake_128f::public_key().span(), 1, 0);
    check::<
        SlhDsaBlake2s128fVerifier,
    >(blake_128f::msg(), pk.span(), blake_128f::signature().span());
}

#[test]
#[should_panic(expected: "invalid signature")]
fn test_blake2s_128f_rejects_flipped_pk_seed() {
    let pk = flip_bit(blake_128f::public_key().span(), 0, 77);
    check::<
        SlhDsaBlake2s128fVerifier,
    >(blake_128f::msg(), pk.span(), blake_128f::signature().span());
}

#[test]
#[should_panic(expected: "invalid signature")]
fn test_blake2s_128f_rejects_other_key() {
    check::<
        SlhDsaBlake2s128fVerifier,
    >(blake_128f::msg(), blake::public_key().span(), blake_128f::signature().span());
}

#[test]
#[should_panic(expected: "invalid signature")]
fn test_blake2s_128f_rejects_short_signature() {
    check::<
        SlhDsaBlake2s128fVerifier,
    >(
        blake_128f::msg(),
        blake_128f::public_key().span(),
        blake_128f::signature().span().slice(0, 1067),
    );
}

/// Genuine NIST ACVP SLH-DSA-SHA2-128f vectors through the same generic code (SHA-256
/// backend, internal interface): exercises the two-block MGF1 and the unused md bits of 128f.
#[test]
fn test_nist_acvp_sha2_128f_valid_verifies() {
    let msg = nist_128f::msg_valid();
    assert!(
        verify_internal::<
            Fips128f, Sha2Backend,
        >(msg.span(), nist_128f::public_key_valid().span(), nist_128f::signature_valid().span()),
    );
}

#[test]
fn test_nist_acvp_sha2_128f_modified_sigfors_rejected() {
    let msg = nist_128f::msg_invalid();
    assert!(
        !verify_internal::<
            Fips128f, Sha2Backend,
        >(
            msg.span(),
            nist_128f::public_key_invalid().span(),
            nist_128f::signature_invalid().span(),
        ),
    );
}

/// One BLAKE2s WOTS+ chain with 15 steps against one with 0 steps: the cost of a chain step.
#[test]
fn slope_blake2s_chain_15_steps() {
    let ctx = pqbench_slh_dsa::hash::TweakableHash::<
        pqbench_slh_dsa::hash::Blake2sBackend,
    >::init([1, 2, 3, 4]);
    let v = pqbench_slh_dsa::hash::TweakableHash::<
        pqbench_slh_dsa::hash::Blake2sBackend,
    >::chain(@ctx, @[5, 6, 7, 8], 3, [9, 10, 11, 12], 0, 15);
    assert!(v != [0, 0, 0, 0]);
}

#[test]
fn slope_blake2s_chain_0_steps() {
    let ctx = pqbench_slh_dsa::hash::TweakableHash::<
        pqbench_slh_dsa::hash::Blake2sBackend,
    >::init([1, 2, 3, 4]);
    let v = pqbench_slh_dsa::hash::TweakableHash::<
        pqbench_slh_dsa::hash::Blake2sBackend,
    >::chain(@ctx, @[5, 6, 7, 8], 3, [9, 10, 11, 12], 15, 15);
    assert!(v != [0, 0, 0, 0]);
}

/// Genuine NIST ACVP SLH-DSA-SHA2-128-24 vectors (SP 800-230 set, ACVP "tr1" files).
#[test]
fn test_nist_acvp_sha2_128_24_valid_verifies() {
    let msg = nist_128_24::msg_valid();
    assert!(
        verify_internal::<
            Sp800230Cat1, Sha2Backend,
        >(
            msg.span(),
            nist_128_24::public_key_valid().span(),
            nist_128_24::signature_valid().span(),
        ),
    );
}

#[test]
fn test_nist_acvp_sha2_128_24_invalid_rejected() {
    let msg = nist_128_24::msg_invalid();
    assert!(
        !verify_internal::<
            Sp800230Cat1, Sha2Backend,
        >(
            msg.span(),
            nist_128_24::public_key_invalid().span(),
            nist_128_24::signature_invalid().span(),
        ),
    );
}
