//! In-`__validate__` benchmark scenario for the SLH-DSA accounts (paired-test
//! subtraction, same method as `validate.cairo`). The signature array is built exactly once
//! in both the measured and the baseline test.

use openzeppelin_testing::declare_and_deploy;
use pqbench_slh_dsa::fixtures::{
    blake, blake_128_24, blake_128f, poseidon_128_24, poseidon_128s, sha2, sha2_128_24,
};
use pqbench_targets::{IValidateBenchDispatcher, IValidateBenchDispatcherTrait};
use snforge_std::{
    start_cheat_nonce_global, start_cheat_signature_global, start_cheat_transaction_hash_global,
};

#[test]
fn bench_validate_base_slh_dsa_sha2_128s() {
    let address = declare_and_deploy("SlhDsaSha2128sAccount", sha2::public_key());
    let signature = sha2::signature();
    start_cheat_transaction_hash_global(sha2::msg());
    start_cheat_signature_global(signature.span());
    let _dispatcher = IValidateBenchDispatcher { contract_address: address };
    assert!(signature.len() == 491);
}

#[test]
fn bench_validate_slh_dsa_sha2_128s() {
    let address = declare_and_deploy("SlhDsaSha2128sAccount", sha2::public_key());
    let signature = sha2::signature();
    start_cheat_transaction_hash_global(sha2::msg());
    start_cheat_signature_global(signature.span());
    let dispatcher = IValidateBenchDispatcher { contract_address: address };
    let result = dispatcher.validate();
    assert!(result == starknet::VALIDATED);
}

#[test]
fn bench_validate_base_slh_dsa_blake2s_128s() {
    let address = declare_and_deploy("SlhDsaBlake2s128sAccount", blake::public_key());
    let signature = blake::signature();
    start_cheat_transaction_hash_global(blake::msg());
    start_cheat_signature_global(signature.span());
    let _dispatcher = IValidateBenchDispatcher { contract_address: address };
    assert!(signature.len() == 491);
}

#[test]
fn bench_validate_slh_dsa_blake2s_128s() {
    let address = declare_and_deploy("SlhDsaBlake2s128sAccount", blake::public_key());
    let signature = blake::signature();
    start_cheat_transaction_hash_global(blake::msg());
    start_cheat_signature_global(signature.span());
    let dispatcher = IValidateBenchDispatcher { contract_address: address };
    let result = dispatcher.validate();
    assert!(result == starknet::VALIDATED);
}

#[test]
#[should_panic(expected: "invalid signature")]
fn test_validate_slh_dsa_blake2s_rejects_tampered_tx_hash() {
    let address = declare_and_deploy("SlhDsaBlake2s128sAccount", blake::public_key());
    start_cheat_transaction_hash_global(blake::msg() + 1);
    start_cheat_signature_global(blake::signature().span());
    let dispatcher = IValidateBenchDispatcher { contract_address: address };
    dispatcher.validate();
}

#[test]
fn bench_validate_base_slh_dsa_poseidon_128s() {
    let address = declare_and_deploy("SlhDsaPoseidon128sAccount", poseidon_128s::public_key());
    let signature = poseidon_128s::signature();
    start_cheat_transaction_hash_global(poseidon_128s::msg());
    start_cheat_signature_global(signature.span());
    let _dispatcher = IValidateBenchDispatcher { contract_address: address };
    assert!(signature.len() == 491);
}

#[test]
fn bench_validate_slh_dsa_poseidon_128s() {
    let address = declare_and_deploy("SlhDsaPoseidon128sAccount", poseidon_128s::public_key());
    let signature = poseidon_128s::signature();
    start_cheat_transaction_hash_global(poseidon_128s::msg());
    start_cheat_signature_global(signature.span());
    let dispatcher = IValidateBenchDispatcher { contract_address: address };
    let result = dispatcher.validate();
    assert!(result == starknet::VALIDATED);
}

#[test]
#[should_panic(expected: "invalid signature")]
fn test_validate_slh_dsa_poseidon_128s_rejects_tampered_tx_hash() {
    let address = declare_and_deploy("SlhDsaPoseidon128sAccount", poseidon_128s::public_key());
    start_cheat_transaction_hash_global(poseidon_128s::msg() + 1);
    start_cheat_signature_global(poseidon_128s::signature().span());
    let dispatcher = IValidateBenchDispatcher { contract_address: address };
    dispatcher.validate();
}

#[test]
fn bench_validate_base_slh_dsa_sha2_128_24() {
    let address = declare_and_deploy("SlhDsaSha2128_24Account", sha2_128_24::public_key());
    let signature = sha2_128_24::signature();
    start_cheat_transaction_hash_global(sha2_128_24::msg());
    start_cheat_signature_global(signature.span());
    let _dispatcher = IValidateBenchDispatcher { contract_address: address };
    assert!(signature.len() == 241);
}

#[test]
fn bench_validate_slh_dsa_sha2_128_24() {
    let address = declare_and_deploy("SlhDsaSha2128_24Account", sha2_128_24::public_key());
    let signature = sha2_128_24::signature();
    start_cheat_transaction_hash_global(sha2_128_24::msg());
    start_cheat_signature_global(signature.span());
    let dispatcher = IValidateBenchDispatcher { contract_address: address };
    let result = dispatcher.validate();
    assert!(result == starknet::VALIDATED);
}

#[test]
#[should_panic(expected: "invalid signature")]
fn test_validate_slh_dsa_sha2_128_24_rejects_tampered_tx_hash() {
    let address = declare_and_deploy("SlhDsaSha2128_24Account", sha2_128_24::public_key());
    start_cheat_transaction_hash_global(sha2_128_24::msg() + 1);
    start_cheat_signature_global(sha2_128_24::signature().span());
    let dispatcher = IValidateBenchDispatcher { contract_address: address };
    dispatcher.validate();
}

#[test]
fn test_validate_slh_dsa_sha2_128_24_accepts_last_nonce_in_budget() {
    let address = declare_and_deploy("SlhDsaSha2128_24Account", sha2_128_24::public_key());
    start_cheat_transaction_hash_global(sha2_128_24::msg());
    start_cheat_signature_global(sha2_128_24::signature().span());
    start_cheat_nonce_global(0xffffff);
    let dispatcher = IValidateBenchDispatcher { contract_address: address };
    assert!(dispatcher.validate() == starknet::VALIDATED);
}

#[test]
#[should_panic(expected: "signature budget exhausted")]
fn test_validate_slh_dsa_sha2_128_24_refuses_nonce_2_pow_24() {
    let address = declare_and_deploy("SlhDsaSha2128_24Account", sha2_128_24::public_key());
    start_cheat_transaction_hash_global(sha2_128_24::msg());
    start_cheat_signature_global(sha2_128_24::signature().span());
    start_cheat_nonce_global(0x1000000);
    let dispatcher = IValidateBenchDispatcher { contract_address: address };
    dispatcher.validate();
}

#[test]
fn bench_validate_base_slh_dsa_blake2s_128_24() {
    let address = declare_and_deploy("SlhDsaBlake2s128_24Account", blake_128_24::public_key());
    let signature = blake_128_24::signature();
    start_cheat_transaction_hash_global(blake_128_24::msg());
    start_cheat_signature_global(signature.span());
    let _dispatcher = IValidateBenchDispatcher { contract_address: address };
    assert!(signature.len() == 241);
}

#[test]
fn bench_validate_slh_dsa_blake2s_128_24() {
    let address = declare_and_deploy("SlhDsaBlake2s128_24Account", blake_128_24::public_key());
    let signature = blake_128_24::signature();
    start_cheat_transaction_hash_global(blake_128_24::msg());
    start_cheat_signature_global(signature.span());
    let dispatcher = IValidateBenchDispatcher { contract_address: address };
    let result = dispatcher.validate();
    assert!(result == starknet::VALIDATED);
}

#[test]
#[should_panic(expected: "invalid signature")]
fn test_validate_slh_dsa_blake2s_128_24_rejects_tampered_tx_hash() {
    let address = declare_and_deploy("SlhDsaBlake2s128_24Account", blake_128_24::public_key());
    start_cheat_transaction_hash_global(blake_128_24::msg() + 1);
    start_cheat_signature_global(blake_128_24::signature().span());
    let dispatcher = IValidateBenchDispatcher { contract_address: address };
    dispatcher.validate();
}

#[test]
fn test_validate_slh_dsa_blake2s_128_24_accepts_last_nonce_in_budget() {
    let address = declare_and_deploy("SlhDsaBlake2s128_24Account", blake_128_24::public_key());
    start_cheat_transaction_hash_global(blake_128_24::msg());
    start_cheat_signature_global(blake_128_24::signature().span());
    start_cheat_nonce_global(0xffffff);
    let dispatcher = IValidateBenchDispatcher { contract_address: address };
    assert!(dispatcher.validate() == starknet::VALIDATED);
}

#[test]
#[should_panic(expected: "signature budget exhausted")]
fn test_validate_slh_dsa_blake2s_128_24_refuses_nonce_2_pow_24() {
    let address = declare_and_deploy("SlhDsaBlake2s128_24Account", blake_128_24::public_key());
    start_cheat_transaction_hash_global(blake_128_24::msg());
    start_cheat_signature_global(blake_128_24::signature().span());
    start_cheat_nonce_global(0x1000000);
    let dispatcher = IValidateBenchDispatcher { contract_address: address };
    dispatcher.validate();
}

#[test]
fn bench_validate_base_slh_dsa_poseidon_128_24() {
    let address = declare_and_deploy("SlhDsaPoseidon128_24Account", poseidon_128_24::public_key());
    let signature = poseidon_128_24::signature();
    start_cheat_transaction_hash_global(poseidon_128_24::msg());
    start_cheat_signature_global(signature.span());
    let _dispatcher = IValidateBenchDispatcher { contract_address: address };
    assert!(signature.len() == 241);
}

#[test]
fn bench_validate_slh_dsa_poseidon_128_24() {
    let address = declare_and_deploy("SlhDsaPoseidon128_24Account", poseidon_128_24::public_key());
    let signature = poseidon_128_24::signature();
    start_cheat_transaction_hash_global(poseidon_128_24::msg());
    start_cheat_signature_global(signature.span());
    let dispatcher = IValidateBenchDispatcher { contract_address: address };
    let result = dispatcher.validate();
    assert!(result == starknet::VALIDATED);
}

#[test]
#[should_panic(expected: "invalid signature")]
fn test_validate_slh_dsa_poseidon_128_24_rejects_tampered_tx_hash() {
    let address = declare_and_deploy("SlhDsaPoseidon128_24Account", poseidon_128_24::public_key());
    start_cheat_transaction_hash_global(poseidon_128_24::msg() + 1);
    start_cheat_signature_global(poseidon_128_24::signature().span());
    let dispatcher = IValidateBenchDispatcher { contract_address: address };
    dispatcher.validate();
}

#[test]
fn test_validate_slh_dsa_poseidon_128_24_accepts_last_nonce_in_budget() {
    let address = declare_and_deploy("SlhDsaPoseidon128_24Account", poseidon_128_24::public_key());
    start_cheat_transaction_hash_global(poseidon_128_24::msg());
    start_cheat_signature_global(poseidon_128_24::signature().span());
    start_cheat_nonce_global(0xffffff);
    let dispatcher = IValidateBenchDispatcher { contract_address: address };
    assert!(dispatcher.validate() == starknet::VALIDATED);
}

#[test]
#[should_panic(expected: "signature budget exhausted")]
fn test_validate_slh_dsa_poseidon_128_24_refuses_nonce_2_pow_24() {
    let address = declare_and_deploy("SlhDsaPoseidon128_24Account", poseidon_128_24::public_key());
    start_cheat_transaction_hash_global(poseidon_128_24::msg());
    start_cheat_signature_global(poseidon_128_24::signature().span());
    start_cheat_nonce_global(0x1000000);
    let dispatcher = IValidateBenchDispatcher { contract_address: address };
    dispatcher.validate();
}

#[test]
fn bench_validate_base_slh_dsa_blake2s_128f() {
    let address = declare_and_deploy("SlhDsaBlake2s128fAccount", blake_128f::public_key());
    let signature = blake_128f::signature();
    start_cheat_transaction_hash_global(blake_128f::msg());
    start_cheat_signature_global(signature.span());
    let _dispatcher = IValidateBenchDispatcher { contract_address: address };
    assert!(signature.len() == 1068);
}

#[test]
fn bench_validate_slh_dsa_blake2s_128f() {
    let address = declare_and_deploy("SlhDsaBlake2s128fAccount", blake_128f::public_key());
    let signature = blake_128f::signature();
    start_cheat_transaction_hash_global(blake_128f::msg());
    start_cheat_signature_global(signature.span());
    let dispatcher = IValidateBenchDispatcher { contract_address: address };
    let result = dispatcher.validate();
    assert!(result == starknet::VALIDATED);
}

#[test]
#[should_panic(expected: "invalid signature")]
fn test_validate_slh_dsa_blake2s_128f_rejects_tampered_tx_hash() {
    let address = declare_and_deploy("SlhDsaBlake2s128fAccount", blake_128f::public_key());
    start_cheat_transaction_hash_global(blake_128f::msg() + 1);
    start_cheat_signature_global(blake_128f::signature().span());
    let dispatcher = IValidateBenchDispatcher { contract_address: address };
    dispatcher.validate();
}
