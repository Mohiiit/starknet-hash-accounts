//! In-`__validate__` benchmark scenario for the SLH-DSA-128s accounts (paired-test
//! subtraction, same method as `validate.cairo`). The signature array is built exactly once
//! in both the measured and the baseline test.

use openzeppelin_testing::declare_and_deploy;
use pqbench_slh_dsa::fixtures::{blake, sha2};
use pqbench_targets::{IValidateBenchDispatcher, IValidateBenchDispatcherTrait};
use snforge_std::{start_cheat_signature_global, start_cheat_transaction_hash_global};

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
#[should_panic]
fn test_validate_slh_dsa_blake2s_rejects_tampered_tx_hash() {
    let address = declare_and_deploy("SlhDsaBlake2s128sAccount", blake::public_key());
    start_cheat_transaction_hash_global(blake::msg() + 1);
    start_cheat_signature_global(blake::signature().span());
    let dispatcher = IValidateBenchDispatcher { contract_address: address };
    dispatcher.validate();
}
