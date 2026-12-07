//! Benchmark accounts for the SLH-DSA verifiers: FIPS 205 128s and 128f, and NIST SP 800-230 ipd
//! 128-24 parameters, each with the standard SHA2 hash and the non-standard BLAKE2s and
//! Poseidon hashes.
//!
//! Each stores the 2-felt public key `[PK.seed, PK.root]` and validates the transaction
//! signature (491 felts for 128s, 1068 for 128f, 241 for 128-24) with `pqbench_slh_dsa`. The 128-24
//! accounts first refuse any transaction at nonce 2^24 or above, so the chain enforces the
//! key's signature limit for transactions that land.

#[starknet::contract]
pub mod SlhDsaSha2128sAccount {
    use pqbench_slh_dsa::SlhDsaSha2128sVerifier;
    use starknet::storage::{StoragePointerReadAccess, StoragePointerWriteAccess};
    use crate::IValidateBench;

    #[storage]
    struct Storage {
        pk_seed: felt252,
        pk_root: felt252,
    }

    #[constructor]
    fn constructor(ref self: ContractState, pk_seed: felt252, pk_root: felt252) {
        self.pk_seed.write(pk_seed);
        self.pk_root.write(pk_root);
    }

    #[abi(embed_v0)]
    impl ValidateBenchImpl of IValidateBench<ContractState> {
        fn validate(self: @ContractState) -> felt252 {
            let tx_info = starknet::get_tx_info().unbox();
            let public_key = array![self.pk_seed.read(), self.pk_root.read()];
            let valid = SlhDsaSha2128sVerifier::verify(
                tx_info.transaction_hash, public_key.span(), tx_info.signature,
            );
            assert!(valid, "invalid signature");
            starknet::VALIDATED
        }
    }
}

#[starknet::contract]
pub mod SlhDsaBlake2s128sAccount {
    use pqbench_slh_dsa::SlhDsaBlake2s128sVerifier;
    use starknet::storage::{StoragePointerReadAccess, StoragePointerWriteAccess};
    use crate::IValidateBench;

    #[storage]
    struct Storage {
        pk_seed: felt252,
        pk_root: felt252,
    }

    #[constructor]
    fn constructor(ref self: ContractState, pk_seed: felt252, pk_root: felt252) {
        self.pk_seed.write(pk_seed);
        self.pk_root.write(pk_root);
    }

    #[abi(embed_v0)]
    impl ValidateBenchImpl of IValidateBench<ContractState> {
        fn validate(self: @ContractState) -> felt252 {
            let tx_info = starknet::get_tx_info().unbox();
            let public_key = array![self.pk_seed.read(), self.pk_root.read()];
            let valid = SlhDsaBlake2s128sVerifier::verify(
                tx_info.transaction_hash, public_key.span(), tx_info.signature,
            );
            assert!(valid, "invalid signature");
            starknet::VALIDATED
        }
    }
}

#[starknet::contract]
pub mod SlhDsaPoseidon128sAccount {
    use pqbench_slh_dsa::SlhDsaPoseidon128sVerifier;
    use starknet::storage::{StoragePointerReadAccess, StoragePointerWriteAccess};
    use crate::IValidateBench;

    #[storage]
    struct Storage {
        pk_seed: felt252,
        pk_root: felt252,
    }

    #[constructor]
    fn constructor(ref self: ContractState, pk_seed: felt252, pk_root: felt252) {
        self.pk_seed.write(pk_seed);
        self.pk_root.write(pk_root);
    }

    #[abi(embed_v0)]
    impl ValidateBenchImpl of IValidateBench<ContractState> {
        fn validate(self: @ContractState) -> felt252 {
            let tx_info = starknet::get_tx_info().unbox();
            let public_key = array![self.pk_seed.read(), self.pk_root.read()];
            let valid = SlhDsaPoseidon128sVerifier::verify(
                tx_info.transaction_hash, public_key.span(), tx_info.signature,
            );
            assert!(valid, "invalid signature");
            starknet::VALIDATED
        }
    }
}

#[starknet::contract]
pub mod SlhDsaSha2128_24Account {
    use pqbench_slh_dsa::SlhDsaSha2128_24Verifier;
    use pqbench_slh_dsa::params::within_signature_budget;
    use starknet::storage::{StoragePointerReadAccess, StoragePointerWriteAccess};
    use crate::IValidateBench;

    #[storage]
    struct Storage {
        pk_seed: felt252,
        pk_root: felt252,
    }

    #[constructor]
    fn constructor(ref self: ContractState, pk_seed: felt252, pk_root: felt252) {
        self.pk_seed.write(pk_seed);
        self.pk_root.write(pk_root);
    }

    #[abi(embed_v0)]
    impl ValidateBenchImpl of IValidateBench<ContractState> {
        fn validate(self: @ContractState) -> felt252 {
            let tx_info = starknet::get_tx_info().unbox();
            assert!(within_signature_budget(tx_info.nonce), "signature budget exhausted");
            let public_key = array![self.pk_seed.read(), self.pk_root.read()];
            let valid = SlhDsaSha2128_24Verifier::verify(
                tx_info.transaction_hash, public_key.span(), tx_info.signature,
            );
            assert!(valid, "invalid signature");
            starknet::VALIDATED
        }
    }
}

#[starknet::contract]
pub mod SlhDsaBlake2s128_24Account {
    use pqbench_slh_dsa::SlhDsaBlake2s128_24Verifier;
    use pqbench_slh_dsa::params::within_signature_budget;
    use starknet::storage::{StoragePointerReadAccess, StoragePointerWriteAccess};
    use crate::IValidateBench;

    #[storage]
    struct Storage {
        pk_seed: felt252,
        pk_root: felt252,
    }

    #[constructor]
    fn constructor(ref self: ContractState, pk_seed: felt252, pk_root: felt252) {
        self.pk_seed.write(pk_seed);
        self.pk_root.write(pk_root);
    }

    #[abi(embed_v0)]
    impl ValidateBenchImpl of IValidateBench<ContractState> {
        fn validate(self: @ContractState) -> felt252 {
            let tx_info = starknet::get_tx_info().unbox();
            assert!(within_signature_budget(tx_info.nonce), "signature budget exhausted");
            let public_key = array![self.pk_seed.read(), self.pk_root.read()];
            let valid = SlhDsaBlake2s128_24Verifier::verify(
                tx_info.transaction_hash, public_key.span(), tx_info.signature,
            );
            assert!(valid, "invalid signature");
            starknet::VALIDATED
        }
    }
}

#[starknet::contract]
pub mod SlhDsaPoseidon128_24Account {
    use pqbench_slh_dsa::SlhDsaPoseidon128_24Verifier;
    use pqbench_slh_dsa::params::within_signature_budget;
    use starknet::storage::{StoragePointerReadAccess, StoragePointerWriteAccess};
    use crate::IValidateBench;

    #[storage]
    struct Storage {
        pk_seed: felt252,
        pk_root: felt252,
    }

    #[constructor]
    fn constructor(ref self: ContractState, pk_seed: felt252, pk_root: felt252) {
        self.pk_seed.write(pk_seed);
        self.pk_root.write(pk_root);
    }

    #[abi(embed_v0)]
    impl ValidateBenchImpl of IValidateBench<ContractState> {
        fn validate(self: @ContractState) -> felt252 {
            let tx_info = starknet::get_tx_info().unbox();
            assert!(within_signature_budget(tx_info.nonce), "signature budget exhausted");
            let public_key = array![self.pk_seed.read(), self.pk_root.read()];
            let valid = SlhDsaPoseidon128_24Verifier::verify(
                tx_info.transaction_hash, public_key.span(), tx_info.signature,
            );
            assert!(valid, "invalid signature");
            starknet::VALIDATED
        }
    }
}

#[starknet::contract]
pub mod SlhDsaBlake2s128fAccount {
    use pqbench_slh_dsa::SlhDsaBlake2s128fVerifier;
    use starknet::storage::{StoragePointerReadAccess, StoragePointerWriteAccess};
    use crate::IValidateBench;

    #[storage]
    struct Storage {
        pk_seed: felt252,
        pk_root: felt252,
    }

    #[constructor]
    fn constructor(ref self: ContractState, pk_seed: felt252, pk_root: felt252) {
        self.pk_seed.write(pk_seed);
        self.pk_root.write(pk_root);
    }

    #[abi(embed_v0)]
    impl ValidateBenchImpl of IValidateBench<ContractState> {
        fn validate(self: @ContractState) -> felt252 {
            let tx_info = starknet::get_tx_info().unbox();
            let public_key = array![self.pk_seed.read(), self.pk_root.read()];
            let valid = SlhDsaBlake2s128fVerifier::verify(
                tx_info.transaction_hash, public_key.span(), tx_info.signature,
            );
            assert!(valid, "invalid signature");
            starknet::VALIDATED
        }
    }
}

