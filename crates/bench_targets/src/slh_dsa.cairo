//! Benchmark accounts for the SLH-DSA-128s verifiers: the standard SHA2 instantiation and
//! the non-standard BLAKE2s instantiation.
//!
//! Each stores the 2-felt public key `[PK.seed, PK.root]` and validates the 491-felt
//! transaction signature with `pqbench_slh_dsa`.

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
