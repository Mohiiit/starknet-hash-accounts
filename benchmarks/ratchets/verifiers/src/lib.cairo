//! Library classes for an Argent hash owner with a single ratcheting key. Argent pins the
//! class in its constructor and commits the authenticated next state after validation.

/// Account storage and verification interface used through Starknet library calls.
#[starknet::interface]
pub trait IRatchet<TState> {
    /// Binds the initial key to the owner's Argent commitment in account storage.
    fn initialize(ref self: TState, owner: felt252, id: felt252, root: felt252);
    /// Returns true if the stored key authenticates the transaction and next key.
    fn verify_ratchet(self: @TState, owner: felt252, hash: felt252, sig: Span<felt252>) -> bool;
    /// Stores the successor authenticated by the preceding successful verification.
    fn advance(ref self: TState, first: felt252, second: felt252);
}

/// Verifies a 38-felt WOTS+C transaction signature and stores a packed root and slot.
#[starknet::contract]
pub mod Wots {
    use core::poseidon::poseidon_hash_span;
    use pqbench_hss::lms::decode;
    use pqbench_hss::ratchet::{RatchetState, pack, unpack, validate_ratchet};
    use starknet::storage::{StoragePointerReadAccess, StoragePointerWriteAccess};

    #[storage]
    struct Storage {
        ratchet_owner: felt252,
        ratchet_id: felt252,
        ratchet_state: felt252,
    }

    #[abi(embed_v0)]
    impl Verifier of super::IRatchet<ContractState> {
        fn initialize(ref self: ContractState, owner: felt252, id: felt252, root: felt252) {
            assert!(owner != 0 && self.ratchet_owner.read() == 0, "ratchet already initialized");
            assert!(owner == poseidon_hash_span(array![id, root].span()), "incorrect initial key");
            assert!(decode(id).is_some() && decode(root).is_some(), "invalid key encoding");
            self.ratchet_owner.write(owner);
            self.ratchet_id.write(id);
            self.ratchet_state.write(pack(RatchetState { root, slot: 0 }));
        }

        fn verify_ratchet(
            self: @ContractState, owner: felt252, hash: felt252, sig: Span<felt252>,
        ) -> bool {
            assert!(owner != 0 && owner == self.ratchet_owner.read(), "wrong ratchet owner");
            validate_ratchet(self.ratchet_id.read(), unpack(self.ratchet_state.read()), hash, sig);
            true
        }

        fn advance(ref self: ContractState, first: felt252, second: felt252) {
            let _ = second;
            let slot = unpack(self.ratchet_state.read()).slot + 1;
            self.ratchet_state.write(pack(RatchetState { root: first, slot }));
        }
    }
}

/// Verifies a 213-felt ground LMS signature with Sam's 65-chain-step limit.
#[starknet::contract]
pub mod Ground {
    use core::poseidon::poseidon_hash_span;
    use pqbench_lms::ground::validate_ground;
    use pqbench_lms::lms::{decode, decode_id};
    use pqbench_lms::ratchet::RatchetKey;
    use starknet::storage::{StoragePointerReadAccess, StoragePointerWriteAccess};

    #[storage]
    struct Storage {
        ratchet_owner: felt252,
        ratchet_id: felt252,
        ratchet_state: felt252,
    }

    #[abi(embed_v0)]
    impl Verifier of super::IRatchet<ContractState> {
        fn initialize(ref self: ContractState, owner: felt252, id: felt252, root: felt252) {
            assert!(owner != 0 && self.ratchet_owner.read() == 0, "ratchet already initialized");
            assert!(owner == poseidon_hash_span(array![id, root].span()), "incorrect initial key");
            decode_id(id);
            decode(root);
            self.ratchet_owner.write(owner);
            self.ratchet_id.write(id);
            self.ratchet_state.write(root);
        }

        fn verify_ratchet(
            self: @ContractState, owner: felt252, hash: felt252, sig: Span<felt252>,
        ) -> bool {
            assert!(owner != 0 && owner == self.ratchet_owner.read(), "wrong ratchet owner");
            let key = RatchetKey { id: self.ratchet_id.read(), root: self.ratchet_state.read() };
            validate_ground(key, hash, sig, 65);
            true
        }

        fn advance(ref self: ContractState, first: felt252, second: felt252) {
            self.ratchet_id.write(first);
            self.ratchet_state.write(second);
        }
    }
}
