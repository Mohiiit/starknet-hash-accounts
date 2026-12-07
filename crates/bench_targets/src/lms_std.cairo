//! Standard stateful hash-based accounts: only NIST SP 800-208 parameter sets (LMS with
//! SHAKE256/192, RFC 8554 byte strings and checksum encoding), verified by `pqbench_lms`.
//!
//! - `StdRatchetW1Account`, `StdRatchetW2Account`, `StdRatchetW4Account`: the ratchet of
//!   `pqbench_lms::ratchet`, one LMS_SHAKE_M24_H5 key pair per slot with
//!   LMOTS_SHAKE_N24_W1, W2 or W4. `validate` writes the next slot's key.
//! - `StdHssW1Account`: two-level HSS (`pqbench_lms::hss`), top LMS_SHAKE_M24_H10 and bottom
//!   LMS_SHAKE_M24_H5, LMOTS_SHAKE_N24_W1 at both levels, with the verified bottom key cached.
//!
//! These accounts carry no backup key and no rotation entry point: they isolate the cost
//! and the rules of the standard signature path.

use pqbench_lms::hss::HssState;
use pqbench_lms::ratchet::RatchetKey;
use starknet::account::Call;

/// The standard ratchet account surface.
#[starknet::interface]
pub trait IStdRatchetAccount<TState> {
    /// Validates the current transaction's ratchet signature and stores the next slot's key.
    /// Returns `VALIDATED` or panics with the reason.
    fn validate(ref self: TState, calls: Array<Call>) -> felt252;
    /// The current slot's LMS public key `(I, T[1])`.
    fn ratchet_key(self: @TState) -> RatchetKey;
}

/// The standard HSS account surface.
#[starknet::interface]
pub trait IStdHssAccount<TState> {
    /// Validates the current transaction's HSS signature (normal or switch) and records the
    /// leaf it used. Returns `VALIDATED` or panics with the reason.
    fn validate(ref self: TState, calls: Array<Call>) -> felt252;
    /// The cached bottom key and the lowest global leaf index still accepted.
    fn hss_state(self: @TState) -> HssState;
}

/// Ratchet account over LMS_SHAKE_M24_H5 with LMOTS_SHAKE_N24_W1.
#[starknet::contract]
pub mod StdRatchetW1Account {
    use pqbench_lms::params::ShakeH5W1;
    use pqbench_lms::ratchet::{RatchetKey, validate_ratchet};
    use starknet::account::Call;
    use starknet::storage::{StoragePointerReadAccess, StoragePointerWriteAccess};

    #[storage]
    struct Storage {
        id: felt252,
        root: felt252,
    }

    /// Stores slot 0's LMS public key `(I, T[1])`.
    #[constructor]
    fn constructor(ref self: ContractState, id: felt252, root: felt252) {
        self.id.write(id);
        self.root.write(root);
    }

    #[abi(embed_v0)]
    impl StdRatchetImpl of super::IStdRatchetAccount<ContractState> {
        fn validate(ref self: ContractState, calls: Array<Call>) -> felt252 {
            let tx_info = starknet::get_tx_info().unbox();
            let key = RatchetKey { id: self.id.read(), root: self.root.read() };
            let next = validate_ratchet::<
                ShakeH5W1,
            >(key, tx_info.transaction_hash, tx_info.signature);
            self.id.write(next.id);
            self.root.write(next.root);
            starknet::VALIDATED
        }

        fn ratchet_key(self: @ContractState) -> RatchetKey {
            RatchetKey { id: self.id.read(), root: self.root.read() }
        }
    }
}

/// Ratchet account over LMS_SHAKE_M24_H5 with LMOTS_SHAKE_N24_W2.
#[starknet::contract]
pub mod StdRatchetW2Account {
    use pqbench_lms::params::ShakeH5W2;
    use pqbench_lms::ratchet::{RatchetKey, validate_ratchet};
    use starknet::account::Call;
    use starknet::storage::{StoragePointerReadAccess, StoragePointerWriteAccess};

    #[storage]
    struct Storage {
        id: felt252,
        root: felt252,
    }

    /// Stores slot 0's LMS public key `(I, T[1])`.
    #[constructor]
    fn constructor(ref self: ContractState, id: felt252, root: felt252) {
        self.id.write(id);
        self.root.write(root);
    }

    #[abi(embed_v0)]
    impl StdRatchetImpl of super::IStdRatchetAccount<ContractState> {
        fn validate(ref self: ContractState, calls: Array<Call>) -> felt252 {
            let tx_info = starknet::get_tx_info().unbox();
            let key = RatchetKey { id: self.id.read(), root: self.root.read() };
            let next = validate_ratchet::<
                ShakeH5W2,
            >(key, tx_info.transaction_hash, tx_info.signature);
            self.id.write(next.id);
            self.root.write(next.root);
            starknet::VALIDATED
        }

        fn ratchet_key(self: @ContractState) -> RatchetKey {
            RatchetKey { id: self.id.read(), root: self.root.read() }
        }
    }
}

/// Ratchet account over LMS_SHAKE_M24_H5 with LMOTS_SHAKE_N24_W4.
#[starknet::contract]
pub mod StdRatchetW4Account {
    use pqbench_lms::params::ShakeH5W4;
    use pqbench_lms::ratchet::{RatchetKey, validate_ratchet};
    use starknet::account::Call;
    use starknet::storage::{StoragePointerReadAccess, StoragePointerWriteAccess};

    #[storage]
    struct Storage {
        id: felt252,
        root: felt252,
    }

    /// Stores slot 0's LMS public key `(I, T[1])`.
    #[constructor]
    fn constructor(ref self: ContractState, id: felt252, root: felt252) {
        self.id.write(id);
        self.root.write(root);
    }

    #[abi(embed_v0)]
    impl StdRatchetImpl of super::IStdRatchetAccount<ContractState> {
        fn validate(ref self: ContractState, calls: Array<Call>) -> felt252 {
            let tx_info = starknet::get_tx_info().unbox();
            let key = RatchetKey { id: self.id.read(), root: self.root.read() };
            let next = validate_ratchet::<
                ShakeH5W4,
            >(key, tx_info.transaction_hash, tx_info.signature);
            self.id.write(next.id);
            self.root.write(next.root);
            starknet::VALIDATED
        }

        fn ratchet_key(self: @ContractState) -> RatchetKey {
            RatchetKey { id: self.id.read(), root: self.root.read() }
        }
    }
}

/// Two-level HSS account: top LMS_SHAKE_M24_H10, bottom LMS_SHAKE_M24_H5, LMOTS_SHAKE_N24_W1.
#[starknet::contract]
pub mod StdHssW1Account {
    use pqbench_lms::hss::{HssState, TAG_NORMAL, TAG_SWITCH, validate_normal, validate_switch};
    use pqbench_lms::params::{ShakeH10W1, ShakeH5W1};
    use starknet::account::Call;
    use starknet::storage::{StoragePointerReadAccess, StoragePointerWriteAccess};

    #[storage]
    struct Storage {
        top_id: felt252,
        top_root: felt252,
        child_id: felt252,
        child_root: felt252,
        next_index: u64,
    }

    /// Stores the top-level LMS public key `(I, T[1])`. No bottom tree is active until the
    /// first switch.
    #[constructor]
    fn constructor(ref self: ContractState, top_id: felt252, top_root: felt252) {
        self.top_id.write(top_id);
        self.top_root.write(top_root);
    }

    #[abi(embed_v0)]
    impl StdHssImpl of super::IStdHssAccount<ContractState> {
        fn validate(ref self: ContractState, calls: Array<Call>) -> felt252 {
            let tx_info = starknet::get_tx_info().unbox();
            let mut sig = tx_info.signature;
            let tag = match sig.pop_front() {
                Some(t) => *t,
                None => panic!("invalid signature length"),
            };
            let state = HssState {
                child_id: self.child_id.read(),
                child_root: self.child_root.read(),
                next_index: self.next_index.read(),
            };
            if tag == TAG_NORMAL {
                let new = validate_normal::<ShakeH5W1>(state, tx_info.transaction_hash, sig);
                self.next_index.write(new.next_index);
            } else if tag == TAG_SWITCH {
                let new = validate_switch::<
                    ShakeH10W1, ShakeH5W1,
                >(self.top_id.read(), self.top_root.read(), state, tx_info.transaction_hash, sig);
                self.child_id.write(new.child_id);
                self.child_root.write(new.child_root);
                self.next_index.write(new.next_index);
            } else {
                panic!("unknown signature type");
            }
            starknet::VALIDATED
        }

        fn hss_state(self: @ContractState) -> HssState {
            HssState {
                child_id: self.child_id.read(),
                child_root: self.child_root.read(),
                next_index: self.next_index.read(),
            }
        }
    }
}

/// Ground ratchet account (`pqbench_lms::ground`): the W1 ratchet with a signer-chosen
/// 8-byte message field and a cap on chain steps, fixed at deployment.
#[starknet::contract]
pub mod StdRatchetW1GroundAccount {
    use pqbench_lms::ground::validate_ground;
    use pqbench_lms::ratchet::RatchetKey;
    use starknet::account::Call;
    use starknet::storage::{StoragePointerReadAccess, StoragePointerWriteAccess};

    #[storage]
    struct Storage {
        id: felt252,
        root: felt252,
        max_steps: u32,
    }

    /// Stores slot 0's LMS public key `(I, T[1])` and the chain-step cap.
    #[constructor]
    fn constructor(ref self: ContractState, id: felt252, root: felt252, max_steps: u32) {
        self.id.write(id);
        self.root.write(root);
        self.max_steps.write(max_steps);
    }

    #[abi(embed_v0)]
    impl StdRatchetImpl of super::IStdRatchetAccount<ContractState> {
        fn validate(ref self: ContractState, calls: Array<Call>) -> felt252 {
            let tx_info = starknet::get_tx_info().unbox();
            let key = RatchetKey { id: self.id.read(), root: self.root.read() };
            let next = validate_ground(
                key, tx_info.transaction_hash, tx_info.signature, self.max_steps.read(),
            );
            self.id.write(next.id);
            self.root.write(next.root);
            starknet::VALIDATED
        }

        fn ratchet_key(self: @ContractState) -> RatchetKey {
            RatchetKey { id: self.id.read(), root: self.root.read() }
        }
    }
}
