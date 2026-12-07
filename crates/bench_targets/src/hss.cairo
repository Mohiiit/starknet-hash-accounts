//! Stateful hash-based accounts: two-level HSS (RFC 8554 structure, BLAKE2s, n = 16,
//! NON-STANDARD) with the verified bottom-level key cached in storage, a strictly
//! increasing leaf index, and a stateless SLH-DSA-128s BLAKE2s backup key that can only
//! rotate the HSS key.
//!
//! One contract per parameter set (`pqbench_hss::params`). Every contract exposes
//! [`IHssAccount`]: `validate` writes the new leaf index (and, on a subtree switch, the new
//! bottom key), so it takes `ref self`.
//!
//! Signature forms (first felt is the tag): `0` normal and `1` switch, laid out in
//! `pqbench_hss::account`; `2` backup, `[2, SLH-DSA signature (491 felts)]` on the
//! transaction hash, accepted only for a transaction whose single call is this account's
//! `rotate_hss_key`.

use pqbench_hss::account::HssState;
use starknet::account::Call;

/// The stateful account surface.
#[starknet::interface]
pub trait IHssAccount<TState> {
    /// Validates the current transaction's signature for `calls` and records the leaf it
    /// used. Returns `VALIDATED` or panics with the reason.
    fn validate(ref self: TState, calls: Array<Call>) -> felt252;
    /// The cached bottom key and the lowest leaf index still accepted.
    fn hss_state(self: @TState) -> HssState;
    /// Installs a new top key `(top_id, top_root)` and resets the leaf index. Callable only
    /// by the account itself: a transaction signed with the backup key, or one signed with
    /// the HSS key that calls the account.
    fn rotate_hss_key(ref self: TState, top_id: felt252, top_root: felt252);
}

/// Signature tag of a backup-key signature.
pub const TAG_BACKUP: felt252 = 2;

#[starknet::contract]
pub mod HssLmots4H10Account {
    use pqbench_hss::account::{HssState, TAG_NORMAL, TAG_SWITCH, validate_normal, validate_switch};
    use pqbench_hss::params::Lmots4H10;
    use pqbench_slh_dsa::SlhDsaBlake2s128sVerifier;
    use starknet::account::Call;
    use starknet::storage::{StoragePointerReadAccess, StoragePointerWriteAccess};
    use super::TAG_BACKUP;

    #[storage]
    struct Storage {
        top_id: felt252,
        top_root: felt252,
        child_id: felt252,
        child_root: felt252,
        next_index: u64,
        backup_seed: felt252,
        backup_root: felt252,
    }

    /// Stores the HSS top key `(top_id, top_root)` and the SLH-DSA-128s BLAKE2s backup key
    /// `(backup_seed, backup_root)`. No bottom tree is active until the first switch.
    #[constructor]
    fn constructor(
        ref self: ContractState,
        top_id: felt252,
        top_root: felt252,
        backup_seed: felt252,
        backup_root: felt252,
    ) {
        self.top_id.write(top_id);
        self.top_root.write(top_root);
        self.backup_seed.write(backup_seed);
        self.backup_root.write(backup_root);
    }

    #[abi(embed_v0)]
    impl HssAccountImpl of super::IHssAccount<ContractState> {
        fn validate(ref self: ContractState, calls: Array<Call>) -> felt252 {
            let tx_info = starknet::get_tx_info().unbox();
            let mut sig = tx_info.signature;
            let tag = match sig.pop_front() {
                Some(t) => *t,
                None => panic!("invalid signature length"),
            };
            if tag == TAG_NORMAL {
                let state = HssState {
                    child_id: self.child_id.read(),
                    child_root: self.child_root.read(),
                    next_index: self.next_index.read(),
                };
                let new = validate_normal::<Lmots4H10>(state, tx_info.transaction_hash, sig);
                self.next_index.write(new.next_index);
            } else if tag == TAG_SWITCH {
                let state = HssState {
                    child_id: self.child_id.read(),
                    child_root: self.child_root.read(),
                    next_index: self.next_index.read(),
                };
                let new = validate_switch::<
                    Lmots4H10,
                >(self.top_id.read(), self.top_root.read(), state, tx_info.transaction_hash, sig);
                self.child_id.write(new.child_id);
                self.child_root.write(new.child_root);
                self.next_index.write(new.next_index);
            } else if tag == TAG_BACKUP {
                let this = starknet::get_contract_address();
                assert!(
                    calls.len() == 1
                        && *calls.at(0).to == this
                        && *calls.at(0).selector == selector!("rotate_hss_key"),
                    "backup key only rotates",
                );
                let public_key = array![self.backup_seed.read(), self.backup_root.read()];
                let valid = SlhDsaBlake2s128sVerifier::verify(
                    tx_info.transaction_hash, public_key.span(), sig,
                );
                assert!(valid, "invalid backup signature");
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

        fn rotate_hss_key(ref self: ContractState, top_id: felt252, top_root: felt252) {
            assert!(
                starknet::get_caller_address() == starknet::get_contract_address(),
                "only the account itself",
            );
            self.top_id.write(top_id);
            self.top_root.write(top_root);
            self.child_id.write(0);
            self.child_root.write(0);
            self.next_index.write(0);
        }
    }
}

#[starknet::contract]
pub mod HssWotsc4H10Account {
    use pqbench_hss::account::{HssState, TAG_NORMAL, TAG_SWITCH, validate_normal, validate_switch};
    use pqbench_hss::params::Wotsc4H10;
    use pqbench_slh_dsa::SlhDsaBlake2s128sVerifier;
    use starknet::account::Call;
    use starknet::storage::{StoragePointerReadAccess, StoragePointerWriteAccess};
    use super::TAG_BACKUP;

    #[storage]
    struct Storage {
        top_id: felt252,
        top_root: felt252,
        child_id: felt252,
        child_root: felt252,
        next_index: u64,
        backup_seed: felt252,
        backup_root: felt252,
    }

    /// Stores the HSS top key `(top_id, top_root)` and the SLH-DSA-128s BLAKE2s backup key
    /// `(backup_seed, backup_root)`. No bottom tree is active until the first switch.
    #[constructor]
    fn constructor(
        ref self: ContractState,
        top_id: felt252,
        top_root: felt252,
        backup_seed: felt252,
        backup_root: felt252,
    ) {
        self.top_id.write(top_id);
        self.top_root.write(top_root);
        self.backup_seed.write(backup_seed);
        self.backup_root.write(backup_root);
    }

    #[abi(embed_v0)]
    impl HssAccountImpl of super::IHssAccount<ContractState> {
        fn validate(ref self: ContractState, calls: Array<Call>) -> felt252 {
            let tx_info = starknet::get_tx_info().unbox();
            let mut sig = tx_info.signature;
            let tag = match sig.pop_front() {
                Some(t) => *t,
                None => panic!("invalid signature length"),
            };
            if tag == TAG_NORMAL {
                let state = HssState {
                    child_id: self.child_id.read(),
                    child_root: self.child_root.read(),
                    next_index: self.next_index.read(),
                };
                let new = validate_normal::<Wotsc4H10>(state, tx_info.transaction_hash, sig);
                self.next_index.write(new.next_index);
            } else if tag == TAG_SWITCH {
                let state = HssState {
                    child_id: self.child_id.read(),
                    child_root: self.child_root.read(),
                    next_index: self.next_index.read(),
                };
                let new = validate_switch::<
                    Wotsc4H10,
                >(self.top_id.read(), self.top_root.read(), state, tx_info.transaction_hash, sig);
                self.child_id.write(new.child_id);
                self.child_root.write(new.child_root);
                self.next_index.write(new.next_index);
            } else if tag == TAG_BACKUP {
                let this = starknet::get_contract_address();
                assert!(
                    calls.len() == 1
                        && *calls.at(0).to == this
                        && *calls.at(0).selector == selector!("rotate_hss_key"),
                    "backup key only rotates",
                );
                let public_key = array![self.backup_seed.read(), self.backup_root.read()];
                let valid = SlhDsaBlake2s128sVerifier::verify(
                    tx_info.transaction_hash, public_key.span(), sig,
                );
                assert!(valid, "invalid backup signature");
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

        fn rotate_hss_key(ref self: ContractState, top_id: felt252, top_root: felt252) {
            assert!(
                starknet::get_caller_address() == starknet::get_contract_address(),
                "only the account itself",
            );
            self.top_id.write(top_id);
            self.top_root.write(top_root);
            self.child_id.write(0);
            self.child_root.write(0);
            self.next_index.write(0);
        }
    }
}

#[starknet::contract]
pub mod HssWotsc2H10Account {
    use pqbench_hss::account::{HssState, TAG_NORMAL, TAG_SWITCH, validate_normal, validate_switch};
    use pqbench_hss::params::Wotsc2H10;
    use pqbench_slh_dsa::SlhDsaBlake2s128sVerifier;
    use starknet::account::Call;
    use starknet::storage::{StoragePointerReadAccess, StoragePointerWriteAccess};
    use super::TAG_BACKUP;

    #[storage]
    struct Storage {
        top_id: felt252,
        top_root: felt252,
        child_id: felt252,
        child_root: felt252,
        next_index: u64,
        backup_seed: felt252,
        backup_root: felt252,
    }

    /// Stores the HSS top key `(top_id, top_root)` and the SLH-DSA-128s BLAKE2s backup key
    /// `(backup_seed, backup_root)`. No bottom tree is active until the first switch.
    #[constructor]
    fn constructor(
        ref self: ContractState,
        top_id: felt252,
        top_root: felt252,
        backup_seed: felt252,
        backup_root: felt252,
    ) {
        self.top_id.write(top_id);
        self.top_root.write(top_root);
        self.backup_seed.write(backup_seed);
        self.backup_root.write(backup_root);
    }

    #[abi(embed_v0)]
    impl HssAccountImpl of super::IHssAccount<ContractState> {
        fn validate(ref self: ContractState, calls: Array<Call>) -> felt252 {
            let tx_info = starknet::get_tx_info().unbox();
            let mut sig = tx_info.signature;
            let tag = match sig.pop_front() {
                Some(t) => *t,
                None => panic!("invalid signature length"),
            };
            if tag == TAG_NORMAL {
                let state = HssState {
                    child_id: self.child_id.read(),
                    child_root: self.child_root.read(),
                    next_index: self.next_index.read(),
                };
                let new = validate_normal::<Wotsc2H10>(state, tx_info.transaction_hash, sig);
                self.next_index.write(new.next_index);
            } else if tag == TAG_SWITCH {
                let state = HssState {
                    child_id: self.child_id.read(),
                    child_root: self.child_root.read(),
                    next_index: self.next_index.read(),
                };
                let new = validate_switch::<
                    Wotsc2H10,
                >(self.top_id.read(), self.top_root.read(), state, tx_info.transaction_hash, sig);
                self.child_id.write(new.child_id);
                self.child_root.write(new.child_root);
                self.next_index.write(new.next_index);
            } else if tag == TAG_BACKUP {
                let this = starknet::get_contract_address();
                assert!(
                    calls.len() == 1
                        && *calls.at(0).to == this
                        && *calls.at(0).selector == selector!("rotate_hss_key"),
                    "backup key only rotates",
                );
                let public_key = array![self.backup_seed.read(), self.backup_root.read()];
                let valid = SlhDsaBlake2s128sVerifier::verify(
                    tx_info.transaction_hash, public_key.span(), sig,
                );
                assert!(valid, "invalid backup signature");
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

        fn rotate_hss_key(ref self: ContractState, top_id: felt252, top_root: felt252) {
            assert!(
                starknet::get_caller_address() == starknet::get_contract_address(),
                "only the account itself",
            );
            self.top_id.write(top_id);
            self.top_root.write(top_root);
            self.child_id.write(0);
            self.child_root.write(0);
            self.next_index.write(0);
        }
    }
}

#[starknet::contract]
pub mod HssLmots2H10Account {
    use pqbench_hss::account::{HssState, TAG_NORMAL, TAG_SWITCH, validate_normal, validate_switch};
    use pqbench_hss::params::Lmots2H10;
    use pqbench_slh_dsa::SlhDsaBlake2s128sVerifier;
    use starknet::account::Call;
    use starknet::storage::{StoragePointerReadAccess, StoragePointerWriteAccess};
    use super::TAG_BACKUP;

    #[storage]
    struct Storage {
        top_id: felt252,
        top_root: felt252,
        child_id: felt252,
        child_root: felt252,
        next_index: u64,
        backup_seed: felt252,
        backup_root: felt252,
    }

    /// Stores the HSS top key `(top_id, top_root)` and the SLH-DSA-128s BLAKE2s backup key
    /// `(backup_seed, backup_root)`. No bottom tree is active until the first switch.
    #[constructor]
    fn constructor(
        ref self: ContractState,
        top_id: felt252,
        top_root: felt252,
        backup_seed: felt252,
        backup_root: felt252,
    ) {
        self.top_id.write(top_id);
        self.top_root.write(top_root);
        self.backup_seed.write(backup_seed);
        self.backup_root.write(backup_root);
    }

    #[abi(embed_v0)]
    impl HssAccountImpl of super::IHssAccount<ContractState> {
        fn validate(ref self: ContractState, calls: Array<Call>) -> felt252 {
            let tx_info = starknet::get_tx_info().unbox();
            let mut sig = tx_info.signature;
            let tag = match sig.pop_front() {
                Some(t) => *t,
                None => panic!("invalid signature length"),
            };
            if tag == TAG_NORMAL {
                let state = HssState {
                    child_id: self.child_id.read(),
                    child_root: self.child_root.read(),
                    next_index: self.next_index.read(),
                };
                let new = validate_normal::<Lmots2H10>(state, tx_info.transaction_hash, sig);
                self.next_index.write(new.next_index);
            } else if tag == TAG_SWITCH {
                let state = HssState {
                    child_id: self.child_id.read(),
                    child_root: self.child_root.read(),
                    next_index: self.next_index.read(),
                };
                let new = validate_switch::<
                    Lmots2H10,
                >(self.top_id.read(), self.top_root.read(), state, tx_info.transaction_hash, sig);
                self.child_id.write(new.child_id);
                self.child_root.write(new.child_root);
                self.next_index.write(new.next_index);
            } else if tag == TAG_BACKUP {
                let this = starknet::get_contract_address();
                assert!(
                    calls.len() == 1
                        && *calls.at(0).to == this
                        && *calls.at(0).selector == selector!("rotate_hss_key"),
                    "backup key only rotates",
                );
                let public_key = array![self.backup_seed.read(), self.backup_root.read()];
                let valid = SlhDsaBlake2s128sVerifier::verify(
                    tx_info.transaction_hash, public_key.span(), sig,
                );
                assert!(valid, "invalid backup signature");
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

        fn rotate_hss_key(ref self: ContractState, top_id: felt252, top_root: felt252) {
            assert!(
                starknet::get_caller_address() == starknet::get_contract_address(),
                "only the account itself",
            );
            self.top_id.write(top_id);
            self.top_root.write(top_root);
            self.child_id.write(0);
            self.child_root.write(0);
            self.next_index.write(0);
        }
    }
}

#[starknet::contract]
pub mod HssWotsc4H10B6Account {
    use pqbench_hss::account::{HssState, TAG_NORMAL, TAG_SWITCH, validate_normal, validate_switch};
    use pqbench_hss::params::Wotsc4H10B6;
    use pqbench_slh_dsa::SlhDsaBlake2s128sVerifier;
    use starknet::account::Call;
    use starknet::storage::{StoragePointerReadAccess, StoragePointerWriteAccess};
    use super::TAG_BACKUP;

    #[storage]
    struct Storage {
        top_id: felt252,
        top_root: felt252,
        child_id: felt252,
        child_root: felt252,
        next_index: u64,
        backup_seed: felt252,
        backup_root: felt252,
    }

    /// Stores the HSS top key `(top_id, top_root)` and the SLH-DSA-128s BLAKE2s backup key
    /// `(backup_seed, backup_root)`. No bottom tree is active until the first switch.
    #[constructor]
    fn constructor(
        ref self: ContractState,
        top_id: felt252,
        top_root: felt252,
        backup_seed: felt252,
        backup_root: felt252,
    ) {
        self.top_id.write(top_id);
        self.top_root.write(top_root);
        self.backup_seed.write(backup_seed);
        self.backup_root.write(backup_root);
    }

    #[abi(embed_v0)]
    impl HssAccountImpl of super::IHssAccount<ContractState> {
        fn validate(ref self: ContractState, calls: Array<Call>) -> felt252 {
            let tx_info = starknet::get_tx_info().unbox();
            let mut sig = tx_info.signature;
            let tag = match sig.pop_front() {
                Some(t) => *t,
                None => panic!("invalid signature length"),
            };
            if tag == TAG_NORMAL {
                let state = HssState {
                    child_id: self.child_id.read(),
                    child_root: self.child_root.read(),
                    next_index: self.next_index.read(),
                };
                let new = validate_normal::<Wotsc4H10B6>(state, tx_info.transaction_hash, sig);
                self.next_index.write(new.next_index);
            } else if tag == TAG_SWITCH {
                let state = HssState {
                    child_id: self.child_id.read(),
                    child_root: self.child_root.read(),
                    next_index: self.next_index.read(),
                };
                let new = validate_switch::<
                    Wotsc4H10B6,
                >(self.top_id.read(), self.top_root.read(), state, tx_info.transaction_hash, sig);
                self.child_id.write(new.child_id);
                self.child_root.write(new.child_root);
                self.next_index.write(new.next_index);
            } else if tag == TAG_BACKUP {
                let this = starknet::get_contract_address();
                assert!(
                    calls.len() == 1
                        && *calls.at(0).to == this
                        && *calls.at(0).selector == selector!("rotate_hss_key"),
                    "backup key only rotates",
                );
                let public_key = array![self.backup_seed.read(), self.backup_root.read()];
                let valid = SlhDsaBlake2s128sVerifier::verify(
                    tx_info.transaction_hash, public_key.span(), sig,
                );
                assert!(valid, "invalid backup signature");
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

        fn rotate_hss_key(ref self: ContractState, top_id: felt252, top_root: felt252) {
            assert!(
                starknet::get_caller_address() == starknet::get_contract_address(),
                "only the account itself",
            );
            self.top_id.write(top_id);
            self.top_root.write(top_root);
            self.child_id.write(0);
            self.child_root.write(0);
            self.next_index.write(0);
        }
    }
}

#[starknet::contract]
pub mod HssWotsc2H8Account {
    use pqbench_hss::account::{HssState, TAG_NORMAL, TAG_SWITCH, validate_normal, validate_switch};
    use pqbench_hss::params::Wotsc2H8;
    use pqbench_slh_dsa::SlhDsaBlake2s128sVerifier;
    use starknet::account::Call;
    use starknet::storage::{StoragePointerReadAccess, StoragePointerWriteAccess};
    use super::TAG_BACKUP;

    #[storage]
    struct Storage {
        top_id: felt252,
        top_root: felt252,
        child_id: felt252,
        child_root: felt252,
        next_index: u64,
        backup_seed: felt252,
        backup_root: felt252,
    }

    /// Stores the HSS top key `(top_id, top_root)` and the SLH-DSA-128s BLAKE2s backup key
    /// `(backup_seed, backup_root)`. No bottom tree is active until the first switch.
    #[constructor]
    fn constructor(
        ref self: ContractState,
        top_id: felt252,
        top_root: felt252,
        backup_seed: felt252,
        backup_root: felt252,
    ) {
        self.top_id.write(top_id);
        self.top_root.write(top_root);
        self.backup_seed.write(backup_seed);
        self.backup_root.write(backup_root);
    }

    #[abi(embed_v0)]
    impl HssAccountImpl of super::IHssAccount<ContractState> {
        fn validate(ref self: ContractState, calls: Array<Call>) -> felt252 {
            let tx_info = starknet::get_tx_info().unbox();
            let mut sig = tx_info.signature;
            let tag = match sig.pop_front() {
                Some(t) => *t,
                None => panic!("invalid signature length"),
            };
            if tag == TAG_NORMAL {
                let state = HssState {
                    child_id: self.child_id.read(),
                    child_root: self.child_root.read(),
                    next_index: self.next_index.read(),
                };
                let new = validate_normal::<Wotsc2H8>(state, tx_info.transaction_hash, sig);
                self.next_index.write(new.next_index);
            } else if tag == TAG_SWITCH {
                let state = HssState {
                    child_id: self.child_id.read(),
                    child_root: self.child_root.read(),
                    next_index: self.next_index.read(),
                };
                let new = validate_switch::<
                    Wotsc2H8,
                >(self.top_id.read(), self.top_root.read(), state, tx_info.transaction_hash, sig);
                self.child_id.write(new.child_id);
                self.child_root.write(new.child_root);
                self.next_index.write(new.next_index);
            } else if tag == TAG_BACKUP {
                let this = starknet::get_contract_address();
                assert!(
                    calls.len() == 1
                        && *calls.at(0).to == this
                        && *calls.at(0).selector == selector!("rotate_hss_key"),
                    "backup key only rotates",
                );
                let public_key = array![self.backup_seed.read(), self.backup_root.read()];
                let valid = SlhDsaBlake2s128sVerifier::verify(
                    tx_info.transaction_hash, public_key.span(), sig,
                );
                assert!(valid, "invalid backup signature");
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

        fn rotate_hss_key(ref self: ContractState, top_id: felt252, top_root: felt252) {
            assert!(
                starknet::get_caller_address() == starknet::get_contract_address(),
                "only the account itself",
            );
            self.top_id.write(top_id);
            self.top_root.write(top_root);
            self.child_id.write(0);
            self.child_root.write(0);
            self.next_index.write(0);
        }
    }
}

/// The ratchet account surface (see `pqbench_hss::ratchet`).
#[starknet::interface]
pub trait IRatchetAccount<TState> {
    /// Validates the current transaction's signature for `calls` and moves the ratchet to the
    /// signed next slot. Returns `VALIDATED` or panics with the reason.
    fn validate(ref self: TState, calls: Array<Call>) -> felt252;
    /// The current slot root and slot number.
    fn ratchet_state(self: @TState) -> pqbench_hss::ratchet::RatchetState;
    /// Installs a new ratchet `(id, root)` at slot 0. Requires the account itself as the
    /// caller and a retired ratchet, which only a backup-key signature leaves in validate, so
    /// a transaction signed with the ratchet key cannot rotate. The epoch of `id` must be
    /// strictly higher than the current one, and `id` and `root` must be below 2^128.
    fn rotate_ratchet(ref self: TState, id: felt252, root: felt252);
}

/// The chain-held BLAKE2s ratchet account: one WOTS+C key per transaction, each signature
/// naming the next slot of 8 keys, with an SLH-DSA-128s BLAKE2s backup that can only rotate.
/// Signatures of 38 felts are ratchet signatures; `[2, SLH-DSA signature]` is the backup.
/// A backup signature retires the ratchet in validate; its single call, `rotate_ratchet`,
/// then installs the next epoch's key.
#[starknet::contract]
pub mod RatchetAccount {
    use pqbench_hss::ratchet::{
        RATCHET_SIG_FELTS, RETIRED_SLOT, RatchetState, check_rotation, epoch, pack, unpack,
        validate_ratchet,
    };
    use pqbench_slh_dsa::SlhDsaBlake2s128sVerifier;
    use starknet::account::Call;
    use starknet::storage::{StoragePointerReadAccess, StoragePointerWriteAccess};
    use super::TAG_BACKUP;

    #[storage]
    struct Storage {
        id: felt252,
        state: felt252,
        backup_seed: felt252,
        backup_root: felt252,
    }

    /// Stores the ratchet identifier, the root of slot 0, and the SLH-DSA-128s BLAKE2s backup
    /// key `(backup_seed, backup_root)`. `id` and `root` must be below 2^128.
    #[constructor]
    fn constructor(
        ref self: ContractState,
        id: felt252,
        root: felt252,
        backup_seed: felt252,
        backup_root: felt252,
    ) {
        let _ = epoch(id);
        assert!(pqbench_hss::lms::decode(root).is_some(), "invalid value encoding");
        self.id.write(id);
        self.state.write(pack(RatchetState { root, slot: 0 }));
        self.backup_seed.write(backup_seed);
        self.backup_root.write(backup_root);
    }

    #[abi(embed_v0)]
    impl RatchetAccountImpl of super::IRatchetAccount<ContractState> {
        fn validate(ref self: ContractState, calls: Array<Call>) -> felt252 {
            let tx_info = starknet::get_tx_info().unbox();
            let sig = tx_info.signature;
            if sig.len() == RATCHET_SIG_FELTS {
                let next = validate_ratchet(
                    self.id.read(), unpack(self.state.read()), tx_info.transaction_hash, sig,
                );
                self.state.write(pack(next));
            } else if sig.len() > 0 && *sig.at(0) == TAG_BACKUP {
                let this = starknet::get_contract_address();
                assert!(
                    calls.len() == 1
                        && *calls.at(0).to == this
                        && *calls.at(0).selector == selector!("rotate_ratchet"),
                    "backup key only rotates",
                );
                let public_key = array![self.backup_seed.read(), self.backup_root.read()];
                let valid = SlhDsaBlake2s128sVerifier::verify(
                    tx_info.transaction_hash, public_key.span(), sig.slice(1, sig.len() - 1),
                );
                assert!(valid, "invalid backup signature");
                self.state.write(pack(RatchetState { root: 0, slot: RETIRED_SLOT }));
            } else {
                panic!("invalid signature length");
            }
            starknet::VALIDATED
        }

        fn ratchet_state(self: @ContractState) -> RatchetState {
            unpack(self.state.read())
        }

        fn rotate_ratchet(ref self: ContractState, id: felt252, root: felt252) {
            assert!(
                starknet::get_caller_address() == starknet::get_contract_address(),
                "only the account itself",
            );
            assert!(
                unpack(self.state.read()).slot == RETIRED_SLOT, "rotation needs a backup signature",
            );
            check_rotation(self.id.read(), id, root);
            self.id.write(id);
            self.state.write(pack(RatchetState { root, slot: 0 }));
        }
    }
}
