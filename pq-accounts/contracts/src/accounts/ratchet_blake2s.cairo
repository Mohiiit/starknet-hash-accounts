//! BLAKE2s ratchet account: a stateful hash-based SNIP-6 account (NON-STANDARD
//! instantiation) with a stateless SLH-DSA-128s BLAKE2s backup key.
//!
//! The account stores the ratchet identifier `I` (its top 32 bits are the epoch), the packed
//! ratchet state `(root, slot)` and the backup key `[PK.seed, PK.root]`. The ratchet logic is
//! [`pqbench_hss::ratchet`].
//!
//! Signature forms:
//! - **Ratchet**, 38 felts `[next_root, j, C, y[0..32], path[0..3]]`: one WOTS+C key of the
//!   current slot signs `tx_hash || next_root`. Accepted by `__validate__`,
//!   `__validate_declare__` and `__validate_deploy__`, each of which then stores
//!   `(next_root, slot + 1)`. Every validated transaction type therefore moves the slot.
//! - **Backup**, `[TAG_BACKUP, SLH-DSA signature]` (492 felts) on the transaction hash:
//!   accepted only by `__validate__`, only for a transaction whose single call is this
//!   account's `rotate_ratchet`. It retires the ratchet in validate; the execute phase then
//!   installs the next epoch's key at slot 0.
//! - **Off-chain message**, `[TAG_MESSAGE, SLH-DSA signature]` (492 felts): accepted only by
//!   `is_valid_signature`, and only over `poseidon(MESSAGE_DOMAIN, chain_id, account, hash)`.
//!
//! Domain separation. A transaction signature is an SLH-DSA signature on the transaction
//! hash itself; a message signature is an SLH-DSA signature on a Poseidon digest whose first
//! input is `MESSAGE_DOMAIN`. Starknet transaction hashes are Poseidon digests whose first
//! input is the transaction type (`'invoke'`, `'declare'`, `'deploy_account'`), so a
//! signature valid in one domain is valid in the other only on a Poseidon collision between
//! inputs with different first elements. The leading tag felt routes the two forms, and
//! `is_valid_signature` never accepts a ratchet signature, so off-chain signing never spends a
//! one-time key.

#[starknet::contract(account)]
pub mod RatchetBlake2sAccount {
    use core::poseidon::poseidon_hash_span;
    use pqbench_hss::lms::decode;
    use pqbench_hss::ratchet::{
        RATCHET_SIG_FELTS, RETIRED_SLOT, RatchetState, check_rotation, epoch, pack, unpack,
        validate_ratchet,
    };
    use pqbench_slh_dsa::SlhDsaBlake2s128sVerifier;
    use starknet::account::Call;
    use starknet::storage::{StoragePointerReadAccess, StoragePointerWriteAccess};
    use crate::utils::execution;
    use crate::utils::interface::{IRatchetAccount, IRatchetKeys};

    /// First felt of a backup-key transaction signature.
    pub const TAG_BACKUP: felt252 = 2;
    /// First felt of an off-chain message signature.
    pub const TAG_MESSAGE: felt252 = 3;
    /// Felts in an SLH-DSA-128s signature.
    pub const SLH_SIG_FELTS: u32 = 491;
    /// First Poseidon input of the digest an off-chain message signature signs.
    pub const MESSAGE_DOMAIN: felt252 = 'RATCHET_OFFCHAIN_MESSAGE_V1';
    /// Error when a backup signature carries anything but a single `rotate_ratchet` self-call.
    pub const BACKUP_ONLY_ROTATES: felt252 = 'Account: backup only rotates';

    #[storage]
    struct Storage {
        id: felt252,
        state: felt252,
        backup_seed: felt252,
        backup_root: felt252,
    }

    /// Stores the ratchet identifier `id`, the root of slot 0 and the SLH-DSA-128s BLAKE2s
    /// backup key `(backup_seed, backup_root)`. `id` and `root` must be below 2^128.
    #[constructor]
    fn constructor(
        ref self: ContractState,
        id: felt252,
        root: felt252,
        backup_seed: felt252,
        backup_root: felt252,
    ) {
        let _ = epoch(id);
        assert!(decode(root).is_some(), "invalid value encoding");
        self.id.write(id);
        self.state.write(pack(RatchetState { root, slot: 0 }));
        self.backup_seed.write(backup_seed);
        self.backup_root.write(backup_root);
    }

    #[abi(embed_v0)]
    impl AccountImpl of IRatchetAccount<ContractState> {
        fn __execute__(self: @ContractState, calls: Array<Call>) {
            execution::assert_protocol_caller();
            execution::assert_valid_tx_version();
            execution::execute_calls(calls.span());
        }

        fn __validate__(ref self: ContractState, calls: Array<Call>) -> felt252 {
            self.validate_transaction(calls.span(), true)
        }

        fn __validate_declare__(ref self: ContractState, class_hash: felt252) -> felt252 {
            let _ = class_hash;
            self.validate_transaction(array![].span(), false)
        }

        fn __validate_deploy__(
            ref self: ContractState,
            class_hash: felt252,
            contract_address_salt: felt252,
            id: felt252,
            root: felt252,
            backup_seed: felt252,
            backup_root: felt252,
        ) -> felt252 {
            let _ = (class_hash, contract_address_salt, id, root, backup_seed, backup_root);
            self.validate_transaction(array![].span(), false)
        }

        fn is_valid_signature(
            self: @ContractState, hash: felt252, signature: Array<felt252>,
        ) -> felt252 {
            let sig = signature.span();
            if sig.len() != SLH_SIG_FELTS + 1 || *sig.at(0) != TAG_MESSAGE {
                return 0;
            }
            execution::signature_result(
                SlhDsaBlake2s128sVerifier::verify(
                    self.digest(hash), self.read_backup_key().span(), sig.slice(1, SLH_SIG_FELTS),
                ),
            )
        }

        fn supports_interface(self: @ContractState, interface_id: felt252) -> bool {
            execution::supports_account_interface(interface_id)
        }
    }

    #[abi(embed_v0)]
    impl KeysImpl of IRatchetKeys<ContractState> {
        fn ratchet_state(self: @ContractState) -> RatchetState {
            unpack(self.state.read())
        }

        fn ratchet_id(self: @ContractState) -> felt252 {
            self.id.read()
        }

        fn backup_key(self: @ContractState) -> Array<felt252> {
            self.read_backup_key()
        }

        fn message_digest(self: @ContractState, hash: felt252) -> felt252 {
            self.digest(hash)
        }

        fn rotate_ratchet(ref self: ContractState, id: felt252, root: felt252) {
            assert(
                starknet::get_caller_address() == starknet::get_contract_address(),
                execution::INVALID_CALLER,
            );
            assert!(
                unpack(self.state.read()).slot == RETIRED_SLOT, "rotation needs a backup signature",
            );
            check_rotation(self.id.read(), id, root);
            self.id.write(id);
            self.state.write(pack(RatchetState { root, slot: 0 }));
        }
    }

    #[generate_trait]
    impl InternalImpl of InternalTrait {
        /// Checks the transaction signature and writes the new ratchet state. A 38-felt
        /// signature is a ratchet signature and moves the slot; with `allow_backup`, a backup
        /// signature on a single `rotate_ratchet` self-call retires the ratchet. Panics on
        /// anything else.
        fn validate_transaction(
            ref self: ContractState, calls: Span<Call>, allow_backup: bool,
        ) -> felt252 {
            let tx_info = starknet::get_tx_info().unbox();
            let sig = tx_info.signature;
            if sig.len() == RATCHET_SIG_FELTS {
                let next = validate_ratchet(
                    self.id.read(), unpack(self.state.read()), tx_info.transaction_hash, sig,
                );
                self.state.write(pack(next));
            } else if allow_backup && sig.len() == SLH_SIG_FELTS + 1 && *sig.at(0) == TAG_BACKUP {
                assert(
                    calls.len() == 1
                        && *calls.at(0).to == starknet::get_contract_address()
                        && *calls.at(0).selector == selector!("rotate_ratchet"),
                    BACKUP_ONLY_ROTATES,
                );
                execution::assert_valid_signature(
                    SlhDsaBlake2s128sVerifier::verify(
                        tx_info.transaction_hash,
                        self.read_backup_key().span(),
                        sig.slice(1, SLH_SIG_FELTS),
                    ),
                );
                self.state.write(pack(RatchetState { root: 0, slot: RETIRED_SLOT }));
            } else {
                core::panic_with_felt252(execution::INVALID_SIGNATURE);
            }
            starknet::VALIDATED
        }

        /// The domain-separated digest an off-chain message signature signs:
        /// `poseidon(MESSAGE_DOMAIN, chain_id, account address, hash)`.
        fn digest(self: @ContractState, hash: felt252) -> felt252 {
            let chain_id = starknet::get_tx_info().unbox().chain_id;
            let this: felt252 = starknet::get_contract_address().into();
            poseidon_hash_span(array![MESSAGE_DOMAIN, chain_id, this, hash].span())
        }

        /// The stored backup key `[PK.seed, PK.root]`.
        fn read_backup_key(self: @ContractState) -> Array<felt252> {
            array![self.backup_seed.read(), self.backup_root.read()]
        }
    }
}
