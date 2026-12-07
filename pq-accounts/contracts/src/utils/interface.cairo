//! Shared interfaces and interface identifiers for the account contracts.
//!
//! The traits mirror the Starknet account surface used by SNIP-6 and the protocol-level
//! deployment and declaration hooks. Public-key accessors are split by key layout so
//! single-felt and array-encoded accounts can expose natural return types.

use starknet::account::Call;

/// SRC5 interface identifier used by Starknet account tooling for interface detection.
pub const ISRC5_ID: felt252 = 0x3f918d17e5ee77373b56385708f855659a07f75997f365cf87748628532a055;

/// SNIP-6 account interface identifier.
pub const ISRC6_ID: felt252 = 0x2ceccef7f994940b3962a6c67e0ba4fcd37df7d131417c604f91e03caecc1cd;

/// Common account entrypoints for invoke, declare, signature checks, and SRC5 detection.
#[starknet::interface]
pub trait IPqAccount<TState> {
    /// Executes calls forwarded by the account after protocol validation succeeds.
    fn __execute__(self: @TState, calls: Array<Call>);

    /// Validates an invoke transaction using the current transaction hash and signature.
    fn __validate__(self: @TState, calls: Array<Call>) -> felt252;

    /// Validates a declare transaction using the current transaction hash and signature.
    fn __validate_declare__(self: @TState, class_hash: felt252) -> felt252;

    /// Verifies a signature for an arbitrary hash using the account verifier.
    fn is_valid_signature(self: @TState, hash: felt252, signature: Array<felt252>) -> felt252;

    /// Reports support for SRC5 and SNIP-6 account interfaces.
    fn supports_interface(self: @TState, interface_id: felt252) -> bool;
}

/// Deploy-account validation for accounts whose constructor key is a single felt.
#[starknet::interface]
pub trait ISingleFeltDeployable<TState> {
    /// Validates a deploy-account transaction for single-felt-key accounts.
    fn __validate_deploy__(
        self: @TState, class_hash: felt252, contract_address_salt: felt252, public_key: felt252,
    ) -> felt252;
}

/// Deploy-account validation for accounts whose constructor key is an array of felts.
#[starknet::interface]
pub trait IFeltArrayDeployable<TState> {
    /// Validates a deploy-account transaction for array-key accounts.
    fn __validate_deploy__(
        self: @TState,
        class_hash: felt252,
        contract_address_salt: felt252,
        public_key: Array<felt252>,
    ) -> felt252;
}

/// Public-key reader for single-felt-key accounts.
#[starknet::interface]
pub trait ISingleFeltPublicKey<TState> {
    /// Returns the public key felt used by the account verifier.
    fn get_public_key(self: @TState) -> felt252;
}

/// Public-key reader for array-key accounts.
#[starknet::interface]
pub trait IFeltArrayPublicKey<TState> {
    /// Returns the public key felts used by the account verifier.
    fn get_public_key(self: @TState) -> Array<felt252>;
}

/// Protocol and SNIP-6 entrypoints of the stateful ratchet account. Validation writes the
/// next ratchet state, so the validation entrypoints take `ref self`.
#[starknet::interface]
pub trait IRatchetAccount<TState> {
    /// Executes calls forwarded by the account after protocol validation succeeds.
    fn __execute__(self: @TState, calls: Array<Call>);

    /// Validates an invoke transaction and moves the ratchet to the signed next slot (a
    /// ratchet signature), or retires the ratchet (a backup signature on a rotation).
    fn __validate__(ref self: TState, calls: Array<Call>) -> felt252;

    /// Validates a declare transaction with a ratchet signature and moves the ratchet.
    fn __validate_declare__(ref self: TState, class_hash: felt252) -> felt252;

    /// Validates a deploy-account transaction with a ratchet signature from slot 0, after the
    /// constructor has stored the key, and moves the ratchet to slot 1.
    fn __validate_deploy__(
        ref self: TState,
        class_hash: felt252,
        contract_address_salt: felt252,
        id: felt252,
        root: felt252,
        backup_seed: felt252,
        backup_root: felt252,
    ) -> felt252;

    /// Verifies an off-chain message signature `[TAG_MESSAGE, SLH-DSA signature]` made by
    /// the backup key over the domain-separated digest of `hash`. Never accepts a ratchet or
    /// transaction signature.
    fn is_valid_signature(self: @TState, hash: felt252, signature: Array<felt252>) -> felt252;

    /// Reports support for SRC5 and SNIP-6 account interfaces.
    fn supports_interface(self: @TState, interface_id: felt252) -> bool;
}

/// Ratchet key management: state readers and the backup-only rotation.
#[starknet::interface]
pub trait IRatchetKeys<TState> {
    /// The root of the current slot and the slot number (`RETIRED_SLOT` when retired).
    fn ratchet_state(self: @TState) -> pqbench_hss::ratchet::RatchetState;

    /// The current ratchet identifier `I`; its top 32 bits are the epoch.
    fn ratchet_id(self: @TState) -> felt252;

    /// The SLH-DSA-128s BLAKE2s backup key `[PK.seed, PK.root]`.
    fn backup_key(self: @TState) -> Array<felt252>;

    /// The digest the backup key signs for an off-chain message `hash` on this account.
    fn message_digest(self: @TState, hash: felt252) -> felt252;

    /// Installs a new ratchet `(id, root)` at slot 0. Requires the account itself as the
    /// caller and a retired ratchet, which only a backup-key signature leaves in validate.
    /// The epoch of `id` must be strictly higher than the current one, and `id` and `root`
    /// must be below 2^128.
    fn rotate_ratchet(ref self: TState, id: felt252, root: felt252);
}
