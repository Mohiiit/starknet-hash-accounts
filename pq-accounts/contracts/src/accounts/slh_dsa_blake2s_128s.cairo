//! SLH-DSA-128s BLAKE2s account contract (NON-STANDARD hash backend).
//!
//! This account stores the 2-felt public key `[PK.seed, PK.root]` and expects the 491-felt
//! signature layout of `pqbench_slh_dsa` (one 16-byte value per felt). It is the FIPS 205
//! SLH-DSA-128s construction with BLAKE2s-256 in place of SHA-256, so the off-chain signer
//! must use the matching BLAKE2s backend. Not a standard scheme.
#[starknet::contract(account)]
pub mod SlhDsaBlake2s128sAccount {
    use pqbench_slh_dsa::SlhDsaBlake2s128sVerifier;
    use crate::utils::account::PqAccountComponent;

    component!(path: PqAccountComponent, storage: account, event: AccountEvent);

    #[abi(embed_v0)]
    impl AccountImpl =
        PqAccountComponent::AccountImpl<ContractState, SlhDsaBlake2s128sVerifier>;
    #[abi(embed_v0)]
    impl DeployableImpl =
        PqAccountComponent::DeployableImpl<ContractState, SlhDsaBlake2s128sVerifier>;
    #[abi(embed_v0)]
    impl PublicKeyImpl = PqAccountComponent::PublicKeyImpl<ContractState>;

    impl InternalImpl = PqAccountComponent::InternalImpl<ContractState>;

    #[storage]
    struct Storage {
        #[substorage(v0)]
        account: PqAccountComponent::Storage,
    }

    #[event]
    #[derive(Drop, starknet::Event)]
    enum Event {
        #[flat]
        AccountEvent: PqAccountComponent::Event,
    }

    /// Initializes the account with the 2-felt public key `[PK.seed, PK.root]`.
    #[constructor]
    fn constructor(ref self: ContractState, public_key: Array<felt252>) {
        self.account.initializer(public_key);
    }
}
