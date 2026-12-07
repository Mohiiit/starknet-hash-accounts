//! SLH-DSA-SHA2-128s account contract (standard FIPS 205).
//!
//! This account stores the 2-felt public key `[PK.seed, PK.root]` and expects the 491-felt
//! signature layout of `pqbench_slh_dsa` (one 16-byte value per felt). SHA-256 runs through
//! the `sha256_process_block` syscall.
#[starknet::contract(account)]
pub mod SlhDsaSha2128sAccount {
    use pqbench_slh_dsa::SlhDsaSha2128sVerifier;
    use crate::utils::account::PqAccountComponent;

    component!(path: PqAccountComponent, storage: account, event: AccountEvent);

    #[abi(embed_v0)]
    impl AccountImpl =
        PqAccountComponent::AccountImpl<ContractState, SlhDsaSha2128sVerifier>;
    #[abi(embed_v0)]
    impl DeployableImpl =
        PqAccountComponent::DeployableImpl<ContractState, SlhDsaSha2128sVerifier>;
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
