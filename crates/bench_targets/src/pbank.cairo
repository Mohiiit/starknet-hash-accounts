//! Poseidon key bank accounts (NON-STANDARD): one-time WOTS+C keys in banks of 1,024 under
//! a top tree, all over Starknet's Poseidon (`pqbench_poseidon_wots::bank`). Benchmark
//! accounts: no backup key, no off-chain signatures.
//!
//! Two ways to stop a key from being accepted twice:
//!
//! - Nonce-tied (`PBank4NonceAccount`, `PBank3NonceAccount`). The transaction nonce `n`
//!   picks bank `b = n / B` and the leaf `q = (n mod B) * K + (C mod K)`. The protocol
//!   accepts each nonce once, so the account writes nothing on a normal payment. The `K`
//!   keys of a nonce let the device re-sign a payment (a fee bump) with a fresh key. The
//!   nonce does not stop the device from signing two messages with ONE key; only the
//!   device's per-nonce counter does that (see `gen_pbank_forgery.py`).
//! - Indexed (`PBank4IndexAccount`): the literal "bank" design. The signature names its
//!   leaf, and the account stores the lowest leaf it still accepts, one write per payment.
//!
//! Signatures:
//!
//! ```text
//! normal (nonce-tied)  [C, y[0..P], path[0..H]]
//! normal (indexed)     [q, C, y[0..P], path[0..H]]
//! switch               [bank_root, C_top, y[0..P], path[0..H_TOP], <normal>]
//! ```
//!
//! A switch installs the next bank: top leaf `b` signs bank `b`'s root, then the normal
//! part signs the payment under it. The top message is fixed per bank, so re-signing a
//! switch repeats the same top signature and leaks nothing.

use starknet::account::Call;

/// "No bank installed yet": the first transaction must be a switch.
pub const NO_BANK: u64 = 0xffffffffffffffff;

/// The account surface shared by the bank accounts.
#[starknet::interface]
pub trait IPBankAccount<TState> {
    /// Validates the current transaction's signature. Returns `VALIDATED` or panics.
    fn validate(ref self: TState, calls: Array<Call>) -> felt252;
    /// The root of bank `b`, or 0 if it is not installed.
    fn bank_root(self: @TState, b: u64) -> felt252;
    /// The lowest global leaf still accepted (indexed accounts; 0 for nonce-tied ones).
    fn next_index(self: @TState) -> u64;
}

/// Bank `b = n / B` and offset `r = n mod B` of nonce `n`.
pub fn split_nonce<P, impl PP: pqbench_poseidon_wots::params::BankParams<P>>(
    nonce: felt252,
) -> (u64, u32) {
    let n: u64 = nonce.try_into().expect('nonce');
    let b_nz: NonZero<u64> = PP::B.try_into().unwrap();
    let (b, r) = DivRem::div_rem(n, b_nz);
    (b, r.try_into().unwrap())
}

/// Checks a normal nonce-tied payment signature under the installed `bank_root`.
pub fn check_normal<P, impl PP: pqbench_poseidon_wots::params::BankParams<P>>(
    seed: felt252, bank_root: felt252, b: u64, r: u32, tx_hash: felt252, sig: Span<felt252>,
) {
    let mut sig = sig;
    let root = pay_checked::<P>(seed, bank_root, b, r, tx_hash, ref sig);
    assert!(root == bank_root, "invalid signature");
}

/// Checks a switch signature for bank `b` and returns the bank root it installs.
pub fn check_switch<P, impl PP: pqbench_poseidon_wots::params::BankParams<P>>(
    seed: felt252, top_root: felt252, b: u64, r: u32, tx_hash: felt252, sig: Span<felt252>,
) -> felt252 {
    let mut sig = sig;
    let new_root = pqbench_poseidon_wots::bank::top_bank_root::<P>(seed, top_root, b, ref sig)
        .expect('invalid bank signature');
    let root = pay_checked::<P>(seed, new_root, b, r, tx_hash, ref sig);
    assert!(root == new_root, "invalid signature");
    new_root
}

/// The root a nonce-tied payment signature implies, for nonce offset `r` in bank `b`.
fn pay_checked<P, impl PP: pqbench_poseidon_wots::params::BankParams<P>>(
    seed: felt252, bank_root: felt252, b: u64, r: u32, tx_hash: felt252, ref sig: Span<felt252>,
) -> felt252 {
    let c = *sig.pop_front().unwrap();
    let j = pqbench_poseidon_wots::bank::spare_index::<P>(c).expect('invalid signature');
    let q = r * PP::K + j;
    pqbench_poseidon_wots::bank::pay_root::<P>(seed, bank_root, b, q, tx_hash, c, ref sig)
        .expect('invalid signature')
}

/// Indexed validation (fixed bank root, stored leaf index). Returns the new state
/// `(bank, root, next_index)`.
pub fn validate_indexed<P, impl PP: pqbench_poseidon_wots::params::BankParams<P>>(
    seed: felt252,
    top_root: felt252,
    bank: u64,
    bank_root: felt252,
    next_index: u64,
    tx_hash: felt252,
    sig: Span<felt252>,
) -> (u64, felt252, u64) {
    let mut sig = sig;
    let per_bank: u64 = PP::B * PP::K.into();
    if sig.len() == PP::NORMAL_LEN + 1 {
        assert!(bank != NO_BANK, "bank not installed");
        let (q, g) = read_leaf::<P>(ref sig, bank, per_bank);
        assert!(g >= next_index, "leaf index already used");
        let c = *sig.pop_front().unwrap();
        let root = pqbench_poseidon_wots::bank::pay_root::<
            P,
        >(seed, bank_root, bank, q, tx_hash, c, ref sig)
            .expect('invalid signature');
        assert!(root == bank_root, "invalid signature");
        (bank, bank_root, g + 1)
    } else if sig.len() == PP::SWITCH_LEN + 1 {
        let b = if bank == NO_BANK {
            0
        } else {
            bank + 1
        };
        let new_root = pqbench_poseidon_wots::bank::top_bank_root::<P>(seed, top_root, b, ref sig)
            .expect('invalid bank signature');
        let (q, g) = read_leaf::<P>(ref sig, b, per_bank);
        let c = *sig.pop_front().unwrap();
        let root = pqbench_poseidon_wots::bank::pay_root::<
            P,
        >(seed, new_root, b, q, tx_hash, c, ref sig)
            .expect('invalid signature');
        assert!(root == new_root, "invalid signature");
        (b, new_root, g + 1)
    } else {
        panic!("invalid signature length")
    }
}

/// Reads leaf `q` (below 2^H) and returns it with its global index `b * 2^H + q`.
fn read_leaf<P, impl PP: pqbench_poseidon_wots::params::BankParams<P>>(
    ref sig: Span<felt252>, b: u64, per_bank: u64,
) -> (u32, u64) {
    let q: u32 = (*sig.pop_front().unwrap()).try_into().expect('leaf index out of range');
    assert!(q.into() < per_bank, "leaf index out of range");
    (q, b * per_bank + q.into())
}

/// Checks that `seed` fits the 128 bits the tweak reserves for it.
pub fn check_seed(seed: felt252) {
    let _: u128 = seed.try_into().expect('seed must be below 2^128');
}

#[starknet::contract]
pub mod PBank4NonceAccount {
    use pqbench_poseidon_wots::params::{Pb4, Pb4Params};
    use starknet::account::Call;
    use starknet::storage::{
        Map, StorageMapReadAccess, StorageMapWriteAccess, StoragePointerReadAccess,
        StoragePointerWriteAccess,
    };
    use super::{check_normal, check_seed, check_switch, split_nonce};

    #[storage]
    struct Storage {
        seed: felt252,
        top_root: felt252,
        /// Root of each installed bank (0 if not installed).
        bank_roots: Map<u64, felt252>,
    }

    #[constructor]
    fn constructor(ref self: ContractState, seed: felt252, top_root: felt252) {
        check_seed(seed);
        self.seed.write(seed);
        self.top_root.write(top_root);
    }

    #[abi(embed_v0)]
    impl PBankAccountImpl of super::IPBankAccount<ContractState> {
        fn validate(ref self: ContractState, calls: Array<Call>) -> felt252 {
            let tx = starknet::get_tx_info().unbox();
            let (b, r) = split_nonce::<Pb4>(tx.nonce);
            let sig = tx.signature;
            if sig.len() == Pb4Params::NORMAL_LEN {
                let root = self.bank_roots.read(b);
                assert!(root != 0, "bank not installed");
                check_normal::<Pb4>(self.seed.read(), root, b, r, tx.transaction_hash, sig);
            } else if sig.len() == Pb4Params::SWITCH_LEN {
                assert!(self.bank_roots.read(b) == 0, "bank already installed");
                let root = check_switch::<
                    Pb4,
                >(self.seed.read(), self.top_root.read(), b, r, tx.transaction_hash, sig);
                self.bank_roots.write(b, root);
            } else {
                panic!("invalid signature length");
            }
            starknet::VALIDATED
        }

        fn bank_root(self: @ContractState, b: u64) -> felt252 {
            self.bank_roots.read(b)
        }

        fn next_index(self: @ContractState) -> u64 {
            0
        }
    }
}

#[starknet::contract]
pub mod PBank3NonceAccount {
    use pqbench_poseidon_wots::params::{Pb3, Pb3Params};
    use starknet::account::Call;
    use starknet::storage::{
        Map, StorageMapReadAccess, StorageMapWriteAccess, StoragePointerReadAccess,
        StoragePointerWriteAccess,
    };
    use super::{check_normal, check_seed, check_switch, split_nonce};

    #[storage]
    struct Storage {
        seed: felt252,
        top_root: felt252,
        /// Root of each installed bank (0 if not installed).
        bank_roots: Map<u64, felt252>,
    }

    #[constructor]
    fn constructor(ref self: ContractState, seed: felt252, top_root: felt252) {
        check_seed(seed);
        self.seed.write(seed);
        self.top_root.write(top_root);
    }

    #[abi(embed_v0)]
    impl PBankAccountImpl of super::IPBankAccount<ContractState> {
        fn validate(ref self: ContractState, calls: Array<Call>) -> felt252 {
            let tx = starknet::get_tx_info().unbox();
            let (b, r) = split_nonce::<Pb3>(tx.nonce);
            let sig = tx.signature;
            if sig.len() == Pb3Params::NORMAL_LEN {
                let root = self.bank_roots.read(b);
                assert!(root != 0, "bank not installed");
                check_normal::<Pb3>(self.seed.read(), root, b, r, tx.transaction_hash, sig);
            } else if sig.len() == Pb3Params::SWITCH_LEN {
                assert!(self.bank_roots.read(b) == 0, "bank already installed");
                let root = check_switch::<
                    Pb3,
                >(self.seed.read(), self.top_root.read(), b, r, tx.transaction_hash, sig);
                self.bank_roots.write(b, root);
            } else {
                panic!("invalid signature length");
            }
            starknet::VALIDATED
        }

        fn bank_root(self: @ContractState, b: u64) -> felt252 {
            self.bank_roots.read(b)
        }

        fn next_index(self: @ContractState) -> u64 {
            0
        }
    }
}

#[starknet::contract]
pub mod PBank4IndexAccount {
    use pqbench_poseidon_wots::params::Pb4;
    use starknet::account::Call;
    use starknet::storage::{StoragePointerReadAccess, StoragePointerWriteAccess};
    use super::{NO_BANK, check_seed, validate_indexed};

    #[storage]
    struct Storage {
        seed: felt252,
        top_root: felt252,
        bank: u64,
        bank_root: felt252,
        next_index: u64,
    }

    #[constructor]
    fn constructor(ref self: ContractState, seed: felt252, top_root: felt252) {
        check_seed(seed);
        self.seed.write(seed);
        self.top_root.write(top_root);
        self.bank.write(NO_BANK);
    }

    #[abi(embed_v0)]
    impl PBankAccountImpl of super::IPBankAccount<ContractState> {
        fn validate(ref self: ContractState, calls: Array<Call>) -> felt252 {
            let tx = starknet::get_tx_info().unbox();
            let bank = self.bank.read();
            let (b, root, next) = validate_indexed::<
                Pb4,
            >(
                self.seed.read(),
                self.top_root.read(),
                bank,
                self.bank_root.read(),
                self.next_index.read(),
                tx.transaction_hash,
                tx.signature,
            );
            if b != bank {
                self.bank.write(b);
                self.bank_root.write(root);
            }
            self.next_index.write(next);
            starknet::VALIDATED
        }

        fn bank_root(self: @ContractState, b: u64) -> felt252 {
            if b == self.bank.read() {
                self.bank_root.read()
            } else {
                0
            }
        }

        fn next_index(self: @ContractState) -> u64 {
            self.next_index.read()
        }
    }
}
