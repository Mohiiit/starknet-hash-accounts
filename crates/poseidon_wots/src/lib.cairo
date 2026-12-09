//! Poseidon key bank: one-time WOTS+C keys in Merkle trees over Starknet's Poseidon
//! (NON-STANDARD). See `bank.cairo` for the construction and `params.cairo` for the sets.

pub mod bank;
pub mod fixtures;
pub mod lean;
pub mod params;
mod walk;
use pqbench_interface::PqSignatureVerifier;
use crate::params::Pb4;

/// One payment key of a single bank, as a stateless check (no nonce binding or state):
/// `public_key = [seed, bank_root]`, `signature = [q, C, y[0..32], path[0..10]]`, bank 0.
/// The accounts in `pqbench_targets::pbank` add the nonce binding and the top tree.
pub impl PoseidonWotsVerifier of PqSignatureVerifier {
    fn verify(message_hash: felt252, public_key: Span<felt252>, signature: Span<felt252>) -> bool {
        if public_key.len() != 2 || signature.len() != 2 + Pb4Params::P + Pb4Params::H {
            return false;
        }
        let seed = *public_key.at(0);
        let root = *public_key.at(1);
        let mut sig = signature;
        let q: u32 = match (*sig.pop_front().unwrap()).try_into() {
            Some(q) => q,
            None => { return false; },
        };
        if q >= 1024 {
            return false;
        }
        let c = *sig.pop_front().unwrap();
        match bank::pay_root::<Pb4>(seed, root, 0, q, message_hash, c, ref sig) {
            Some(r) => r == root,
            None => false,
        }
    }
}
use crate::params::Pb4Params;
