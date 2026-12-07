//! SLH-DSA signature verification for a Starknet account, generic over two parameter sets
//! and three tweakable-hash backends that share all other logic.
//!
//! Parameter sets ([`params`]): FIPS 205 128s and 128f, and NIST SP 800-230 ipd category 1
//! (SLH-DSA-*-128-24, at most 2^24 signatures per key).
//!
//! Backends ([`hash`], [`poseidon`]):
//! - SHA-256 via the `sha256_process_block` syscall: the standard SLH-DSA-SHA2 hash.
//! - BLAKE2s via the `core::blake` builtin, hashing the same bytes. NON-STANDARD.
//! - A felt-native construction from Starknet's Poseidon permutation. NON-STANDARD.
//!
//! The message is the 252-bit transaction hash. Encodings are documented in [`verify`].

pub mod fixtures;
pub mod hash;
pub mod params;
pub mod poseidon;
pub mod verify;
use pqbench_interface::PqSignatureVerifier;
use crate::hash::{Blake2sBackend, Sha2Backend};
use crate::params::{Fips128f, Fips128s, Sp800230Cat1};
use crate::poseidon::PoseidonBackend;

/// Standard SLH-DSA-SHA2-128s. `public_key` = `[PK.seed, PK.root]`, `signature` = 491 felts.
pub impl SlhDsaSha2128sVerifier of PqSignatureVerifier {
    fn verify(message_hash: felt252, public_key: Span<felt252>, signature: Span<felt252>) -> bool {
        verify::verify_felt::<Fips128s, Sha2Backend>(message_hash, public_key, signature)
    }
}

/// SLH-DSA-128s with BLAKE2s as the tweakable hash (non-standard). Same encoding as the
/// SHA-256 verifier, with little-endian native words.
pub impl SlhDsaBlake2s128sVerifier of PqSignatureVerifier {
    fn verify(message_hash: felt252, public_key: Span<felt252>, signature: Span<felt252>) -> bool {
        verify::verify_felt::<Fips128s, Blake2sBackend>(message_hash, public_key, signature)
    }
}

/// SLH-DSA-128f with BLAKE2s as the tweakable hash (non-standard). 1068 felts.
pub impl SlhDsaBlake2s128fVerifier of PqSignatureVerifier {
    fn verify(message_hash: felt252, public_key: Span<felt252>, signature: Span<felt252>) -> bool {
        verify::verify_felt::<Fips128f, Blake2sBackend>(message_hash, public_key, signature)
    }
}

/// SLH-DSA-128s with the felt-native Poseidon tweakable hash (non-standard). 491 felts.
pub impl SlhDsaPoseidon128sVerifier of PqSignatureVerifier {
    fn verify(message_hash: felt252, public_key: Span<felt252>, signature: Span<felt252>) -> bool {
        verify::verify_felt::<Fips128s, PoseidonBackend>(message_hash, public_key, signature)
    }
}

/// SLH-DSA-SHA2-128-24 (NIST SP 800-230 ipd). 241 felts. At most 2^24 signatures per key.
pub impl SlhDsaSha2128_24Verifier of PqSignatureVerifier {
    fn verify(message_hash: felt252, public_key: Span<felt252>, signature: Span<felt252>) -> bool {
        verify::verify_felt::<Sp800230Cat1, Sha2Backend>(message_hash, public_key, signature)
    }
}

/// SP 800-230 128-24 parameters with BLAKE2s (non-standard). 241 felts. At most 2^24
/// signatures per key.
pub impl SlhDsaBlake2s128_24Verifier of PqSignatureVerifier {
    fn verify(message_hash: felt252, public_key: Span<felt252>, signature: Span<felt252>) -> bool {
        verify::verify_felt::<Sp800230Cat1, Blake2sBackend>(message_hash, public_key, signature)
    }
}

/// SP 800-230 128-24 parameters with the felt-native Poseidon hash (non-standard). 241
/// felts. At most 2^24 signatures per key.
pub impl SlhDsaPoseidon128_24Verifier of PqSignatureVerifier {
    fn verify(message_hash: felt252, public_key: Span<felt252>, signature: Span<felt252>) -> bool {
        verify::verify_felt::<Sp800230Cat1, PoseidonBackend>(message_hash, public_key, signature)
    }
}
