//! SLH-DSA-128s (FIPS 205) signature verification for a Starknet account, with two
//! tweakable-hash backends that share all other logic:
//!
//! - [`SlhDsaSha2128sVerifier`]: the standard SLH-DSA-SHA2-128s (SHA-256 via the
//!   `sha256_process_block` syscall).
//! - [`SlhDsaBlake2s128sVerifier`]: the same construction and parameters with BLAKE2s
//!   (the `core::blake` builtin) in place of SHA-256. NON-STANDARD.
//!
//! The message is the 252-bit transaction hash, signed with the FIPS 205 pure interface and
//! an empty context. Encodings are documented in [`verify`].

pub mod fixtures;
pub mod hash;
pub mod verify;
use pqbench_interface::PqSignatureVerifier;

/// Standard SLH-DSA-SHA2-128s. `public_key` = `[PK.seed, PK.root]`, `signature` = 491 felts.
pub impl SlhDsaSha2128sVerifier of PqSignatureVerifier {
    fn verify(message_hash: felt252, public_key: Span<felt252>, signature: Span<felt252>) -> bool {
        verify::verify_felt::<hash::Sha2Backend>(message_hash, public_key, signature)
    }
}

/// SLH-DSA-128s with BLAKE2s as the tweakable hash (non-standard). Same encoding as the
/// SHA-256 verifier, with little-endian native words.
pub impl SlhDsaBlake2s128sVerifier of PqSignatureVerifier {
    fn verify(message_hash: felt252, public_key: Span<felt252>, signature: Span<felt252>) -> bool {
        verify::verify_felt::<hash::Blake2sBackend>(message_hash, public_key, signature)
    }
}
