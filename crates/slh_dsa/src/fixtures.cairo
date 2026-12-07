//! Test fixtures: signatures for every backend and parameter set, an independent
//! SLH-DSA-SHA2-128-24 known-answer signature, and NIST ACVP vectors (FIPS 205 and the
//! SP 800-230 128-24 set). The 128s and 128f fixtures come from a full FIPS 205 signer; the
//! 128-24 fixtures (`*_128_24*`) come from a structural test signer that uses random values
//! for the subtrees a signature never opens.

pub mod blake;
pub mod blake_128_24;
pub mod blake_128_24_hi;
pub mod blake_128f;
pub mod blake_hi;
pub mod ext_sha2_128_24;
pub mod nist;
pub mod nist_128_24;
pub mod nist_128f;
pub mod poseidon_128_24;
pub mod poseidon_128_24_hi;
pub mod poseidon_128s;
pub mod sha2;
pub mod sha2_128_24;
