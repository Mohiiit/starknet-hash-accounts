//! Stateful hash-based signatures for a Starknet account: LMS / HSS (RFC 8554) with BLAKE2s
//! truncated to n = 16 bytes, and a WOTS+C one-time-signature encoding.
//!
//! Every hash input is the RFC 8554 byte string; only the hash function (BLAKE2s-256 via
//! the `core::blake` builtin, truncated to 16 bytes) differs from LMS_SHA256. This is NOT a
//! standardized instantiation. Parameter sets are in [`params`]; verification is in
//! [`lms`].

pub mod account;
pub mod fixtures;
pub mod lms;
pub mod params;
pub mod ratchet;
