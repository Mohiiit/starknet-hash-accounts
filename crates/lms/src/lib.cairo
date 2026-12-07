//! Stateful hash-based signatures for a Starknet account, using only NIST SP 800-208
//! parameter sets: LMS (RFC 8554) with SHAKE256/192, verified over the Starknet keccak
//! syscall.
//!
//! [`shake`] computes SHAKE256/192, [`params`] holds the SP 800-208 sets, [`lms`] verifies
//! one LMS signature, and [`ratchet`] and [`hss`] are the two account designs built on it.

pub mod fixtures;
pub mod ground;
pub mod hss;
pub mod lms;
pub mod params;
pub mod ratchet;
pub mod shake;
