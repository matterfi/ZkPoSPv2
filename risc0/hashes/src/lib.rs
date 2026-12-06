//! QBIP32 hash primitive HASH768 = KMAC256(key, data, L = 768, S = "")
//! (NIST SP 800-185).
//!
//! The `hash-kmac` feature (on by default) is required.

#![cfg_attr(not(feature = "std"), no_std)]

#[cfg(not(feature = "hash-kmac"))]
compile_error!("the hashes crate needs the hash-kmac feature");

#[cfg(feature = "hash-kmac")]
mod kmac;

/// HASH768(key, data) -> [u8; 96] (768 bits): KMAC256 with K = key, X = data,
/// L = 768 and S = "".
#[cfg(feature = "hash-kmac")]
#[inline]
pub fn hash768(key: &[u8], data: &[u8]) -> [u8; 96] {
    kmac::hash768_kmac(key, data)
}
