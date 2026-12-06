//! Native reference for the derivation and signing relations of ZKPoSP.
//!
//! It is the specification that the Binius64 circuits must match (SPEC.md,
//! Section 5).
//! Hash choices:
//!
//! * Keccak-256 for every hash that is not part of a derivation standard: the hash bindings
//!   (`h_w`, `h_nw`, `h_c`), the signing hash `h`, and the witness-key chain
//!   of BIP32-secp256k1 and BIP32-Ed25519 (`w_0`, hardened `w`, non-hardened `w`).
//! * SHA-256 where a derivation scheme defines it: the BIP32-Ed25519 root
//!   chain code `c_0 = SHA256(0x01 || x_0)` and the QBIP32 non-hardened
//!   witness update `NW = SHA256(NW_par || <x>_4)`.
//! * The signing relation is the same for all schemes:
//!   `h_w = Keccak256(w)` and `h = Keccak256(w || M)`.
//! * The full-path relation has no seed commitment.
//!
//! The relation functions return the public statement, or an error if the
//! input is not a valid witness. They are not circuits: their results
//! must never be used as unconstrained witnesses in a proof.

pub mod hash;
pub mod bip32_ed25519;
pub mod bip32_secp256k1;
pub mod qbip32;
pub mod relations;
pub mod slip10;

#[cfg(test)]
mod spec_vectors;
#[cfg(test)]
mod tests;

use hmac::{Hmac, Mac};
use sha2::{Digest, Sha256, Sha512};

pub use bip32_ed25519::{Bip32Ed25519, EdNode};
pub use bip32_secp256k1::{Bip32Secp256k1, SecpNode};
pub use qbip32::{Qbip32, Qbip32Ed25519, Qbip32Secp256k1, QNode};
pub use relations::*;
pub use slip10::{Slip10Ed25519, SlipNode};

/// Offset of hardened child indices.
pub const HARDENED: u32 = 0x8000_0000;

/// Keccak-256 (original Keccak padding, not SHA3-256).
pub fn keccak256(input: &[u8]) -> [u8; 32] {
    crate::hash::keccak256(input)
}

/// Keccak-256 of the concatenation of `parts`.
pub fn keccak256_parts(parts: &[&[u8]]) -> [u8; 32] {
    keccak256(&parts.concat())
}

/// SHA-256 of the concatenation of `parts`.
pub fn sha256_parts(parts: &[&[u8]]) -> [u8; 32] {
    let mut h = Sha256::new();
    for p in parts {
        h.update(p);
    }
    h.finalize().into()
}

/// SHA-512.
pub fn sha512(input: &[u8]) -> [u8; 64] {
    Sha512::digest(input).into()
}

/// HMAC-SHA512(key, data).
pub fn hmac_sha512(key: &[u8], data: &[u8]) -> [u8; 64] {
    let mut mac = Hmac::<Sha512>::new_from_slice(key).expect("HMAC accepts any key length");
    mac.update(data);
    mac.finalize().into_bytes().into()
}

/// The interface that every derivation scheme implements.
pub trait Scheme {
    /// Node of the derivation tree with its private values.
    type Node: Clone + core::fmt::Debug + PartialEq;

    /// Root node from the seed. `None` if the seed is not valid.
    fn root(seed: &[u8]) -> Option<Self::Node>;

    /// Hardened child (`index >= 2^31`). `None` if the index gives no valid key.
    fn hardened_child(parent: &Self::Node, index: u32) -> Option<Self::Node>;

    /// Non-hardened child (`index < 2^31`) with the parent public key given.
    /// No scalar multiplication. `None` if the scheme has no non-hardened
    /// derivation or the index gives no valid key.
    fn normal_child_with_pk(parent: &Self::Node, parent_pk: &[u8], index: u32) -> Option<Self::Node>;

    /// Public key of a node (one scalar multiplication).
    fn public_key(node: &Self::Node) -> Option<Vec<u8>>;

    /// Signing scalar of a node, as published by the post-Q-day relations.
    fn scalar(node: &Self::Node) -> [u8; 32];

    /// Public key from a published signing scalar (post-Q-day verifier).
    fn public_key_from_scalar(scalar: &[u8; 32]) -> Option<Vec<u8>>;

    /// Witness key of a node. The hash binding is `Keccak256(witness_key)`.
    fn witness_key(node: &Self::Node) -> [u8; 32];

    /// Non-hardened child: computes the parent public key, then derives.
    fn normal_child(parent: &Self::Node, index: u32) -> Option<Self::Node> {
        let pk = Self::public_key(parent)?;
        Self::normal_child_with_pk(parent, &pk, index)
    }
}
