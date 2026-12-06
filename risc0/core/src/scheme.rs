//! The interface that every derivation scheme implements.

use serde::{de::DeserializeOwned, Serialize};

/// Offset of hardened child indices.
pub const HARDENED: u32 = 0x8000_0000;

pub trait Scheme {
    /// Node of the derivation tree. It holds the private values of the node
    /// (signing scalar, witness key, chain code, ...).
    type Node: Clone + core::fmt::Debug + PartialEq + Serialize + DeserializeOwned;

    /// Root node from the seed. `None` if the seed is not valid.
    fn root(seed: &[u8]) -> Option<Self::Node>;

    /// Hardened child (`index >= 2^31`). `None` if the index gives no valid key.
    fn hardened_child(parent: &Self::Node, index: u32) -> Option<Self::Node>;

    /// Non-hardened child (`index < 2^31`) when the public key of the parent
    /// is given. No scalar multiplication. `None` if the scheme has no
    /// non-hardened derivation or the index gives no valid key.
    fn normal_child_with_pk(parent: &Self::Node, parent_pk: &[u8], index: u32) -> Option<Self::Node>;

    /// Public key of a node (one scalar multiplication).
    fn public_key(node: &Self::Node) -> Option<Vec<u8>>;

    /// Signing scalar of a node, as published by the post-Q-day relations.
    fn scalar(node: &Self::Node) -> [u8; 32];

    /// Public key from a published signing scalar (post-Q-day verifier).
    fn public_key_from_scalar(scalar: &[u8; 32]) -> Option<Vec<u8>>;

    /// Witness key of a node. The hash binding is h_w = SHA256(witness_key).
    fn witness_key(node: &Self::Node) -> [u8; 32];

    /// Non-hardened child: computes the parent public key, then derives.
    fn normal_child(parent: &Self::Node, index: u32) -> Option<Self::Node> {
        let pk = Self::public_key(parent)?;
        Self::normal_child_with_pk(parent, &pk, index)
    }
}
