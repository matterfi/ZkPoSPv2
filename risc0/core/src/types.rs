//! Inputs (witnesses) and public statements of the relations.
//!
//! The same types are used by every scheme. Public keys are byte vectors:
//! 33 bytes (compressed SEC1) on secp256k1, 32 bytes on Ed25519.

use serde::{Deserialize, Serialize};

// ---------------------------------------------------------------------------
// Inputs
// ---------------------------------------------------------------------------

/// Input of `hard` and `pruned`: the parent of the hardened anchor, the
/// anchor index, and the non-hardened suffix (empty for `hard`).
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct AnchorInput<N> {
    pub parent: N,
    /// Index of the anchor (>= 2^31).
    pub anchor_index: u32,
    /// Indices of the non-hardened steps below the anchor (< 2^31).
    pub suffix: Vec<u32>,
}

/// Input of `qday_hard` and `qday_pruned`. The public keys of the parents of
/// the non-hardened steps are given (they also go to the statement), so the
/// relation computes no scalar multiplication.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct QdayInput<N> {
    pub parent: N,
    pub anchor_index: u32,
    pub suffix: Vec<u32>,
    /// parent_pks[j] is the public key of the parent of suffix step j.
    pub parent_pks: Vec<Vec<u8>>,
}

/// Input of `full`: the seed and the whole path. The first `a` indices are
/// hardened, the others are non-hardened.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct FullInput {
    pub seed: Vec<u8>,
    pub a: u32,
    pub indices: Vec<u32>,
}

/// Input of `qday_full`: the seed, the whole path, and the public keys of the
/// parents of the non-hardened steps (they also go to the statement).
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct QdayFullInput {
    pub seed: Vec<u8>,
    pub a: u32,
    pub indices: Vec<u32>,
    /// parent_pks[j] is the public key of the parent of non-hardened step j.
    pub parent_pks: Vec<Vec<u8>>,
}

/// Input of `sign`.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct SignInput {
    /// h_msg = SHA256(msg), public: it goes to the statement, so the receipt
    /// binds the message.
    pub h_msg: [u8; 32],
    /// Witness key w of the signing node, private.
    pub w: [u8; 32],
}

// ---------------------------------------------------------------------------
// Statements
// ---------------------------------------------------------------------------

/// Statement of `hard` and `pruned`: (K_leaf, h_w).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct DerivStatement {
    pub k_leaf: Vec<u8>,
    /// h_w = SHA256(w_leaf)
    pub h_w: [u8; 32],
}

/// Statement of `qday_hard` and `qday_pruned`.
///
/// `ns[0]` is the signing scalar of the anchor, `ns[j]` the one of the node
/// after suffix step j, so `ns.last()` is the leaf scalar. `pub_keys[j]` is
/// the public key used as input of suffix step j. The verifier checks
/// `pub_keys[j] = ns[j]·G` for every j and `ns.last()·G = K_leaf`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct QdayStatement {
    pub ns: Vec<[u8; 32]>,
    pub pub_keys: Vec<Vec<u8>>,
    pub h_w: [u8; 32],
}

/// Statement of `full`: (a, t, K_leaf, h_w).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct FullStatement {
    /// Number of hardened steps.
    pub a: u32,
    /// Number of non-hardened steps.
    pub t: u32,
    pub k_leaf: Vec<u8>,
    pub h_w: [u8; 32],
}

/// Statement of `qday_full`: (a, t, NS_a..NS_{a+t}, K_a..K_{a+t-1}, h_w).
/// `ns[0]` is the scalar of the last hardened node, `ns[j]` the one of the
/// node after non-hardened step j. The verifier checks the keys as for
/// `QdayStatement`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct QdayFullStatement {
    pub a: u32,
    pub t: u32,
    pub ns: Vec<[u8; 32]>,
    pub pub_keys: Vec<Vec<u8>>,
    pub h_w: [u8; 32],
}

/// Statement of `sign`: (h_msg, h_w), with h_msg = SHA256(M).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct SignStatement {
    pub h_msg: [u8; 32],
    pub h_w: [u8; 32],
}
