//! The derivation and signing relations. Each function checks its input and returns
//! the public statement, or an error if the input is not a valid witness.
//!
//!   hard        hardened anchor step, no suffix            (K_leaf, h_w)
//!   pruned      hardened anchor step + k >= 1 NH steps      (K_leaf, h_w)
//!   full        whole path from the seed                    (p, t, K_leaf, h_w)
//!   qday_hard   as hard, no scalar multiplication           (NS_0, [], h_w)
//!   qday_pruned as pruned, no scalar multiplication         (NS_0..NS_k, K_0..K_{k-1}, h_w)
//!   qday_full   as full, no scalar multiplication           (p, t, NS_p..NS_{p+t}, K_p..K_{p+t-1}, h_w)
//!   sign        one relation for all schemes                (M, h_w), h = Keccak256(w || M)
//!
//! In every derivation relation h_w = Keccak256(w_leaf), where w_leaf is the
//! witness key of the leaf (`Scheme::witness_key`): w for BIP32-secp256k1 and
//! BIP32-Ed25519, NW for QBIP32, the chain code c for SLIP-10/Ed25519.
//!
//! In the post-Q-day relations the public keys of the parents of the
//! non-hardened steps are inputs and go to the statement with the scalars;
//! the verifier checks them with `qday_check_keys` outside the proof.

use super::{HARDENED, Scheme, keccak256, keccak256_parts};

// ---------------------------------------------------------------------------
// Inputs
// ---------------------------------------------------------------------------

/// Input of `hard` and `pruned`: the parent of the hardened anchor, the
/// anchor index, and the non-hardened suffix (empty for `hard`).
#[derive(Clone, Debug, PartialEq)]
pub struct AnchorInput<N> {
    pub parent: N,
    /// Index of the anchor (>= 2^31).
    pub anchor_index: u32,
    /// Indices of the non-hardened steps below the anchor (< 2^31).
    pub suffix: Vec<u32>,
}

/// Input of `qday_hard` and `qday_pruned`.
#[derive(Clone, Debug, PartialEq)]
pub struct QdayInput<N> {
    pub parent: N,
    pub anchor_index: u32,
    pub suffix: Vec<u32>,
    /// parent_pks[j] is the public key of the parent of suffix step j.
    pub parent_pks: Vec<Vec<u8>>,
}

/// Input of `full`: the seed and the whole path. The first `p` indices are
/// hardened, the others are non-hardened.
#[derive(Clone, Debug, PartialEq)]
pub struct FullInput {
    pub seed: Vec<u8>,
    pub p: u32,
    pub indices: Vec<u32>,
}

/// Input of `qday_full`.
#[derive(Clone, Debug, PartialEq)]
pub struct QdayFullInput {
    pub seed: Vec<u8>,
    pub p: u32,
    pub indices: Vec<u32>,
    /// parent_pks[j] is the public key of the parent of non-hardened step j.
    pub parent_pks: Vec<Vec<u8>>,
}

/// Input of `sign`.
#[derive(Clone, Debug, PartialEq)]
pub struct SignInput {
    /// Message digest M (public).
    pub m: [u8; 32],
    /// Witness key w of the signing node (private).
    pub w: [u8; 32],
    /// h = Keccak256(w || M) (private).
    pub h: [u8; 32],
}

// ---------------------------------------------------------------------------
// Statements
// ---------------------------------------------------------------------------

/// Statement of `hard` and `pruned`: (K_leaf, h_w).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DerivStatement {
    pub k_leaf: Vec<u8>,
    pub h_w: [u8; 32],
}

/// Statement of `full`: (p, t, K_leaf, h_w).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct FullStatement {
    /// Number of hardened steps.
    pub p: u32,
    /// Number of non-hardened steps.
    pub t: u32,
    pub k_leaf: Vec<u8>,
    pub h_w: [u8; 32],
}

/// Statement of `qday_hard` and `qday_pruned`.
///
/// `ns[0]` is the signing scalar of the anchor and `ns[j]` the one of the
/// node after suffix step j, so `ns.last()` is the leaf scalar.
/// `pub_keys[j]` is the public key used as input of suffix step j.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct QdayStatement {
    pub ns: Vec<[u8; 32]>,
    pub pub_keys: Vec<Vec<u8>>,
    pub h_w: [u8; 32],
}

/// Statement of `qday_full`.
///
/// `ns[0]` is the signing scalar of the node at depth p (the root if p = 0)
/// and `ns[j]` the one of the node at depth p + j. `pub_keys[j]` is the
/// public key used as input of non-hardened step j.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct QdayFullStatement {
    pub p: u32,
    pub t: u32,
    pub ns: Vec<[u8; 32]>,
    pub pub_keys: Vec<Vec<u8>>,
    pub h_w: [u8; 32],
}

/// Statement of `sign`: (M, h_w).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SignStatement {
    pub m: [u8; 32],
    pub h_w: [u8; 32],
}

/// Reason why an input is not a valid witness.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum RelationError {
    AnchorNotHardened,
    SuffixIndexHardened,
    HardSuffixNotEmpty,
    PrunedSuffixEmpty,
    InvalidSeed,
    PrefixIndexNotHardened,
    PrefixLongerThanPath,
    NoValidKey,
    PublicKeyCount,
    SignHashMismatch,
}

// ---------------------------------------------------------------------------
// Relations
// ---------------------------------------------------------------------------

fn binding<S: Scheme>(node: &S::Node) -> [u8; 32] {
    keccak256(&S::witness_key(node))
}

fn anchor<S: Scheme>(input: &AnchorInput<S::Node>) -> Result<DerivStatement, RelationError> {
    if input.anchor_index < HARDENED {
        return Err(RelationError::AnchorNotHardened);
    }
    let mut node =
        S::hardened_child(&input.parent, input.anchor_index).ok_or(RelationError::NoValidKey)?;
    for &index in &input.suffix {
        if index >= HARDENED {
            return Err(RelationError::SuffixIndexHardened);
        }
        // The parent public key is computed here: K_{j-1} = NS_{j-1}·G.
        node = S::normal_child(&node, index).ok_or(RelationError::NoValidKey)?;
    }
    Ok(DerivStatement {
        k_leaf: S::public_key(&node).ok_or(RelationError::NoValidKey)?,
        h_w: binding::<S>(&node),
    })
}

/// Hardened-only relation: the leaf is the anchor.
pub fn hard<S: Scheme>(input: &AnchorInput<S::Node>) -> Result<DerivStatement, RelationError> {
    if !input.suffix.is_empty() {
        return Err(RelationError::HardSuffixNotEmpty);
    }
    anchor::<S>(input)
}

/// Pruned relation: hardened anchor step followed by k >= 1 non-hardened steps.
pub fn pruned<S: Scheme>(input: &AnchorInput<S::Node>) -> Result<DerivStatement, RelationError> {
    if input.suffix.is_empty() {
        return Err(RelationError::PrunedSuffixEmpty);
    }
    anchor::<S>(input)
}

fn qday<S: Scheme>(input: &QdayInput<S::Node>) -> Result<QdayStatement, RelationError> {
    if input.anchor_index < HARDENED {
        return Err(RelationError::AnchorNotHardened);
    }
    if input.suffix.len() != input.parent_pks.len() {
        return Err(RelationError::PublicKeyCount);
    }
    let mut node =
        S::hardened_child(&input.parent, input.anchor_index).ok_or(RelationError::NoValidKey)?;
    let mut ns = Vec::with_capacity(input.suffix.len() + 1);
    ns.push(S::scalar(&node));
    for (j, &index) in input.suffix.iter().enumerate() {
        if index >= HARDENED {
            return Err(RelationError::SuffixIndexHardened);
        }
        node = S::normal_child_with_pk(&node, &input.parent_pks[j], index)
            .ok_or(RelationError::NoValidKey)?;
        ns.push(S::scalar(&node));
    }
    Ok(QdayStatement { ns, pub_keys: input.parent_pks.clone(), h_w: binding::<S>(&node) })
}

/// Post-Q-day hardened-only relation.
pub fn qday_hard<S: Scheme>(input: &QdayInput<S::Node>) -> Result<QdayStatement, RelationError> {
    if !input.suffix.is_empty() {
        return Err(RelationError::HardSuffixNotEmpty);
    }
    qday::<S>(input)
}

/// Post-Q-day pruned relation.
pub fn qday_pruned<S: Scheme>(input: &QdayInput<S::Node>) -> Result<QdayStatement, RelationError> {
    if input.suffix.is_empty() {
        return Err(RelationError::PrunedSuffixEmpty);
    }
    qday::<S>(input)
}

/// Walks the hardened prefix of a full path from the seed.
fn full_prefix<S: Scheme>(seed: &[u8], p: u32, indices: &[u32]) -> Result<S::Node, RelationError> {
    let p = p as usize;
    if p > indices.len() {
        return Err(RelationError::PrefixLongerThanPath);
    }
    let mut node = S::root(seed).ok_or(RelationError::InvalidSeed)?;
    for &index in &indices[..p] {
        if index < HARDENED {
            return Err(RelationError::PrefixIndexNotHardened);
        }
        node = S::hardened_child(&node, index).ok_or(RelationError::NoValidKey)?;
    }
    Ok(node)
}

/// Full-path relation from the seed (no seed commitment).
pub fn full<S: Scheme>(input: &FullInput) -> Result<FullStatement, RelationError> {
    let mut node = full_prefix::<S>(&input.seed, input.p, &input.indices)?;
    for &index in &input.indices[input.p as usize..] {
        if index >= HARDENED {
            return Err(RelationError::SuffixIndexHardened);
        }
        node = S::normal_child(&node, index).ok_or(RelationError::NoValidKey)?;
    }
    Ok(FullStatement {
        p: input.p,
        t: input.indices.len() as u32 - input.p,
        k_leaf: S::public_key(&node).ok_or(RelationError::NoValidKey)?,
        h_w: binding::<S>(&node),
    })
}

/// Post-Q-day full-path relation from the seed.
pub fn qday_full<S: Scheme>(input: &QdayFullInput) -> Result<QdayFullStatement, RelationError> {
    let mut node = full_prefix::<S>(&input.seed, input.p, &input.indices)?;
    let suffix = &input.indices[input.p as usize..];
    if suffix.len() != input.parent_pks.len() {
        return Err(RelationError::PublicKeyCount);
    }
    let mut ns = Vec::with_capacity(suffix.len() + 1);
    ns.push(S::scalar(&node));
    for (j, &index) in suffix.iter().enumerate() {
        if index >= HARDENED {
            return Err(RelationError::SuffixIndexHardened);
        }
        node = S::normal_child_with_pk(&node, &input.parent_pks[j], index)
            .ok_or(RelationError::NoValidKey)?;
        ns.push(S::scalar(&node));
    }
    Ok(QdayFullStatement {
        p: input.p,
        t: suffix.len() as u32,
        ns,
        pub_keys: input.parent_pks.clone(),
        h_w: binding::<S>(&node),
    })
}

/// Signing relation, the same for all schemes:
///   h_w = Keccak256(w),  h = Keccak256(w || M).
pub fn sign(input: &SignInput) -> Result<SignStatement, RelationError> {
    if keccak256_parts(&[&input.w, &input.m]) != input.h {
        return Err(RelationError::SignHashMismatch);
    }
    Ok(SignStatement { m: input.m, h_w: keccak256(&input.w) })
}

/// Honest signing witness for a witness key and a message.
pub fn sign_input(w: &[u8; 32], m: &[u8; 32]) -> SignInput {
    SignInput { m: *m, w: *w, h: keccak256_parts(&[w, m]) }
}

/// Post-Q-day verifier check outside the proof:
/// `pub_keys[j] = ns[j]·G` for every j, there is one more scalar than public
/// keys, and the last scalar gives `k_leaf`.
pub fn qday_check_keys<S: Scheme>(ns: &[[u8; 32]], pub_keys: &[Vec<u8>], k_leaf: &[u8]) -> bool {
    if ns.len() != pub_keys.len() + 1 {
        return false;
    }
    for (scalar, pk) in ns.iter().zip(pub_keys) {
        match S::public_key_from_scalar(scalar) {
            Some(k) if k == *pk => {}
            _ => return false,
        }
    }
    matches!(S::public_key_from_scalar(ns.last().unwrap()), Some(k) if k == k_leaf)
}

/// Cross-proof consistency: the verifier takes h_w from
/// the derivation statement and uses the same value for the signing statement.
pub fn same_binding(deriv_h_w: &[u8; 32], sign: &SignStatement) -> bool {
    *deriv_h_w == sign.h_w
}
