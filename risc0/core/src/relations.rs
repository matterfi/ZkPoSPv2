//! The relations. Each function checks its input and returns the statement;
//! it panics if the input is not a valid witness.
//!
//!   hard        hardened anchor step, no suffix          (K_leaf, h_w)
//!   pruned      hardened anchor step + k >= 1 NH steps    (K_leaf, h_w)
//!   full        whole path from the seed                  (a, t, K_leaf, h_w)
//!   qday_hard   as hard, no scalar multiplication         (NS, [], h_w)
//!   qday_pruned as pruned, no scalar multiplication       (NS_0..NS_k, K_0..K_{k-1}, h_w)
//!   qday_full   as full, no scalar multiplication         (a, t, NS_a..NS_{a+t}, K_a..K_{a+t-1}, h_w)
//!   sign        one relation for all schemes              (h_msg, h_w), h_w = SHA256(w)
//!
//! In every derivation relation h_w = SHA256(w_leaf), where w_leaf is the
//! witness key of the leaf (`Scheme::witness_key`).

use crate::scheme::{Scheme, HARDENED};
use crate::sha::sha256;
use crate::types::{
    AnchorInput, DerivStatement, FullInput, FullStatement, QdayFullInput, QdayFullStatement,
    QdayInput, QdayStatement, SignInput, SignStatement,
};

fn anchor<S: Scheme>(input: &AnchorInput<S::Node>) -> DerivStatement {
    assert!(input.anchor_index >= HARDENED, "anchor index must be hardened");
    let mut node = S::hardened_child(&input.parent, input.anchor_index)
        .expect("anchor step gives no valid key");
    for &index in &input.suffix {
        assert!(index < HARDENED, "suffix index must be non-hardened");
        // The parent public key is computed here: K_{j-1} = NS_{j-1}·G.
        node = S::normal_child(&node, index).expect("suffix step gives no valid key");
    }
    DerivStatement {
        k_leaf: S::public_key(&node).expect("invalid leaf scalar"),
        h_w: sha256(&S::witness_key(&node)),
    }
}

/// Hardened-only relation: the leaf is the anchor.
pub fn hard<S: Scheme>(input: &AnchorInput<S::Node>) -> DerivStatement {
    assert!(input.suffix.is_empty(), "hard: the suffix must be empty");
    anchor::<S>(input)
}

/// Pruned relation: hardened anchor step followed by k >= 1 non-hardened steps.
pub fn pruned<S: Scheme>(input: &AnchorInput<S::Node>) -> DerivStatement {
    assert!(!input.suffix.is_empty(), "pruned: the suffix must not be empty");
    anchor::<S>(input)
}

fn qday<S: Scheme>(input: &QdayInput<S::Node>) -> QdayStatement {
    assert!(input.anchor_index >= HARDENED, "anchor index must be hardened");
    assert_eq!(input.suffix.len(), input.parent_pks.len(), "one public key per suffix step");
    let mut node = S::hardened_child(&input.parent, input.anchor_index)
        .expect("anchor step gives no valid key");
    let mut ns = Vec::with_capacity(input.suffix.len() + 1);
    ns.push(S::scalar(&node));
    for (j, &index) in input.suffix.iter().enumerate() {
        assert!(index < HARDENED, "suffix index must be non-hardened");
        node = S::normal_child_with_pk(&node, &input.parent_pks[j], index)
            .expect("suffix step gives no valid key");
        ns.push(S::scalar(&node));
    }
    QdayStatement {
        ns,
        pub_keys: input.parent_pks.clone(),
        h_w: sha256(&S::witness_key(&node)),
    }
}

/// Post-Q-day hardened-only relation.
pub fn qday_hard<S: Scheme>(input: &QdayInput<S::Node>) -> QdayStatement {
    assert!(input.suffix.is_empty(), "qday_hard: the suffix must be empty");
    qday::<S>(input)
}

/// Post-Q-day pruned relation.
pub fn qday_pruned<S: Scheme>(input: &QdayInput<S::Node>) -> QdayStatement {
    assert!(!input.suffix.is_empty(), "qday_pruned: the suffix must not be empty");
    qday::<S>(input)
}

/// Full-path relation from the seed.
pub fn full<S: Scheme>(input: &FullInput) -> FullStatement {
    let a = input.a as usize;
    assert!(a <= input.indices.len(), "a larger than the path length");
    let mut node = S::root(&input.seed).expect("invalid seed");
    for (i, &index) in input.indices.iter().enumerate() {
        node = if i < a {
            assert!(index >= HARDENED, "the first a indices must be hardened");
            S::hardened_child(&node, index).expect("hardened step gives no valid key")
        } else {
            assert!(index < HARDENED, "the last t indices must be non-hardened");
            S::normal_child(&node, index).expect("non-hardened step gives no valid key")
        };
    }
    FullStatement {
        a: input.a,
        t: (input.indices.len() - a) as u32,
        k_leaf: S::public_key(&node).expect("invalid leaf scalar"),
        h_w: sha256(&S::witness_key(&node)),
    }
}

/// Post-Q-day full-path relation from the seed: the parent public keys of
/// the non-hardened steps are inputs, so there is no scalar multiplication.
pub fn qday_full<S: Scheme>(input: &QdayFullInput) -> QdayFullStatement {
    let a = input.a as usize;
    assert!(a <= input.indices.len(), "a larger than the path length");
    let t = input.indices.len() - a;
    assert_eq!(input.parent_pks.len(), t, "one public key per non-hardened step");
    let mut node = S::root(&input.seed).expect("invalid seed");
    for &index in &input.indices[..a] {
        assert!(index >= HARDENED, "the first a indices must be hardened");
        node = S::hardened_child(&node, index).expect("hardened step gives no valid key");
    }
    let mut ns = Vec::with_capacity(t + 1);
    ns.push(S::scalar(&node));
    for (j, &index) in input.indices[a..].iter().enumerate() {
        assert!(index < HARDENED, "the last t indices must be non-hardened");
        node = S::normal_child_with_pk(&node, &input.parent_pks[j], index)
            .expect("non-hardened step gives no valid key");
        ns.push(S::scalar(&node));
    }
    QdayFullStatement {
        a: input.a,
        t: t as u32,
        ns,
        pub_keys: input.parent_pks.clone(),
        h_w: sha256(&S::witness_key(&node)),
    }
}

/// Signing relation, the same for all schemes (paper, signing relation):
/// h_w = SHA256(w). The message enters the statement as h_msg = SHA256(M), so
/// the receipt binds it.
pub fn sign(input: &SignInput) -> SignStatement {
    SignStatement { h_msg: input.h_msg, h_w: sha256(&input.w) }
}
