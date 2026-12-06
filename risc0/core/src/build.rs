//! Host helpers: build the relation inputs from a seed and a path, and check
//! the statements as a verifier does.
//!
//! A path is a list of child indices with the hardened offset included. The
//! anchor is the last hardened index; every index after it is non-hardened.

use crate::scheme::{Scheme, HARDENED};
use crate::sha::sha256;
use crate::types::{
    AnchorInput, FullInput, QdayFullInput, QdayFullStatement, QdayInput, QdayStatement, SignInput,
};

/// Parse "m/44'/0'/0'/0/0" (also accepts h or H for hardened).
pub fn parse_path(s: &str) -> Result<Vec<u32>, String> {
    let mut parts = s.split('/');
    if parts.next() != Some("m") {
        return Err(format!("path must start with m: {s}"));
    }
    parts
        .map(|p| {
            let (num, hard) = match p.strip_suffix(['\'', 'h', 'H']) {
                Some(n) => (n, true),
                None => (p, false),
            };
            let i: u32 = num.parse().map_err(|_| format!("bad index: {p}"))?;
            if i >= HARDENED {
                return Err(format!("index too large: {p}"));
            }
            Ok(if hard { i | HARDENED } else { i })
        })
        .collect()
}

/// Format a path as "m/44'/0'/0'/0/0".
pub fn format_path(path: &[u32]) -> String {
    let mut s = String::from("m");
    for &i in path {
        if i >= HARDENED {
            s.push_str(&format!("/{}'", i - HARDENED));
        } else {
            s.push_str(&format!("/{i}"));
        }
    }
    s
}

/// Number a of hardened indices at the start of the path. Panics if a
/// hardened index comes after a non-hardened one.
pub fn hardened_prefix(path: &[u32]) -> usize {
    let a = path.iter().take_while(|&&i| i >= HARDENED).count();
    assert!(path[a..].iter().all(|&i| i < HARDENED), "hardened index after a non-hardened one");
    a
}

/// Position of the anchor (last hardened index). Panics if the path has no
/// hardened index or a hardened index after a non-hardened one.
pub fn anchor_position(path: &[u32]) -> usize {
    let a = hardened_prefix(path);
    assert!(a >= 1, "the path needs at least one hardened index");
    a - 1
}

/// All nodes of the path: [root, node_1, ..., leaf].
pub fn derive_nodes<S: Scheme>(seed: &[u8], path: &[u32]) -> Vec<S::Node> {
    let mut nodes = vec![S::root(seed).expect("invalid seed")];
    for &i in path {
        let parent = nodes.last().unwrap();
        let child = if i >= HARDENED {
            S::hardened_child(parent, i)
        } else {
            S::normal_child(parent, i)
        };
        nodes.push(child.expect("index gives no valid key"));
    }
    nodes
}

/// Input of `hard` (no suffix) or `pruned` (suffix).
pub fn anchor_input<S: Scheme>(seed: &[u8], path: &[u32]) -> AnchorInput<S::Node> {
    let pos = anchor_position(path);
    let nodes = derive_nodes::<S>(seed, path);
    AnchorInput {
        parent: nodes[pos].clone(),
        anchor_index: path[pos],
        suffix: path[pos + 1..].to_vec(),
    }
}

/// Input of `qday_hard` (no suffix) or `qday_pruned` (suffix).
pub fn qday_input<S: Scheme>(seed: &[u8], path: &[u32]) -> QdayInput<S::Node> {
    let pos = anchor_position(path);
    let nodes = derive_nodes::<S>(seed, path);
    // nodes[pos + 1] is the anchor; the parents of the suffix steps are
    // nodes[pos + 1 ..= len - 1].
    let parent_pks = (pos + 1..path.len())
        .map(|j| S::public_key(&nodes[j]).expect("invalid scalar"))
        .collect();
    QdayInput {
        parent: nodes[pos].clone(),
        anchor_index: path[pos],
        suffix: path[pos + 1..].to_vec(),
        parent_pks,
    }
}

/// Input of `full`.
pub fn full_input(seed: &[u8], path: &[u32]) -> FullInput {
    FullInput { seed: seed.to_vec(), a: hardened_prefix(path) as u32, indices: path.to_vec() }
}

/// Input of `qday_full`.
pub fn qday_full_input<S: Scheme>(seed: &[u8], path: &[u32]) -> QdayFullInput {
    let a = hardened_prefix(path);
    let nodes = derive_nodes::<S>(seed, path);
    // The parents of the non-hardened steps are nodes[a ..= len - 1].
    let parent_pks = (a..path.len())
        .map(|j| S::public_key(&nodes[j]).expect("invalid scalar"))
        .collect();
    QdayFullInput { seed: seed.to_vec(), a: a as u32, indices: path.to_vec(), parent_pks }
}

/// h_msg = SHA256(msg).
pub fn hash_msg(msg: &[u8]) -> [u8; 32] {
    sha256(msg)
}

/// Input of `sign` for the witness key w of the signing node.
pub fn sign_input(w: &[u8; 32], msg: &[u8]) -> SignInput {
    SignInput { h_msg: hash_msg(msg), w: *w }
}

/// Post-Q-day verifier check, done outside the proof:
/// pub_keys[j] = ns[j]·G for every non-hardened step, and ns.last()·G = address.
pub fn check_keys<S: Scheme>(ns: &[[u8; 32]], pub_keys: &[Vec<u8>], address: &[u8]) -> bool {
    if ns.len() != pub_keys.len() + 1 {
        return false;
    }
    for (s, pk) in ns.iter().zip(pub_keys) {
        if S::public_key_from_scalar(s).as_deref() != Some(pk.as_slice()) {
            return false;
        }
    }
    S::public_key_from_scalar(ns.last().unwrap()).as_deref() == Some(address)
}

/// `check_keys` for the statement of `qday_hard` or `qday_pruned`.
pub fn check_qday<S: Scheme>(st: &QdayStatement, address: &[u8]) -> bool {
    check_keys::<S>(&st.ns, &st.pub_keys, address)
}

/// `check_keys` for the statement of `qday_full`.
pub fn check_qday_full<S: Scheme>(st: &QdayFullStatement, address: &[u8]) -> bool {
    check_keys::<S>(&st.ns, &st.pub_keys, address)
}

#[cfg(test)]
mod tests;
