//! QBIP32: derivation with HASH768 (KMAC256) on any prime-order curve.
//!
//! Node: (NS, NW, NC) = (signing scalar, witness key, chain code).
//!
//!   root:      (NS_0 || NW_0 || NC_0) = HASH768(seed, "QBIP-32: <curve>")
//!   hardened:  (T_S || T_W || T_C) = HASH768(NC_par, NS_par || NW_par || <x>_4)
//!              NS = f(NS_par, T_S), NW = NW_par + T_W mod 2^256, NC = T_C
//!   normal:    (T_S || T_W || T_C) = HASH768(NC_par, K_par || <x>_4)
//!              NS = f(NS_par, T_S), NW = SHA256(NW_par || <x>_4), NC = T_C
//!              (T_W is not used)
//!
//! <x>_4 is the 4-byte big-endian index. In the SHA-256 inputs NW is
//! serialized big-endian, as in the hash binding h_nw = SHA256(NW).
//! The byte order of NS, NW, NC inside the HASH768 inputs is the curve
//! convention (`Curve::enc`): big-endian on secp256k1, little-endian on Ed25519.
//!
//! Rules of the QBIP-32 specification (revision 17):
//! * the seed S has 32 bytes or more;
//! * if the root scalar is rejected, S is replaced by the 96-byte root output
//!   N and the root is computed again;
//! * if a tweak T is rejected, T is replaced by HASH768(NC, T) and checked
//!   again;
//! * secp256k1: the root needs 0 < NS < n; a tweak needs 0 < T_S < n,
//!   T_W != 0 and NS_child != 0;
//! * Ed25519: the root scalar is clamped (bits 0, 1, 2, 253, 255 cleared,
//!   bit 254 set; bit 253 as in the test vectors of the specification); a
//!   tweak needs T_S[0..28] != 0, T_W != 0, and NS_child mod l != 0 at a
//!   non-hardened step.
//!
//! One change to the specification, for security: the non-hardened NW update
//! is SHA256(NW_par || <x>_4) instead of NW_par + T_W (T_W is public at a
//! non-hardened step).
//!
//! The scalar update on Ed25519 is an integer addition; a result of 2^256 or
//! more (unreachable below depth 2^20) makes the derivation fail.
//!
//! The functions `derive_*` follow the specification with retries. The
//! relations of the paper, and so the guests (through `Scheme`), accept only
//! the first attempt: a node that needs a retry (probability below 2^-127 per
//! node) has no witness.

use core::marker::PhantomData;

use hashes::hash768;
use serde::{Deserialize, Serialize};

use crate::scheme::{Scheme, HARDENED};
use crate::sha::sha256_parts;

mod ed25519;
mod secp256k1;

pub use ed25519::Ed25519;
pub use secp256k1::Secp256k1;

// ---------------------------------------------------------------------------
// U256 and node
// ---------------------------------------------------------------------------

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct U256(pub [u64; 4]);

impl U256 {
    pub const ZERO: Self = U256([0, 0, 0, 0]);

    pub fn from_le_bytes(bytes: &[u8; 32]) -> Self {
        let mut limbs = [0u64; 4];
        for (i, limb) in limbs.iter_mut().enumerate() {
            *limb = u64::from_le_bytes(bytes[i * 8..(i + 1) * 8].try_into().unwrap());
        }
        U256(limbs)
    }

    pub fn to_le_bytes(self) -> [u8; 32] {
        let mut out = [0u8; 32];
        for i in 0..4 {
            out[i * 8..(i + 1) * 8].copy_from_slice(&self.0[i].to_le_bytes());
        }
        out
    }

    pub fn from_be_bytes(bytes: &[u8; 32]) -> Self {
        let mut le = *bytes;
        le.reverse();
        Self::from_le_bytes(&le)
    }

    pub fn to_be_bytes(self) -> [u8; 32] {
        let mut be = self.to_le_bytes();
        be.reverse();
        be
    }

    pub fn wrapping_add(self, rhs: Self) -> Self {
        let mut r = [0u64; 4];
        let mut carry = 0u64;
        for (i, out) in r.iter_mut().enumerate() {
            let (s1, c1) = self.0[i].overflowing_add(rhs.0[i]);
            let (s2, c2) = s1.overflowing_add(carry);
            *out = s2;
            carry = (c1 as u64) + (c2 as u64);
        }
        U256(r)
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct QNode {
    pub ns: U256,
    pub nw: U256,
    pub nc: U256,
}

// ---------------------------------------------------------------------------
// Curve interface: the only curve-specific part of QBIP32
// ---------------------------------------------------------------------------

pub trait Curve {
    /// Curve name in the root domain-separation string.
    const TAG: &'static str;
    /// Length of a compressed public key.
    const PK_LEN: usize;

    /// Byte encoding of NS, NW, NC used in the HASH768 inputs.
    fn enc(u: &U256) -> [u8; 32];
    fn dec(b: &[u8; 32]) -> U256;

    /// Root scalar from the first 32 output bytes; `None` if rejected
    /// (then the root is computed again with S := N).
    /// secp256k1: 0 < NS_0 < n. Ed25519: clamping, always accepted.
    fn root_scalar(raw: &[u8; 32]) -> Option<[u8; 32]>;
    /// Tweak acceptance rule on T_S, T_W (before computing NS_child).
    fn is_valid_tweak(ts: &[u8; 32], tw: &[u8; 32]) -> bool;
    /// Tweak acceptance rule on NS_child.
    fn accept_child(ns: &[u8; 32], hardened: bool) -> bool;
    /// NS_child = f(NS_par, T_S), both in `enc` format; `None` if the result
    /// is outside the 32-byte domain.
    fn child_scalar(ns_par: &[u8; 32], ts: &[u8; 32]) -> Option<[u8; 32]>;
    /// Domain of NS (root, anchor parent and children).
    fn is_valid_scalar(ns: &[u8; 32]) -> bool;
    /// K = NS·G, NS in `enc` format.
    fn pubkey(ns: &[u8; 32]) -> Option<Vec<u8>>;
}

fn root_tag<C: Curve>() -> Vec<u8> {
    let mut tag = b"QBIP-32: ".to_vec();
    tag.extend_from_slice(C::TAG.as_bytes());
    tag
}

/// Minimum length of a QBIP32 seed in bytes (256 bits).
pub const MIN_SEED_LEN: usize = 32;

/// Root node and the number of rejected root scalars before it. `None` if the
/// seed is shorter than 32 bytes.
pub fn derive_root_counted<C: Curve>(seed: &[u8]) -> Option<(QNode, u32)> {
    if seed.len() < MIN_SEED_LEN {
        return None;
    }
    let tag = root_tag::<C>();
    let mut key = seed.to_vec();
    let mut retries = 0u32;
    loop {
        let t = hash768(&key, &tag);
        if let Some(ns) = C::root_scalar(t[0..32].try_into().unwrap()) {
            let node = QNode {
                ns: C::dec(&ns),
                nw: C::dec(t[32..64].try_into().unwrap()),
                nc: C::dec(t[64..96].try_into().unwrap()),
            };
            return Some((node, retries));
        }
        // S := N.
        key = t.to_vec();
        retries += 1;
    }
}

/// Root node. `None` if the seed is shorter than 32 bytes.
pub fn derive_root<C: Curve>(seed: &[u8]) -> Option<QNode> {
    derive_root_counted::<C>(seed).map(|(n, _)| n)
}

/// The tweak of one step: returns (T_W, T_C, NS_child, number of re-hashes),
/// or `None` if the parent scalar is outside its domain or the scalar update
/// leaves the 32-byte domain.
fn accept_tweak<C: Curve>(
    nc_key: &[u8; 32],
    data: &[u8],
    ns_par: &[u8; 32],
    hardened: bool,
) -> Option<([u8; 32], [u8; 32], [u8; 32], u32)> {
    // The parent scalar must be valid (it is a witness value in the anchor
    // relations).
    if !C::is_valid_scalar(ns_par) {
        return None;
    }
    let mut t = hash768(nc_key, data);
    let mut retries = 0u32;
    loop {
        let ts: [u8; 32] = t[0..32].try_into().unwrap();
        let tw: [u8; 32] = t[32..64].try_into().unwrap();
        let tc: [u8; 32] = t[64..96].try_into().unwrap();
        if C::is_valid_tweak(&ts, &tw) {
            let ns = C::child_scalar(ns_par, &ts)?;
            if C::accept_child(&ns, hardened) {
                return Some((tw, tc, ns, retries));
            }
        }
        // T := HASH768(NC, T).
        t = hash768(nc_key, &t);
        retries += 1;
    }
}

/// HASH768 input of a step: NS || NW || <x>_4 (hardened) or K_par || <x>_4.
fn tweak_data<C: Curve>(parent: &QNode, parent_pk: Option<&[u8]>, index: u32) -> Vec<u8> {
    let mut data = Vec::with_capacity(68);
    match parent_pk {
        None => {
            data.extend_from_slice(&C::enc(&parent.ns));
            data.extend_from_slice(&C::enc(&parent.nw));
        }
        Some(pk) => data.extend_from_slice(pk),
    }
    data.extend_from_slice(&index.to_be_bytes());
    data
}

/// Number of re-hashed tweaks on the way from `parent` to its child `index`
/// (`parent_pk` is given for a non-hardened index).
pub fn tweak_retries<C: Curve>(parent: &QNode, parent_pk: Option<&[u8]>, index: u32) -> Option<u32> {
    let data = tweak_data::<C>(parent, parent_pk, index);
    accept_tweak::<C>(&C::enc(&parent.nc), &data, &C::enc(&parent.ns), index >= HARDENED).map(|r| r.3)
}

/// Hardened child and the number of re-hashed tweaks.
pub fn derive_hardened_child_counted<C: Curve>(parent: &QNode, index: u32) -> Option<(QNode, u32)> {
    assert!(index >= HARDENED, "index must be hardened");
    let data = tweak_data::<C>(parent, None, index);
    let (tw, tc, ns, r) = accept_tweak::<C>(&C::enc(&parent.nc), &data, &C::enc(&parent.ns), true)?;
    let node = QNode {
        ns: C::dec(&ns),
        nw: parent.nw.wrapping_add(C::dec(&tw)),
        nc: C::dec(&tc),
    };
    Some((node, r))
}

/// Hardened child (QBIP-32 specification, with retries).
pub fn derive_hardened_child<C: Curve>(parent: &QNode, index: u32) -> Option<QNode> {
    derive_hardened_child_counted::<C>(parent, index).map(|(n, _)| n)
}

/// Non-hardened child, with the parent public key given, and the number of
/// re-hashed tweaks.
pub fn derive_standard_child_with_pk_counted<C: Curve>(
    parent: &QNode,
    parent_pk: &[u8],
    index: u32,
) -> Option<(QNode, u32)> {
    assert!(index < HARDENED, "index must be non-hardened");
    assert_eq!(parent_pk.len(), C::PK_LEN, "wrong public key length");
    let data = tweak_data::<C>(parent, Some(parent_pk), index);
    let (_tw, tc, ns, r) = accept_tweak::<C>(&C::enc(&parent.nc), &data, &C::enc(&parent.ns), false)?;
    let nw = sha256_parts(&[&parent.nw.to_be_bytes(), &index.to_be_bytes()]);
    let node = QNode {
        ns: C::dec(&ns),
        nw: U256::from_be_bytes(&nw),
        nc: C::dec(&tc),
    };
    Some((node, r))
}

/// Non-hardened child (QBIP-32 specification, with retries), with the parent
/// public key given.
pub fn derive_standard_child_with_pk<C: Curve>(parent: &QNode, parent_pk: &[u8], index: u32) -> Option<QNode> {
    derive_standard_child_with_pk_counted::<C>(parent, parent_pk, index).map(|(n, _)| n)
}

// ---------------------------------------------------------------------------
// Scheme implementation
// ---------------------------------------------------------------------------

pub struct Qbip32<C>(PhantomData<C>);

impl<C: Curve> Scheme for Qbip32<C> {
    type Node = QNode;

    // The relations of the paper accept only the first attempt: a root or a
    // tweak that needs a retry (probability below 2^-127 per node) gives no
    // witness. The functions `derive_*` follow the specification with retries.

    fn root(seed: &[u8]) -> Option<QNode> {
        derive_root_counted::<C>(seed).and_then(|(n, r)| (r == 0).then_some(n))
    }

    fn hardened_child(parent: &QNode, index: u32) -> Option<QNode> {
        derive_hardened_child_counted::<C>(parent, index).and_then(|(n, r)| (r == 0).then_some(n))
    }

    fn normal_child_with_pk(parent: &QNode, parent_pk: &[u8], index: u32) -> Option<QNode> {
        derive_standard_child_with_pk_counted::<C>(parent, parent_pk, index).and_then(|(n, r)| (r == 0).then_some(n))
    }

    fn public_key(node: &QNode) -> Option<Vec<u8>> {
        C::pubkey(&C::enc(&node.ns))
    }

    fn scalar(node: &QNode) -> [u8; 32] {
        C::enc(&node.ns)
    }

    fn public_key_from_scalar(scalar: &[u8; 32]) -> Option<Vec<u8>> {
        C::pubkey(scalar)
    }

    fn witness_key(node: &QNode) -> [u8; 32] {
        node.nw.to_be_bytes()
    }
}

#[cfg(test)]
mod spec_vectors;
#[cfg(test)]
mod tests;
