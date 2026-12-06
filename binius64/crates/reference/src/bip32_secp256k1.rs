//! BIP32 on secp256k1 with the witness key w. The witness-key chain uses
//! Keccak-256.
//!
//!   root:      I = HMAC-SHA512("Bitcoin seed", seed), k0 = I_L, c0 = I_R
//!              w0 = Keccak256(tag0 || seed)
//!   hardened:  I = HMAC-SHA512(c, 0x00 || ser32(k) || <i>_4)
//!              w' = Keccak256(tagh || ser32(k) || c || <i>_4)
//!   normal:    I = HMAC-SHA512(c, serP(K) || <i>_4)
//!              w' = Keccak256(w || <i>_4)
//!   both:      k' = (k + I_L) mod n, c' = I_R
//!
//! <i>_4 is the 4-byte big-endian index, scalars are 32-byte big-endian.
//! If I_L >= n or k' = 0 the index gives no valid key (`None`).

use k256::elliptic_curve::PrimeField;
use k256::elliptic_curve::bigint::U256;
use k256::elliptic_curve::ops::Reduce;
use k256::elliptic_curve::sec1::ToEncodedPoint;
use k256::{FieldBytes, ProjectivePoint, Scalar};

use super::{HARDENED, Scheme, hmac_sha512, keccak256_parts};

pub const TAG_ROOT: &[u8] = b"ZKPoSP-secp256k1 root";
pub const TAG_HARDENED: &[u8] = b"ZKPoSP-secp256k1 hardened";

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct SecpNode {
    pub k: [u8; 32],
    pub cc: [u8; 32],
    pub w: [u8; 32],
}

pub struct Bip32Secp256k1;

/// Scalar from 32 big-endian bytes; `None` if >= n or zero.
fn strict_scalar(be: &[u8; 32]) -> Option<Scalar> {
    let s = Option::<Scalar>::from(Scalar::from_repr(FieldBytes::from(*be)))?;
    (s != Scalar::ZERO).then_some(s)
}

/// Compressed SEC1 public key of a big-endian scalar.
pub fn pubkey(k: &[u8; 32]) -> Option<Vec<u8>> {
    let s = <Scalar as Reduce<U256>>::reduce(U256::from_be_slice(k));
    if bool::from(s.is_zero()) {
        return None;
    }
    let point = (ProjectivePoint::GENERATOR * s).to_affine();
    Some(point.to_encoded_point(true).as_bytes().to_vec())
}

/// (k', c') from the parent and the HMAC data.
fn step(parent: &SecpNode, data: &[u8]) -> Option<([u8; 32], [u8; 32])> {
    let i = hmac_sha512(&parent.cc, data);
    let il = strict_scalar(i[..32].try_into().unwrap())?;
    let k = <Scalar as Reduce<U256>>::reduce(U256::from_be_slice(&parent.k)) + il;
    if k == Scalar::ZERO {
        return None;
    }
    let k_bytes: [u8; 32] = k.to_repr().into();
    Some((k_bytes, i[32..].try_into().unwrap()))
}

impl Scheme for Bip32Secp256k1 {
    type Node = SecpNode;

    fn root(seed: &[u8]) -> Option<SecpNode> {
        let i = hmac_sha512(b"Bitcoin seed", seed);
        let k: [u8; 32] = i[..32].try_into().unwrap();
        strict_scalar(&k)?;
        Some(SecpNode {
            k,
            cc: i[32..].try_into().unwrap(),
            w: keccak256_parts(&[TAG_ROOT, seed]),
        })
    }

    fn hardened_child(p: &SecpNode, index: u32) -> Option<SecpNode> {
        if index < HARDENED {
            return None;
        }
        let idx = index.to_be_bytes();
        let mut data = [0u8; 37];
        data[1..33].copy_from_slice(&p.k);
        data[33..37].copy_from_slice(&idx);
        let (k, cc) = step(p, &data)?;
        let w = keccak256_parts(&[TAG_HARDENED, &p.k, &p.cc, &idx]);
        Some(SecpNode { k, cc, w })
    }

    fn normal_child_with_pk(p: &SecpNode, parent_pk: &[u8], index: u32) -> Option<SecpNode> {
        if index >= HARDENED || parent_pk.len() != 33 {
            return None;
        }
        let idx = index.to_be_bytes();
        let mut data = [0u8; 37];
        data[..33].copy_from_slice(parent_pk);
        data[33..37].copy_from_slice(&idx);
        let (k, cc) = step(p, &data)?;
        let w = keccak256_parts(&[&p.w, &idx]);
        Some(SecpNode { k, cc, w })
    }

    fn public_key(node: &SecpNode) -> Option<Vec<u8>> {
        pubkey(&node.k)
    }

    fn scalar(node: &SecpNode) -> [u8; 32] {
        node.k
    }

    fn public_key_from_scalar(scalar: &[u8; 32]) -> Option<Vec<u8>> {
        pubkey(scalar)
    }

    fn witness_key(node: &SecpNode) -> [u8; 32] {
        node.w
    }
}
