//! BIP32 on secp256k1 [Wui12] with the witness key w of the paper.
//!
//!   root:      I = HMAC-SHA512("Bitcoin seed", seed), k0 = I_L, c0 = I_R
//!              w0 = SHA256(tag0 || seed)
//!   hardened:  I = HMAC-SHA512(c, 0x00 || ser32(k) || <i>_4)
//!              w' = SHA256(tagh || ser32(k) || c || <i>_4)
//!   normal:    I = HMAC-SHA512(c, serP(K) || <i>_4)
//!              w' = SHA256(w || <i>_4)
//!   both:      k' = (k + I_L) mod n, c' = I_R
//!
//! <i>_4 is the 4-byte big-endian index, scalars are 32-byte big-endian.
//! If I_L >= n or k' = 0 the index gives no valid key (`None`).

use k256::elliptic_curve::bigint::U256;
use k256::elliptic_curve::ops::Reduce;
use k256::elliptic_curve::sec1::ToEncodedPoint;
use k256::elliptic_curve::PrimeField;
use k256::{ProjectivePoint, Scalar};
use serde::{Deserialize, Serialize};

use crate::scheme::{Scheme, HARDENED};
use crate::sha::{hmac_sha512, sha256_parts};

const TAG_ROOT: &[u8] = b"ZKPoSP-secp256k1 root";
const TAG_HARDENED: &[u8] = b"ZKPoSP-secp256k1 hardened";

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct SecpNode {
    pub k: [u8; 32],
    pub cc: [u8; 32],
    pub w: [u8; 32],
}

pub struct Bip32Secp256k1;

/// Scalar from 32 big-endian bytes; `None` if >= n or zero.
fn strict_scalar(be: &[u8; 32]) -> Option<Scalar> {
    let s = Option::<Scalar>::from(Scalar::from_repr((*be).into()))?;
    (s != Scalar::ZERO).then_some(s)
}

fn pubkey(k: &[u8; 32]) -> Option<Vec<u8>> {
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
    // The parent key must satisfy 0 < k < n (it is a witness value in the
    // anchor relations).
    let k = strict_scalar(&parent.k)? + il;
    if k == Scalar::ZERO {
        return None;
    }
    Some((k.to_repr().into(), i[32..].try_into().unwrap()))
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
            w: sha256_parts(&[TAG_ROOT, seed]),
        })
    }

    fn hardened_child(p: &SecpNode, index: u32) -> Option<SecpNode> {
        assert!(index >= HARDENED, "index must be hardened");
        let idx = index.to_be_bytes();
        let mut data = [0u8; 37];
        data[1..33].copy_from_slice(&p.k);
        data[33..37].copy_from_slice(&idx);
        let (k, cc) = step(p, &data)?;
        let w = sha256_parts(&[TAG_HARDENED, &p.k, &p.cc, &idx]);
        Some(SecpNode { k, cc, w })
    }

    fn normal_child_with_pk(p: &SecpNode, parent_pk: &[u8], index: u32) -> Option<SecpNode> {
        assert!(index < HARDENED, "index must be non-hardened");
        assert_eq!(parent_pk.len(), 33, "wrong public key length");
        let idx = index.to_be_bytes();
        let mut data = [0u8; 37];
        data[..33].copy_from_slice(parent_pk);
        data[33..37].copy_from_slice(&idx);
        let (k, cc) = step(p, &data)?;
        let w = sha256_parts(&[&p.w, &idx]);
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

#[cfg(test)]
mod tests {
    use super::*;

    fn h(s: &str) -> Vec<u8> {
        hex::decode(s).unwrap()
    }

    /// BIP-32 test vector 1 (k, c, K of m and m/0H).
    #[test]
    fn bip32_test_vector_1() {
        let seed = h("000102030405060708090a0b0c0d0e0f");
        let m = Bip32Secp256k1::root(&seed).unwrap();
        assert_eq!(m.k.to_vec(), h("e8f32e723decf4051aefac8e2c93c9c5b214313817cdb01a1494b917c8436b35"));
        assert_eq!(m.cc.to_vec(), h("873dff81c02f525623fd1fe5167eac3a55a049de3d314bb42ee227ffed37d508"));
        assert_eq!(
            Bip32Secp256k1::public_key(&m).unwrap(),
            h("0339a36013301597daef41fbe593a02cc513d0b55527ec2df1050e2e8ff49c85c2")
        );
        let c = Bip32Secp256k1::hardened_child(&m, HARDENED).unwrap();
        assert_eq!(c.k.to_vec(), h("edb2e14f9ee77d26dd93b4ecede8d16ed408ce149b6cd80b0715a2d911a0afea"));
        assert_eq!(c.cc.to_vec(), h("47fdacbd0f1097043b78c63c20c34ef4ed9a111d980047ad16282c7ae6236141"));
        assert_eq!(
            Bip32Secp256k1::public_key(&c).unwrap(),
            h("035a784662a4a20a65bf6aab9ae98a6c068a81c52e4b032c0fb5400c706cfccc56")
        );
    }

    #[test]
    fn witness_keys() {
        let seed = h("000102030405060708090a0b0c0d0e0f");
        let m = Bip32Secp256k1::root(&seed).unwrap();
        assert_eq!(m.w, sha256_parts(&[TAG_ROOT, &seed]));
        let c = Bip32Secp256k1::hardened_child(&m, HARDENED).unwrap();
        assert_eq!(c.w, sha256_parts(&[TAG_HARDENED, &m.k, &m.cc, &HARDENED.to_be_bytes()]));
        let n = Bip32Secp256k1::normal_child(&c, 1).unwrap();
        assert_eq!(n.w, sha256_parts(&[&c.w, &1u32.to_be_bytes()]));
    }
}
