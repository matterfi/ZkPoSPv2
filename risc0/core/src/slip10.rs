//! SLIP-10/Ed25519 [HR16]: hardened derivation only. The witness key is the
//! chain code, so the hash binding is h_c = SHA256(c_n).
//!
//!   root:      I = HMAC-SHA512("ed25519 seed", seed), kL = I[:32], c = I[32:]
//!   hardened:  I = HMAC-SHA512(c, 0x00 || kL || <i>_4), kL' = I[:32], c' = I[32:]
//!
//! <i>_4 is the 4-byte big-endian index. kL is the RFC 8032 private key of
//! the node: the signing scalar is s = Clamp(SHA512(kL)[0:32]) and K = s·B.
//! The post-Q-day relation publishes s.

use curve25519_dalek::constants::ED25519_BASEPOINT_POINT;
use curve25519_dalek::scalar::Scalar;
use serde::{Deserialize, Serialize};

use crate::scheme::{Scheme, HARDENED};
use crate::sha::{hmac_sha512, sha512};

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct SlipNode {
    pub kl: [u8; 32],
    pub c: [u8; 32],
}

pub struct Slip10Ed25519;

fn split(i: &[u8; 64]) -> SlipNode {
    SlipNode { kl: i[..32].try_into().unwrap(), c: i[32..].try_into().unwrap() }
}

/// Signing scalar s = Clamp(SHA512(kL)[0:32]) (RFC 8032): bits 0, 1, 2 and
/// 255 cleared, bit 254 set.
pub fn signing_scalar(kl: &[u8; 32]) -> [u8; 32] {
    let h = sha512(kl);
    let mut s: [u8; 32] = h[..32].try_into().unwrap();
    s[0] &= 0b1111_1000;
    s[31] &= 0b0111_1111;
    s[31] |= 0b0100_0000;
    s
}

/// K = s·B for a signing scalar s (little-endian).
fn pubkey_from_scalar(s: &[u8; 32]) -> Vec<u8> {
    let s = Scalar::from_bytes_mod_order(*s);
    (ED25519_BASEPOINT_POINT * s).compress().to_bytes().to_vec()
}

impl Scheme for Slip10Ed25519 {
    type Node = SlipNode;

    /// The seed must have 16 to 64 bytes.
    fn root(seed: &[u8]) -> Option<SlipNode> {
        if !(16..=64).contains(&seed.len()) {
            return None;
        }
        Some(split(&hmac_sha512(b"ed25519 seed", seed)))
    }

    fn hardened_child(p: &SlipNode, index: u32) -> Option<SlipNode> {
        assert!(index >= HARDENED, "index must be hardened");
        let mut data = [0u8; 37];
        data[1..33].copy_from_slice(&p.kl);
        data[33..37].copy_from_slice(&index.to_be_bytes());
        Some(split(&hmac_sha512(&p.c, &data)))
    }

    /// SLIP-10/Ed25519 has no non-hardened derivation.
    fn normal_child_with_pk(_: &SlipNode, _: &[u8], _: u32) -> Option<SlipNode> {
        None
    }

    fn public_key(node: &SlipNode) -> Option<Vec<u8>> {
        Some(pubkey_from_scalar(&signing_scalar(&node.kl)))
    }

    /// The signing scalar s, not the private key kL.
    fn scalar(node: &SlipNode) -> [u8; 32] {
        signing_scalar(&node.kl)
    }

    fn public_key_from_scalar(scalar: &[u8; 32]) -> Option<Vec<u8>> {
        Some(pubkey_from_scalar(scalar))
    }

    fn witness_key(node: &SlipNode) -> [u8; 32] {
        node.c
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn h(s: &str) -> Vec<u8> {
        hex::decode(s).unwrap()
    }

    /// SLIP-0010 test vector 1 for Ed25519 (kL, c and K of m and m/0H).
    #[test]
    fn slip10_test_vector_1() {
        let m = Slip10Ed25519::root(&h("000102030405060708090a0b0c0d0e0f")).unwrap();
        assert_eq!(m.kl.to_vec(), h("2b4be7f19ee27bbf30c667b642d5f4aa69fd169872f8fc3059c08ebae2eb19e7"));
        assert_eq!(m.c.to_vec(), h("90046a93de5380a72b5e45010748567d5ea02bbf6522f979e05c0d8d8ca9fffb"));
        let c = Slip10Ed25519::hardened_child(&m, HARDENED).unwrap();
        assert_eq!(c.kl.to_vec(), h("68e0fe46dfb67e368c75379acec591dad19df3cde26e63b93a8e704f1dade7a3"));
        assert_eq!(c.c.to_vec(), h("8b59aa11380b624e81507a27fedda59fea6d0b779a778918a2fd3590e16e9c69"));
        // The vector gives K with a 0x00 prefix.
        assert_eq!(
            Slip10Ed25519::public_key(&m).unwrap(),
            h("a4b2856bfec510abab89753fac1ac0e1112364e7d250545963f135f2a33188ed")
        );
        assert_eq!(
            Slip10Ed25519::public_key(&c).unwrap(),
            h("8c8a13df77a28f3445213a0f432fde644acaa215fc72dcdf300d5efaa85d350c")
        );
        // The post-Q-day scalar gives the same key.
        let s = Slip10Ed25519::scalar(&c);
        assert_eq!(Slip10Ed25519::public_key_from_scalar(&s), Slip10Ed25519::public_key(&c));
    }
}
