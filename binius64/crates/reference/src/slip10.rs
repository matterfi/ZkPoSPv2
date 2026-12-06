//! SLIP-10/Ed25519: hardened derivation only.
//! The witness key is the chain code, so the hash binding is
//! h_c = Keccak256(c_n).
//!
//!   root:      I = HMAC-SHA512("ed25519 seed", seed), kL = I[:32], c = I[32:]
//!   hardened:  I = HMAC-SHA512(c, 0x00 || kL || <i>_4), kL' = I[:32], c' = I[32:]
//!
//! <i>_4 is the 4-byte big-endian index. The public key is the Ed25519
//! public key of the private key kL (RFC 8032): a = clamp(SHA512(kL)[:32]),
//! K = a·B. This is the key of standard SLIP-0010 wallets.
//!
//! The post-Q-day relations publish the signing scalar
//! a = clamp(SHA512(kL)[:32]), not kL (paper, post-Q-day section).

use super::{HARDENED, Scheme, bip32_ed25519, hmac_sha512, sha512};

/// RFC 8032 signing scalar of the private key kL: clamp(SHA512(kL)[:32]),
/// little-endian.
pub fn signing_scalar(kl: &[u8; 32]) -> [u8; 32] {
    let h = sha512(kl);
    let mut a: [u8; 32] = h[..32].try_into().unwrap();
    a[0] &= 0b1111_1000;
    a[31] &= 0b0111_1111;
    a[31] |= 0b0100_0000;
    a
}

/// SLIP-0010 / RFC 8032 public key of the private key kL.
pub fn pubkey(kl: &[u8; 32]) -> Vec<u8> {
    bip32_ed25519::pubkey(&signing_scalar(kl))
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct SlipNode {
    pub kl: [u8; 32],
    pub c: [u8; 32],
}

pub struct Slip10Ed25519;

fn split(i: &[u8; 64]) -> SlipNode {
    SlipNode { kl: i[..32].try_into().unwrap(), c: i[32..].try_into().unwrap() }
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
        if index < HARDENED {
            return None;
        }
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
        Some(pubkey(&node.kl))
    }

    /// The signing scalar a = clamp(SHA512(kL)[:32]).
    fn scalar(node: &SlipNode) -> [u8; 32] {
        signing_scalar(&node.kl)
    }

    /// K = a·B for the signing scalar a.
    fn public_key_from_scalar(scalar: &[u8; 32]) -> Option<Vec<u8>> {
        Some(bip32_ed25519::pubkey(scalar))
    }

    fn witness_key(node: &SlipNode) -> [u8; 32] {
        node.c
    }
}
