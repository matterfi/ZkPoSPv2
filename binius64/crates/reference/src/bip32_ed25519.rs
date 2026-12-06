//! BIP32-Ed25519 with the witness key w.
//! The root chain code uses SHA-256 (defined by the standard); the
//! witness-key chain uses Keccak-256.
//!
//!   root:      (kL0, kR0) = Tweak(SHA512(seed)), c0 = SHA256(0x01 || seed)
//!              w0 = Keccak256(tag0 || seed)
//!   hardened:  Z = HMAC-SHA512(c, 0x00 || kL || kR || <i>_4)
//!              c' = HMAC-SHA512(c, 0x01 || kL || kR || <i>_4)[32:]
//!              w' = Keccak256(tagh || kL || kR || c || <i>_4)
//!   normal:    Z = HMAC-SHA512(c, 0x02 || A || <i>_4)
//!              c' = HMAC-SHA512(c, 0x03 || A || <i>_4)[32:]
//!              w' = Keccak256(w || <i>_4)
//!   both:      kL' = kL + 8·Z[0:28] (integer addition; a result of 2^256 or
//!              more is invalid), kR' = kR + Z[32:64] mod 2^256
//!
//! The parent kL must be a multiple of 8 (always the case below a valid root;
//! checked for the anchor parent given as a witness).
//!
//! A = kL·B. <i>_4 is the 4-byte little-endian index; all values are LE.
//! Root: if bit 253 of SHA512(seed)[0:32] is set the seed is discarded
//! (`root` returns `None`); otherwise Tweak clears bits 0, 1, 2, 255 and
//! sets bit 254 of kL.

use curve25519_dalek::constants::ED25519_BASEPOINT_POINT;
use curve25519_dalek::scalar::Scalar;

use super::{HARDENED, Scheme, hmac_sha512, keccak256_parts, sha256_parts, sha512};

pub const TAG_ROOT: &[u8] = b"ZKPoSP-ed25519 root";
pub const TAG_HARDENED: &[u8] = b"ZKPoSP-ed25519 hardened";

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct EdNode {
    pub kl: [u8; 32],
    pub kr: [u8; 32],
    pub cc: [u8; 32],
    pub w: [u8; 32],
}

pub struct Bip32Ed25519;

/// (a + b) mod 2^256, little-endian.
pub fn add_le(a: &[u8; 32], b: &[u8; 32]) -> [u8; 32] {
    let mut r = [0u8; 32];
    let mut carry: u16 = 0;
    for i in 0..32 {
        let s = a[i] as u16 + b[i] as u16 + carry;
        r[i] = s as u8;
        carry = s >> 8;
    }
    r
}

/// a + 8·b28 as an integer, little-endian; b28 is the 28-byte Z_L. `None` if
/// the result is 2^256 or more.
pub fn add_mul8_le(a: &[u8; 32], b28: &[u8]) -> Option<[u8; 32]> {
    let mut b = [0u8; 32];
    b[..28].copy_from_slice(&b28[..28]);
    let mut b8 = [0u8; 32];
    let mut carry: u16 = 0;
    for i in 0..32 {
        let v = ((b[i] as u16) << 3) | carry;
        b8[i] = v as u8;
        carry = v >> 8;
    }
    // 8·Z_L < 2^227 has no carry out; the sum must not overflow.
    let mut r = [0u8; 32];
    let mut carry: u16 = 0;
    for i in 0..32 {
        let s = a[i] as u16 + b8[i] as u16 + carry;
        r[i] = s as u8;
        carry = s >> 8;
    }
    (carry == 0).then_some(r)
}

/// Ed25519 public key (kL mod l)·B, compressed.
pub fn pubkey(kl: &[u8; 32]) -> Vec<u8> {
    let s = Scalar::from_bytes_mod_order(*kl);
    (ED25519_BASEPOINT_POINT * s).compress().to_bytes().to_vec()
}

/// Child (kL, kR, c) from the two HMAC outputs. `None` if the parent kL is not
/// a multiple of 8 or the child kL overflows.
fn child(parent: &EdNode, z: &[u8; 64], cfull: &[u8; 64], w: [u8; 32]) -> Option<EdNode> {
    if parent.kl[0] & 7 != 0 {
        return None;
    }
    Some(EdNode {
        kl: add_mul8_le(&parent.kl, &z[0..28])?,
        kr: add_le(&parent.kr, z[32..64].try_into().unwrap()),
        cc: cfull[32..].try_into().unwrap(),
        w,
    })
}

impl Scheme for Bip32Ed25519 {
    type Node = EdNode;

    fn root(seed: &[u8]) -> Option<EdNode> {
        let h = sha512(seed);
        let mut kl: [u8; 32] = h[..32].try_into().unwrap();
        let kr: [u8; 32] = h[32..].try_into().unwrap();
        if kl[31] & 0b0010_0000 != 0 {
            return None;
        }
        kl[0] &= 0b1111_1000;
        kl[31] &= 0b0111_1111;
        kl[31] |= 0b0100_0000;
        Some(EdNode {
            kl,
            kr,
            cc: sha256_parts(&[&[0x01], seed]),
            w: keccak256_parts(&[TAG_ROOT, seed]),
        })
    }

    fn hardened_child(p: &EdNode, index: u32) -> Option<EdNode> {
        if index < HARDENED {
            return None;
        }
        let idx = index.to_le_bytes();
        let mut data = [0u8; 69];
        data[1..33].copy_from_slice(&p.kl);
        data[33..65].copy_from_slice(&p.kr);
        data[65..69].copy_from_slice(&idx);
        data[0] = 0x00;
        let z = hmac_sha512(&p.cc, &data);
        data[0] = 0x01;
        let cfull = hmac_sha512(&p.cc, &data);
        let w = keccak256_parts(&[TAG_HARDENED, &p.kl, &p.kr, &p.cc, &idx]);
        child(p, &z, &cfull, w)
    }

    fn normal_child_with_pk(p: &EdNode, parent_pk: &[u8], index: u32) -> Option<EdNode> {
        if index >= HARDENED || parent_pk.len() != 32 {
            return None;
        }
        let idx = index.to_le_bytes();
        let mut data = [0u8; 37];
        data[1..33].copy_from_slice(parent_pk);
        data[33..37].copy_from_slice(&idx);
        data[0] = 0x02;
        let z = hmac_sha512(&p.cc, &data);
        data[0] = 0x03;
        let cfull = hmac_sha512(&p.cc, &data);
        let w = keccak256_parts(&[&p.w, &idx]);
        child(p, &z, &cfull, w)
    }

    fn public_key(node: &EdNode) -> Option<Vec<u8>> {
        Some(pubkey(&node.kl))
    }

    fn scalar(node: &EdNode) -> [u8; 32] {
        node.kl
    }

    fn public_key_from_scalar(scalar: &[u8; 32]) -> Option<Vec<u8>> {
        Some(pubkey(scalar))
    }

    fn witness_key(node: &EdNode) -> [u8; 32] {
        node.w
    }
}
