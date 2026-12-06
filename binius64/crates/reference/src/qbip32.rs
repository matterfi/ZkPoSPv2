//! QBIP32 on secp256k1 and Ed25519.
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
//! <x>_4 is the 4-byte big-endian index. In the SHA-256 input NW is
//! serialized big-endian, as in the hash binding h_nw = Keccak256(NW).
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

use core::marker::PhantomData;

use curve25519_dalek::constants::ED25519_BASEPOINT_POINT;
use curve25519_dalek::scalar::Scalar as EdScalar;
use k256::elliptic_curve::bigint::U256 as K256U256;
use k256::elliptic_curve::ops::Reduce;
use k256::elliptic_curve::sec1::ToEncodedPoint;
use k256::{ProjectivePoint, Scalar as SecpScalar};

use super::{HARDENED, Scheme, sha256_parts};
use crate::hash::hash768;

/// 256-bit unsigned integer, four little-endian u64 limbs.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct U256(pub [u64; 4]);

impl U256 {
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

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct QNode {
    pub ns: U256,
    pub nw: U256,
    pub nc: U256,
}

/// The only curve-specific part of QBIP32.
pub trait Curve {
    /// Curve name in the root domain-separation string.
    const TAG: &'static str;
    /// Length of a compressed public key.
    const PK_LEN: usize;

    /// Byte encoding of NS, NW, NC used in the HASH768 inputs.
    fn enc(u: &U256) -> [u8; 32];
    fn dec(b: &[u8; 32]) -> U256;

    /// Root scalar from the first 32 output bytes; `None` if rejected.
    fn root_scalar(raw: &[u8; 32]) -> Option<[u8; 32]>;
    /// Tweak acceptance rule on T_S (before computing NS_child).
    fn is_valid_tweak(ts: &[u8; 32]) -> bool;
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

/// Root node and the number of rejected root scalars before it (0 in all
/// but negligibly many cases; the circuits prove only the case 0). `None` if
/// the seed is shorter than 32 bytes.
pub fn derive_root_counted<C: Curve>(seed: &[u8]) -> Option<(QNode, u32)> {
    if seed.len() < MIN_SEED_LEN {
        return None;
    }
    let tag = root_tag::<C>();
    let mut key = seed.to_vec();
    for retries in 0u32.. {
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
    }
    unreachable!()
}

/// Root node. `None` if the seed is shorter than 32 bytes.
pub fn derive_root<C: Curve>(seed: &[u8]) -> Option<QNode> {
    derive_root_counted::<C>(seed).map(|(n, _)| n)
}

/// Tweak of one step: returns (T_W, T_C, NS_child, number of re-hashes), or
/// `None` if the parent scalar is outside its domain or the scalar update
/// leaves the 32-byte domain.
fn accept_tweak<C: Curve>(
    nc_key: &[u8; 32],
    data: &[u8],
    ns_par: &[u8; 32],
    hardened: bool,
) -> Option<([u8; 32], [u8; 32], [u8; 32], u32)> {
    if !C::is_valid_scalar(ns_par) {
        return None;
    }
    let mut t = hash768(nc_key, data);
    for retries in 0u32.. {
        let ts: [u8; 32] = t[0..32].try_into().unwrap();
        let tw: [u8; 32] = t[32..64].try_into().unwrap();
        let tc: [u8; 32] = t[64..96].try_into().unwrap();
        if C::is_valid_tweak(&ts) && tw != [0u8; 32] {
            let ns = C::child_scalar(ns_par, &ts)?;
            if C::accept_child(&ns, hardened) {
                return Some((tw, tc, ns, retries));
            }
        }
        // T := HASH768(NC, T).
        t = hash768(nc_key, &t);
    }
    unreachable!()
}

/// Number of re-hashed tweaks on the way from `parent` to its child `index`
/// (0 in all but negligibly many cases; the circuits prove only the case 0).
pub fn tweak_retries<C: Curve>(parent: &QNode, parent_pk: Option<&[u8]>, index: u32) -> Option<u32> {
    let data = tweak_data::<C>(parent, parent_pk, index)?;
    accept_tweak::<C>(&C::enc(&parent.nc), &data, &C::enc(&parent.ns), index >= HARDENED).map(|r| r.3)
}

/// HASH768 input of a step: NS || NW || <x>_4 (hardened) or K_par || <x>_4.
fn tweak_data<C: Curve>(parent: &QNode, parent_pk: Option<&[u8]>, index: u32) -> Option<Vec<u8>> {
    let mut data = Vec::with_capacity(68);
    if index >= HARDENED {
        data.extend_from_slice(&C::enc(&parent.ns));
        data.extend_from_slice(&C::enc(&parent.nw));
    } else {
        let pk = parent_pk?;
        if pk.len() != C::PK_LEN {
            return None;
        }
        data.extend_from_slice(pk);
    }
    data.extend_from_slice(&index.to_be_bytes());
    Some(data)
}

/// Hardened child and the number of re-hashed tweaks.
pub fn derive_hardened_child_counted<C: Curve>(parent: &QNode, index: u32) -> Option<(QNode, u32)> {
    if index < HARDENED {
        return None;
    }
    let data = tweak_data::<C>(parent, None, index)?;
    let (tw, tc, ns, r) = accept_tweak::<C>(&C::enc(&parent.nc), &data, &C::enc(&parent.ns), true)?;
    Some((QNode { ns: C::dec(&ns), nw: parent.nw.wrapping_add(C::dec(&tw)), nc: C::dec(&tc) }, r))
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
    if index >= HARDENED {
        return None;
    }
    let data = tweak_data::<C>(parent, Some(parent_pk), index)?;
    let (_tw, tc, ns, r) = accept_tweak::<C>(&C::enc(&parent.nc), &data, &C::enc(&parent.ns), false)?;
    let nw = sha256_parts(&[&parent.nw.to_be_bytes(), &index.to_be_bytes()]);
    Some((QNode { ns: C::dec(&ns), nw: U256::from_be_bytes(&nw), nc: C::dec(&tc) }, r))
}

/// Non-hardened child (QBIP-32 specification, with retries), with the parent
/// public key given.
pub fn derive_standard_child_with_pk<C: Curve>(parent: &QNode, parent_pk: &[u8], index: u32) -> Option<QNode> {
    derive_standard_child_with_pk_counted::<C>(parent, parent_pk, index).map(|(n, _)| n)
}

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

    /// NW serialized big-endian on both curves.
    fn witness_key(node: &QNode) -> [u8; 32] {
        node.nw.to_be_bytes()
    }
}

// ---------------------------------------------------------------------------
// secp256k1: big-endian scalars, NS = (NS_par + T_S) mod n.
// ---------------------------------------------------------------------------

pub struct Secp256k1;

/// secp256k1 group order n, big-endian.
pub const SECP_N: [u8; 32] = [
    0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xfe,
    0xba, 0xae, 0xdc, 0xe6, 0xaf, 0x48, 0xa0, 0x3b, 0xbf, 0xd2, 0x5e, 0x8c, 0xd0, 0x36, 0x41, 0x41,
];

/// a < b for 32-byte big-endian integers.
fn lt_be(a: &[u8; 32], b: &[u8; 32]) -> bool {
    for i in 0..32 {
        if a[i] != b[i] {
            return a[i] < b[i];
        }
    }
    false
}

impl Curve for Secp256k1 {
    const TAG: &'static str = "secp256k1";
    const PK_LEN: usize = 33;

    fn enc(u: &U256) -> [u8; 32] {
        u.to_be_bytes()
    }

    fn dec(b: &[u8; 32]) -> U256 {
        U256::from_be_bytes(b)
    }

    /// 0 < NS_0 < n.
    fn root_scalar(raw: &[u8; 32]) -> Option<[u8; 32]> {
        Self::is_valid_scalar(raw).then_some(*raw)
    }

    /// 0 < T_S < n.
    fn is_valid_tweak(ts: &[u8; 32]) -> bool {
        Self::is_valid_scalar(ts)
    }

    /// NS_child != 0 (k_x > 0 at a hardened step, P_x not the point at
    /// infinity at a non-hardened step).
    fn accept_child(ns: &[u8; 32], _hardened: bool) -> bool {
        Self::is_valid_scalar(ns)
    }

    fn child_scalar(ns_par: &[u8; 32], ts: &[u8; 32]) -> Option<[u8; 32]> {
        let mut carry: u16 = 0;
        let mut res = [0u8; 32];
        for i in (0..32).rev() {
            let s = ns_par[i] as u16 + ts[i] as u16 + carry;
            res[i] = s as u8;
            carry = s >> 8;
        }
        if carry != 0 || !lt_be(&res, &SECP_N) {
            let mut borrow: i16 = 0;
            for i in (0..32).rev() {
                let d = res[i] as i16 - SECP_N[i] as i16 - borrow;
                res[i] = d as u8;
                borrow = if d < 0 { 1 } else { 0 };
            }
        }
        Some(res)
    }

    fn is_valid_scalar(ns: &[u8; 32]) -> bool {
        ns.iter().any(|&b| b != 0) && lt_be(ns, &SECP_N)
    }

    fn pubkey(ns: &[u8; 32]) -> Option<Vec<u8>> {
        let s = <SecpScalar as Reduce<K256U256>>::reduce(K256U256::from_be_slice(ns));
        if bool::from(s.is_zero()) {
            return None;
        }
        let point = (ProjectivePoint::GENERATOR * s).to_affine();
        Some(point.to_encoded_point(true).as_bytes().to_vec())
    }
}

// ---------------------------------------------------------------------------
// Ed25519: little-endian scalars, NS = NS_par + 8·T_S[0..28] (integer addition).
// ---------------------------------------------------------------------------

pub struct Ed25519;

impl Curve for Ed25519 {
    const TAG: &'static str = "ed25519";
    const PK_LEN: usize = 32;

    fn enc(u: &U256) -> [u8; 32] {
        u.to_le_bytes()
    }

    fn dec(b: &[u8; 32]) -> U256 {
        U256::from_le_bytes(b)
    }

    /// Clear bits 0, 1, 2, 253, 255 and set bit 254. Always accepted
    /// (NS > 0).
    fn root_scalar(raw: &[u8; 32]) -> Option<[u8; 32]> {
        let mut kl = *raw;
        kl[0] &= 0b1111_1000;
        kl[31] &= 0b0101_1111;
        kl[31] |= 0b0100_0000;
        Some(kl)
    }

    /// T_S[0..28] != 0.
    fn is_valid_tweak(ts: &[u8; 32]) -> bool {
        ts[..28].iter().any(|&b| b != 0)
    }

    /// Non-hardened: P_x is not the identity, that is NS_child mod l != 0.
    /// Hardened: k_x > 0, which always holds (NS_child > NS_par > 0).
    fn accept_child(ns: &[u8; 32], hardened: bool) -> bool {
        hardened || EdScalar::from_bytes_mod_order(*ns) != EdScalar::ZERO
    }

    /// NS_par + 8·T_S[0..28] as an integer; `None` if it is 2^256 or more.
    fn child_scalar(ns_par: &[u8; 32], ts: &[u8; 32]) -> Option<[u8; 32]> {
        let mut t = [0u8; 32];
        t[..28].copy_from_slice(&ts[..28]);
        // 8·T_S[0..28] < 2^227 fits in 32 bytes.
        let mut t8 = [0u8; 32];
        let mut carry: u16 = 0;
        for i in 0..32 {
            let v = ((t[i] as u16) << 3) | carry;
            t8[i] = v as u8;
            carry = v >> 8;
        }
        let mut res = [0u8; 32];
        let mut carry: u16 = 0;
        for i in 0..32 {
            let v = ns_par[i] as u16 + t8[i] as u16 + carry;
            res[i] = v as u8;
            carry = v >> 8;
        }
        (carry == 0).then_some(res)
    }

    /// NS is a multiple of 8 and NS mod l != 0.
    fn is_valid_scalar(ns: &[u8; 32]) -> bool {
        ns[0] & 7 == 0 && EdScalar::from_bytes_mod_order(*ns) != EdScalar::ZERO
    }

    fn pubkey(ns: &[u8; 32]) -> Option<Vec<u8>> {
        let s = EdScalar::from_bytes_mod_order(*ns);
        if s == EdScalar::ZERO {
            return None;
        }
        Some((ED25519_BASEPOINT_POINT * s).compress().to_bytes().to_vec())
    }
}

pub type Qbip32Secp256k1 = Qbip32<Secp256k1>;
pub type Qbip32Ed25519 = Qbip32<Ed25519>;
