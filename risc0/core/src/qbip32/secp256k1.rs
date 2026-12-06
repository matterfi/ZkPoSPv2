//! QBIP32 on secp256k1: big-endian scalars, NS = (NS_par + T_S) mod n.

use k256::elliptic_curve::bigint::U256 as K256U256;
use k256::elliptic_curve::ops::Reduce;
use k256::elliptic_curve::sec1::ToEncodedPoint;
use k256::{ProjectivePoint, Scalar};

use super::{Curve, U256};

pub struct Secp256k1;

/// Group order n, big-endian.
const N: [u8; 32] = [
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

    fn root_scalar(raw: &[u8; 32]) -> Option<[u8; 32]> {
        Self::is_valid_scalar(raw).then_some(*raw)
    }

    /// QBIP-32 specification: 0 < T_S < n and T_W != 0.
    fn is_valid_tweak(ts: &[u8; 32], tw: &[u8; 32]) -> bool {
        Self::is_valid_scalar(ts) && tw.iter().any(|&b| b != 0)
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
        if carry != 0 || !lt_be(&res, &N) {
            let mut borrow: i16 = 0;
            for i in (0..32).rev() {
                let d = res[i] as i16 - N[i] as i16 - borrow;
                res[i] = d as u8;
                borrow = if d < 0 { 1 } else { 0 };
            }
        }
        Some(res)
    }

    fn is_valid_scalar(ns: &[u8; 32]) -> bool {
        ns.iter().any(|&b| b != 0) && lt_be(ns, &N)
    }

    fn pubkey(ns: &[u8; 32]) -> Option<Vec<u8>> {
        let s = <Scalar as Reduce<K256U256>>::reduce(K256U256::from_be_slice(ns));
        if bool::from(s.is_zero()) {
            return None;
        }
        let point = (ProjectivePoint::GENERATOR * s).to_affine();
        Some(point.to_encoded_point(true).as_bytes().to_vec())
    }
}
