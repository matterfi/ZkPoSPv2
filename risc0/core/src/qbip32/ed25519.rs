//! QBIP32 on Ed25519: little-endian scalars, BIP32-Ed25519 conventions,
//! NS = NS_par + 8·T_S[0..28] (integer addition).

use curve25519_dalek::constants::ED25519_BASEPOINT_POINT;
use curve25519_dalek::scalar::Scalar;

use super::{Curve, U256};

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

    /// QBIP-32 specification: T_S[0..28] != 0 and T_W != 0.
    fn is_valid_tweak(ts: &[u8; 32], tw: &[u8; 32]) -> bool {
        ts[..28].iter().any(|&b| b != 0) && tw.iter().any(|&b| b != 0)
    }

    /// Non-hardened: P_x is not the identity, that is NS_child mod l != 0.
    /// Hardened: k_x > 0, which always holds (NS_child > NS_par > 0).
    fn accept_child(ns: &[u8; 32], hardened: bool) -> bool {
        hardened || Scalar::from_bytes_mod_order(*ns) != Scalar::ZERO
    }

    /// NS_par + 8·T_S[0..28] as an integer; `None` if it is 2^256 or more.
    fn child_scalar(ns_par: &[u8; 32], ts: &[u8; 32]) -> Option<[u8; 32]> {
        let mut zl = [0u8; 32];
        zl[0..28].copy_from_slice(&ts[0..28]);
        // 8·ZL < 2^227 (no carry out of byte 31)
        let mut zl8 = [0u8; 32];
        let mut carry: u16 = 0;
        for i in 0..32 {
            let v = (zl[i] as u16) << 3 | carry;
            zl8[i] = v as u8;
            carry = v >> 8;
        }
        // NS_par + 8·ZL
        let mut res = [0u8; 32];
        let mut carry: u16 = 0;
        for i in 0..32 {
            let s = zl8[i] as u16 + ns_par[i] as u16 + carry;
            res[i] = s as u8;
            carry = s >> 8;
        }
        (carry == 0).then_some(res)
    }

    /// Domain of NS: a multiple of 8 with NS mod l != 0.
    fn is_valid_scalar(ns: &[u8; 32]) -> bool {
        ns[0] & 7 == 0 && Scalar::from_bytes_mod_order(*ns) != Scalar::ZERO
    }

    fn pubkey(ns: &[u8; 32]) -> Option<Vec<u8>> {
        let s = Scalar::from_bytes_mod_order(*ns);
        if s == Scalar::ZERO {
            return None;
        }
        Some((ED25519_BASEPOINT_POINT * s).compress().to_bytes().to_vec())
    }
}
