//! QBIP32 tests: all 24 secp256k1 and Ed25519 vectors of the QBIP-32
//! specification (`spec_vectors`, 64-byte seeds), with the security change of
//! this project for the non-hardened witness; and the rules of the
//! specification for seeds, roots and tweaks.

use super::*;
use crate::sha::sha256_parts;

const SEED1: &str = "51ab6db10093e800919180fc996cd032cecabe6ad339b176a552942760d4b70bc4bc2be288651c3964396a2efa882b7a48907e936c7871a350b957554b4d6a55";
const SEED2: &str = "393ebf7b8544fde82b5215bf14fa45898aabb793facdfb4ad8c146a7cb7a41245d937e19857027abb1ac5eac5c3627de5a410b49ff1173f24bba7d662e8fee5e";

fn h(s: &str) -> Vec<u8> {
    hex::decode(s).unwrap()
}

fn check_spec_vectors<C: Curve>(cases: &[spec_vectors::SpecCase]) -> usize {
    let mut checked = 0;
    for case in cases {
        let seed = h(case.seed);
        for node in case.nodes {
            let mut n = derive_root::<C>(&seed).unwrap();
            for &x in node.path {
                let child = if x >= HARDENED {
                    Qbip32::<C>::hardened_child(&n, x).unwrap()
                } else {
                    let c = Qbip32::<C>::normal_child(&n, x).unwrap();
                    let exp = sha256_parts(&[&n.nw.to_be_bytes(), &x.to_be_bytes()]);
                    assert_eq!(c.nw.to_be_bytes(), exp, "non-hardened NW");
                    c
                };
                n = child;
            }
            let z = &node.zkposp;
            assert_eq!(hex::encode(C::enc(&n.ns)), z.scalar, "scalar {:x?}", node.path);
            assert_eq!(hex::encode(C::enc(&n.nw)), z.witness, "witness {:x?}", node.path);
            assert_eq!(hex::encode(C::enc(&n.nc)), z.chain_code, "chain code {:x?}", node.path);
            assert_eq!(hex::encode(Qbip32::<C>::public_key(&n).unwrap()), z.public_key, "public key {:x?}", node.path);
            // Where the specification and the security change must agree.
            let first_normal = node.path.iter().position(|&x| x < HARDENED).unwrap_or(node.path.len());
            if first_normal == node.path.len() {
                assert_eq!(z.witness, node.spec.witness, "{:x?}", node.path);
            }
            if node.path[first_normal..].iter().all(|&x| x < HARDENED) {
                assert_eq!(z.scalar, node.spec.scalar, "{:x?}", node.path);
                assert_eq!(z.chain_code, node.spec.chain_code, "{:x?}", node.path);
                assert_eq!(z.public_key, node.spec.public_key, "{:x?}", node.path);
            }
            checked += 1;
        }
    }
    checked
}

/// All secp256k1 and Ed25519 vectors of the QBIP-32 specification.
#[test]
fn specification_vectors() {
    assert_eq!(check_spec_vectors::<Secp256k1>(spec_vectors::SECP256K1), 12);
    assert_eq!(check_spec_vectors::<Ed25519>(spec_vectors::ED25519), 12);
}

/// Ed25519 root of seed 2 of the specification: bit 253 of the raw scalar is
/// set, and the root clears it (the seed is valid).
#[test]
fn ed25519_root_clears_bit_253() {
    let t = hashes::hash768(&h(SEED2), b"QBIP-32: ed25519");
    assert_ne!(t[31] & 0b0010_0000, 0, "seed2 must have bit 253 set");
    let ns = Ed25519::enc(&derive_root::<Ed25519>(&h(SEED2)).unwrap().ns);
    assert_eq!(ns[31] & 0xe0, 0x40);
    assert_eq!(ns[0] & 7, 0);
    assert_eq!(ns[1..31], t[1..31]);
    assert_eq!(hashes::hash768(&h(SEED1), b"QBIP-32: ed25519")[31] & 0b0010_0000, 0);
}

/// secp256k1 root: NS_0 must satisfy 0 < NS_0 < q; otherwise the seed is
/// invalid. The check is the one of `Secp256k1::root_scalar`.
#[test]
fn secp256k1_root_rule() {
    assert!(Secp256k1::root_scalar(&[0u8; 32]).is_none());
    assert!(Secp256k1::root_scalar(&[0xffu8; 32]).is_none());
    let mut one = [0u8; 32];
    one[31] = 1;
    assert_eq!(Secp256k1::root_scalar(&one), Some(one));
}

/// q - x mod 2^256 for 32-byte big-endian integers (x < q).
fn q_minus(x: &[u8; 32]) -> [u8; 32] {
    let q = h("fffffffffffffffffffffffffffffffebaaedce6af48a03bbfd25e8cd0364141");
    let mut r = [0u8; 32];
    let mut borrow: i16 = 0;
    for i in (0..32).rev() {
        let d = q[i] as i16 - x[i] as i16 - borrow;
        r[i] = d as u8;
        borrow = if d < 0 { 1 } else { 0 };
    }
    r
}

/// A rejected tweak is re-hashed: T := HASH768(NC, T). In a non-hardened
/// step the tweak does not depend on NS_par, so NS_par = q - T_S gives
/// NS_child = 0 for the first tweak, and the child comes from the second.
#[test]
fn rejected_tweak_is_rehashed() {
    let root = derive_root::<Secp256k1>(&h(SEED1)).unwrap();
    let pk = Qbip32::<Secp256k1>::public_key(&root).unwrap();
    let index = 7u32;
    let mut data = pk.clone();
    data.extend_from_slice(&index.to_be_bytes());
    let nc = Secp256k1::enc(&root.nc);
    let t = hashes::hash768(&nc, &data);
    let ts: [u8; 32] = t[0..32].try_into().unwrap();
    let tw: [u8; 32] = t[32..64].try_into().unwrap();
    assert!(Secp256k1::is_valid_tweak(&ts, &tw));
    let mut bad = root.clone();
    bad.ns = Secp256k1::dec(&q_minus(&ts));
    assert!(Secp256k1::is_valid_scalar(&Secp256k1::enc(&bad.ns)));
    assert_eq!(Secp256k1::child_scalar(&Secp256k1::enc(&bad.ns), &ts), Some([0u8; 32]));
    assert_eq!(tweak_retries::<Secp256k1>(&bad, Some(&pk), index), Some(1));
    let child = derive_standard_child_with_pk::<Secp256k1>(&bad, &pk, index).unwrap();
    let t2 = hashes::hash768(&nc, &t);
    let ts2: [u8; 32] = t2[0..32].try_into().unwrap();
    assert_eq!(Secp256k1::enc(&child.ns), Secp256k1::child_scalar(&Secp256k1::enc(&bad.ns), &ts2).unwrap());
    assert_eq!(Secp256k1::enc(&child.nc), t2[64..96]);
    // The honest parent needs no re-hash.
    assert_eq!(tweak_retries::<Secp256k1>(&root, Some(&pk), index), Some(0));
}

/// Tweak checks of the specification: T_W != 0 on both curves, T_S != 0 on
/// secp256k1, T_S[0..28] != 0 on Ed25519; on Ed25519, NS_child mod l != 0
/// only at a non-hardened step.
#[test]
fn tweak_checks() {
    let one = {
        let mut b = [0u8; 32];
        b[31] = 1;
        b
    };
    assert!(!Secp256k1::is_valid_tweak(&one, &[0u8; 32]));
    assert!(!Secp256k1::is_valid_tweak(&[0u8; 32], &one));
    assert!(Secp256k1::is_valid_tweak(&one, &one));
    let mut ts = [0u8; 32];
    ts[28..].copy_from_slice(&[1, 2, 3, 4]);
    assert!(!Ed25519::is_valid_tweak(&ts, &one));
    ts[0] = 1;
    assert!(Ed25519::is_valid_tweak(&ts, &one));
    assert!(!Ed25519::is_valid_tweak(&ts, &[0u8; 32]));
    let l = h("edd3f55c1a631258d69cf7a2def9de1400000000000000000000000000000010");
    let l: [u8; 32] = l.try_into().unwrap();
    assert!(!Ed25519::accept_child(&l, false));
    assert!(Ed25519::accept_child(&l, true));
}

/// An invalid parent scalar is rejected: zero on secp256k1, a multiple of l
/// on Ed25519.
#[test]
fn invalid_parent_scalar_rejected() {
    let mut bad = derive_root::<Secp256k1>(&h(SEED1)).unwrap();
    bad.ns = U256::ZERO;
    assert!(Qbip32::<Secp256k1>::hardened_child(&bad, HARDENED).is_none());
    let mut bad = derive_root::<Ed25519>(&h(SEED1)).unwrap();
    bad.ns = U256::ZERO;
    assert!(Qbip32::<Ed25519>::hardened_child(&bad, HARDENED).is_none());
}

/// QBIP32 seeds have 32 bytes or more.
#[test]
fn seed_lengths() {
    for len in [16usize, 31] {
        assert!(Qbip32::<Secp256k1>::root(&vec![1u8; len]).is_none(), "{len} bytes");
        assert!(Qbip32::<Ed25519>::root(&vec![1u8; len]).is_none(), "{len} bytes");
    }
    for len in [32usize, 33, 64, 100] {
        assert!(Qbip32::<Secp256k1>::root(&vec![1u8; len]).is_some(), "{len} bytes");
        assert!(Qbip32::<Ed25519>::root(&vec![1u8; len]).is_some(), "{len} bytes");
    }
}

/// A test curve equal to secp256k1 except that it rejects every root scalar
/// and every T_S whose first byte is odd, so that the retry loops run.
struct OddRejects;

impl Curve for OddRejects {
    const TAG: &'static str = "secp256k1";
    const PK_LEN: usize = 33;
    fn enc(u: &U256) -> [u8; 32] {
        Secp256k1::enc(u)
    }
    fn dec(b: &[u8; 32]) -> U256 {
        Secp256k1::dec(b)
    }
    fn root_scalar(raw: &[u8; 32]) -> Option<[u8; 32]> {
        if raw[0] & 1 == 1 { None } else { Secp256k1::root_scalar(raw) }
    }
    fn is_valid_tweak(ts: &[u8; 32], tw: &[u8; 32]) -> bool {
        ts[0] & 1 == 0 && Secp256k1::is_valid_tweak(ts, tw)
    }
    fn accept_child(ns: &[u8; 32], hardened: bool) -> bool {
        Secp256k1::accept_child(ns, hardened)
    }
    fn child_scalar(ns_par: &[u8; 32], ts: &[u8; 32]) -> Option<[u8; 32]> {
        Secp256k1::child_scalar(ns_par, ts)
    }
    fn is_valid_scalar(ns: &[u8; 32]) -> bool {
        Secp256k1::is_valid_scalar(ns)
    }
    fn pubkey(ns: &[u8; 32]) -> Option<Vec<u8>> {
        Secp256k1::pubkey(ns)
    }
}

/// The retry rules of the specification, written out step by step:
/// S := N for the root, T := HASH768(NC, T) for a hardened tweak.
#[test]
fn retry_rules() {
    let tag = b"QBIP-32: secp256k1";
    let (seed, (root, retries)) = (0u8..=255)
        .map(|i| [i; 32])
        .map(|s| (s, derive_root_counted::<OddRejects>(&s).unwrap()))
        .find(|(_, (_, r))| *r > 0)
        .unwrap();
    let mut t = hashes::hash768(&seed, tag);
    for _ in 0..retries {
        assert_eq!(t[0] & 1, 1);
        t = hashes::hash768(&t, tag);
    }
    assert_eq!(OddRejects::enc(&root.ns), t[0..32]);
    assert_eq!(OddRejects::enc(&root.nc), t[64..96]);

    let x = (HARDENED..)
        .find(|&x| tweak_retries::<OddRejects>(&root, None, x).unwrap() > 0)
        .unwrap();
    let n = tweak_retries::<OddRejects>(&root, None, x).unwrap();
    let nc = OddRejects::enc(&root.nc);
    let mut data = OddRejects::enc(&root.ns).to_vec();
    data.extend_from_slice(&OddRejects::enc(&root.nw));
    data.extend_from_slice(&x.to_be_bytes());
    let mut t = hashes::hash768(&nc, &data);
    for _ in 0..n {
        assert_eq!(t[0] & 1, 1);
        t = hashes::hash768(&nc, &t);
    }
    let child = derive_hardened_child::<OddRejects>(&root, x).unwrap();
    assert_eq!(OddRejects::enc(&child.nc), t[64..96]);
    let tw = U256::from_be_bytes(t[32..64].try_into().unwrap());
    assert_eq!(child.nw, root.nw.wrapping_add(tw));
}

/// The relations accept only the first attempt: a node that needs a retry
/// has no witness (`Scheme`, used by the guests), while the specification
/// functions derive it.
#[test]
fn relations_take_first_attempt_only() {
    let (seed, root) = (0u8..=255)
        .map(|i| [i; 32])
        .find_map(|s| derive_root_counted::<OddRejects>(&s).filter(|(_, r)| *r > 0).map(|(n, _)| (s, n)))
        .unwrap();
    assert!(Qbip32::<OddRejects>::root(&seed).is_none());
    let x = (HARDENED..).find(|&x| tweak_retries::<OddRejects>(&root, None, x).unwrap() > 0).unwrap();
    assert!(derive_hardened_child::<OddRejects>(&root, x).is_some());
    assert!(Qbip32::<OddRejects>::hardened_child(&root, x).is_none());
    let y = (HARDENED..).find(|&x| tweak_retries::<OddRejects>(&root, None, x).unwrap() == 0).unwrap();
    assert_eq!(Qbip32::<OddRejects>::hardened_child(&root, y), derive_hardened_child::<OddRejects>(&root, y));
}

/// Ed25519: the anchor parent must be a multiple of 8.
#[test]
fn ed25519_parent_multiple_of_8() {
    let root = Qbip32::<Ed25519>::root(&[1u8; 32]).unwrap();
    assert!(Qbip32::<Ed25519>::hardened_child(&root, HARDENED).is_some());
    for bit in 0..3 {
        let mut bad = root.clone();
        bad.ns = Ed25519::dec(&{
            let mut b = Ed25519::enc(&root.ns);
            b[0] ^= 1 << bit;
            b
        });
        assert!(Qbip32::<Ed25519>::hardened_child(&bad, HARDENED).is_none(), "bit {bit}");
    }
}

/// Ed25519: NS + 8·T_S[0..28] is an integer addition with no overflow.
#[test]
fn ed25519_child_scalar_does_not_wrap() {
    let mut top = [0xffu8; 32];
    top[0] = 0xf8; // 2^256 - 8: a multiple of 8, not a multiple of l
    assert!(Ed25519::is_valid_scalar(&top));
    let mut ts = [0u8; 32];
    ts[0] = 1;
    assert_eq!(Ed25519::child_scalar(&top, &ts), None);
    let mut below = top;
    below[0] = 0xf0;
    assert_eq!(Ed25519::child_scalar(&below, &ts), Some(top));
    let mut node = Qbip32::<Ed25519>::root(&[1u8; 32]).unwrap();
    node.ns = Ed25519::dec(&top);
    assert!(Qbip32::<Ed25519>::hardened_child(&node, HARDENED).is_none());
}
