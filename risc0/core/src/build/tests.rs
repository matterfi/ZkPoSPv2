//! Relation tests on the host (no zkVM): honest inputs pass and give the
//! expected statements, and modified inputs are rejected.

use super::*;
use crate::relations;
use crate::types::{DerivStatement, FullStatement};
use crate::{Bip32Ed25519, Bip32Secp256k1, Qbip32Ed25519, Qbip32Secp256k1, Slip10Ed25519};
use std::panic::{catch_unwind, AssertUnwindSafe};

const SEED: [u8; 32] = [
    0xa1, 0xb2, 0xc3, 0xd4, 0xe5, 0xf6, 0x07, 0x08, 0x09, 0x0a, 0x0b, 0x0c, 0x0d, 0x0e, 0x0f, 0x10,
    0x11, 0x12, 0x13, 0x14, 0x15, 0x16, 0x17, 0x18, 0x19, 0x1a, 0x1b, 0x1c, 0x1d, 0x1e, 0x1f, 0x20,
];
const MSG: &[u8] = b"zkposp test message";
const BIP44: [&str; 5] = ["m/44'", "m/44'/0'", "m/44'/0'/0'", "m/44'/0'/0'/0", "m/44'/0'/0'/0/7"];

fn fails<F: FnOnce()>(f: F) -> bool {
    catch_unwind(AssertUnwindSafe(f)).is_err()
}

fn expected<S: Scheme>(path: &[u32]) -> (Vec<u8>, [u8; 32], S::Node) {
    let leaf = derive_nodes::<S>(&SEED, path).pop().unwrap();
    (S::public_key(&leaf).unwrap(), sha256(&S::witness_key(&leaf)), leaf)
}

/// hard / pruned / qday / full / qday_full / sign for a scheme with
/// non-hardened derivation.
fn all_relations<S: Scheme>() {
    for p in BIP44 {
        let path = parse_path(p).unwrap();
        let (k_leaf, h_w, leaf) = expected::<S>(&path);
        let has_suffix = path.last().unwrap() < &HARDENED;

        let ai = anchor_input::<S>(&SEED, &path);
        let st = if has_suffix { relations::pruned::<S>(&ai) } else { relations::hard::<S>(&ai) };
        assert_eq!(st, DerivStatement { k_leaf: k_leaf.clone(), h_w }, "{p}");
        // the wrong relation for the path shape is rejected
        if has_suffix {
            assert!(fails(|| { relations::hard::<S>(&ai); }), "{p}: hard with suffix");
        } else {
            assert!(fails(|| { relations::pruned::<S>(&ai); }), "{p}: pruned without suffix");
        }

        let qi = qday_input::<S>(&SEED, &path);
        let qs = if has_suffix { relations::qday_pruned::<S>(&qi) } else { relations::qday_hard::<S>(&qi) };
        assert_eq!(qs.h_w, h_w, "{p}: qday h_w");
        assert!(check_qday::<S>(&qs, &k_leaf), "{p}: qday verifier check");

        let fi = full_input(&SEED, &path);
        let fs = relations::full::<S>(&fi);
        let a = (anchor_position(&path) + 1) as u32;
        assert_eq!(fs, FullStatement { a, t: path.len() as u32 - a, k_leaf: k_leaf.clone(), h_w }, "{p}");

        let qfi = qday_full_input::<S>(&SEED, &path);
        let qfs = relations::qday_full::<S>(&qfi);
        assert_eq!((qfs.a, qfs.t, qfs.h_w), (a, path.len() as u32 - a, h_w), "{p}: qday_full");
        assert_eq!(qfs.ns.last(), qs.ns.last(), "{p}: qday_full leaf scalar");
        assert!(check_qday_full::<S>(&qfs, &k_leaf), "{p}: qday_full verifier check");

        let si = sign_input(&S::witness_key(&leaf), MSG);
        let ss = relations::sign(&si);
        assert_eq!(ss.h_w, h_w, "{p}: sign h_w");
        assert_eq!(ss.h_msg, hash_msg(MSG), "{p}: sign h_msg");
    }
}

/// Modified inputs give a different statement or are rejected.
fn adversarial<S: Scheme>() {
    let path = parse_path("m/44'/0'/0'/0/7").unwrap();
    let (k_leaf, h_w, leaf) = expected::<S>(&path);

    // wrong anchor index
    let mut ai = anchor_input::<S>(&SEED, &path);
    ai.anchor_index ^= 1;
    assert_ne!(relations::pruned::<S>(&ai).k_leaf, k_leaf);
    // non-hardened anchor index
    let mut ai = anchor_input::<S>(&SEED, &path);
    ai.anchor_index &= !HARDENED;
    assert!(fails(|| { relations::pruned::<S>(&ai); }));
    // hardened index in the suffix
    let mut ai = anchor_input::<S>(&SEED, &path);
    ai.suffix[0] |= HARDENED;
    assert!(fails(|| { relations::pruned::<S>(&ai); }));

    // post-Q-day: a wrong parent public key changes the scalars, so the
    // verifier check fails
    let mut qi = qday_input::<S>(&SEED, &path);
    let other = derive_nodes::<S>(&SEED, &parse_path("m/44'/0'/1'").unwrap()).pop().unwrap();
    qi.parent_pks[0] = S::public_key(&other).unwrap();
    let qs = relations::qday_pruned::<S>(&qi);
    assert!(!check_qday::<S>(&qs, &k_leaf));
    // missing public key
    let mut qi = qday_input::<S>(&SEED, &path);
    qi.parent_pks.pop();
    assert!(fails(|| { relations::qday_pruned::<S>(&qi); }));

    // full path: wrong a
    let mut fi = full_input(&SEED, &path);
    fi.a += 1;
    assert!(fails(|| { relations::full::<S>(&fi); }));
    // full path: another seed gives another key
    let mut fi = full_input(&SEED, &path);
    fi.seed[0] ^= 1;
    assert_ne!(relations::full::<S>(&fi).k_leaf, k_leaf);

    // post-Q-day full path: wrong public key, missing public key, wrong a
    let mut qfi = qday_full_input::<S>(&SEED, &path);
    qfi.parent_pks[0] = S::public_key(&other).unwrap();
    assert!(!check_qday_full::<S>(&relations::qday_full::<S>(&qfi), &k_leaf));
    let mut qfi = qday_full_input::<S>(&SEED, &path);
    qfi.parent_pks.pop();
    assert!(fails(|| { relations::qday_full::<S>(&qfi); }));
    let mut qfi = qday_full_input::<S>(&SEED, &path);
    qfi.a += 1;
    assert!(fails(|| { relations::qday_full::<S>(&qfi); }));

    // sign: another message gives another statement
    let si = sign_input(&S::witness_key(&leaf), b"other message");
    assert_ne!(relations::sign(&si).h_msg, hash_msg(MSG));
    // sign: another witness key gives another h_w
    let mut w = S::witness_key(&leaf);
    w[0] ^= 1;
    assert_ne!(relations::sign(&sign_input(&w, MSG)).h_w, h_w);
}

#[test]
fn qbip32_secp256k1() {
    all_relations::<Qbip32Secp256k1>();
    adversarial::<Qbip32Secp256k1>();
}

#[test]
fn qbip32_ed25519() {
    all_relations::<Qbip32Ed25519>();
    adversarial::<Qbip32Ed25519>();
}

#[test]
fn bip32_secp256k1() {
    all_relations::<Bip32Secp256k1>();
    adversarial::<Bip32Secp256k1>();
}

#[test]
fn bip32_ed25519() {
    all_relations::<Bip32Ed25519>();
    adversarial::<Bip32Ed25519>();
}

#[test]
fn slip10_ed25519() {
    for p in ["m/44'", "m/44'/0'", "m/44'/0'/0'", "m/44'/0'/0'/0'", "m/44'/0'/0'/0'/0'"] {
        let path = parse_path(p).unwrap();
        let (k_leaf, h_w, leaf) = expected::<Slip10Ed25519>(&path);
        assert_eq!(h_w, sha256(&leaf.c), "{p}: h_c");
        let st = relations::hard::<Slip10Ed25519>(&anchor_input::<Slip10Ed25519>(&SEED, &path));
        assert_eq!(st, DerivStatement { k_leaf: k_leaf.clone(), h_w }, "{p}");
        let qs = relations::qday_hard::<Slip10Ed25519>(&qday_input::<Slip10Ed25519>(&SEED, &path));
        // The post-Q-day relation publishes s = Clamp(SHA512(kL)[0:32]), not kL.
        assert_eq!(qs.ns, vec![crate::slip10::signing_scalar(&leaf.kl)], "{p}: published scalar");
        assert!(check_qday::<Slip10Ed25519>(&qs, &k_leaf), "{p}");
        // Full path from the seed (hardened steps only, t = 0).
        let fs = relations::full::<Slip10Ed25519>(&full_input(&SEED, &path));
        assert_eq!(fs, FullStatement { a: path.len() as u32, t: 0, k_leaf: k_leaf.clone(), h_w }, "{p}");
        let qfs = relations::qday_full::<Slip10Ed25519>(&qday_full_input::<Slip10Ed25519>(&SEED, &path));
        assert_eq!(qfs.ns, qs.ns, "{p}: qday_full");
        assert!(check_qday_full::<Slip10Ed25519>(&qfs, &k_leaf), "{p}");
    }
    // no non-hardened derivation
    let path = parse_path("m/44'/0").unwrap();
    assert!(fails(|| { anchor_input::<Slip10Ed25519>(&SEED, &path); }));
    assert!(fails(|| { relations::full::<Slip10Ed25519>(&full_input(&SEED, &path)); }));
}

#[test]
fn paths() {
    let p = parse_path("m/44'/0'/0'/0/7").unwrap();
    assert_eq!(p, vec![HARDENED | 44, HARDENED, HARDENED, 0, 7]);
    assert_eq!(format_path(&p), "m/44'/0'/0'/0/7");
    assert_eq!(anchor_position(&p), 2);
    assert!(parse_path("44'/0").is_err());
    assert!(fails(|| { anchor_position(&parse_path("m/0/1'").unwrap()); }));
}
