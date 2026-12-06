//! Every guest, run in the RISC Zero executor (no proof).
//!
//! Honest inputs: the journal is the statement computed on the host.
//! Invalid inputs: the guest fails, or the statement does not pass the
//! verifier checks. The same cases run for every scheme.
//!
//!   cargo test --release -p zkposp-host
//!
//! The guests print the panic message of the rejected inputs; this is expected.

use risc0_zkvm::serde::from_slice;
use serde::de::DeserializeOwned;
use zkposp_core::build::{self, parse_path};
use zkposp_core::sha::sha256;
use zkposp_core::types::{DerivStatement, FullStatement, QdayFullStatement, QdayStatement, SignStatement};
use zkposp_core::{relations, Scheme, HARDENED};
use zkposp_core::{Bip32Ed25519, Bip32Secp256k1, Qbip32Ed25519, Qbip32Secp256k1, Slip10Ed25519};
use zkposp_host::{execute, guest, sign_guest, Family, Relation};

const SEED: [u8; 32] = [
    0xa1, 0xb2, 0xc3, 0xd4, 0xe5, 0xf6, 0x07, 0x08, 0x09, 0x0a, 0x0b, 0x0c, 0x0d, 0x0e, 0x0f, 0x10,
    0x11, 0x12, 0x13, 0x14, 0x15, 0x16, 0x17, 0x18, 0x19, 0x1a, 0x1b, 0x1c, 0x1d, 0x1e, 0x1f, 0x20,
];
const MSG: &[u8] = b"zkposp test message";

/// Hardened-only paths: depth 1, depth 3, BIP44 account.
const HARD_PATHS: [&str; 3] = ["m/0'", "m/0'/1'/2'", "m/44'/0'/0'"];
/// Pruned paths: change/index in (0,0) (0,1) (1,0) (1,5) (1,7).
const PRUNED_PATHS: [&str; 6] = [
    "m/44'/0'/0'/0",
    "m/44'/0'/0'/0/0",
    "m/44'/0'/0'/0/1",
    "m/44'/0'/0'/1/0",
    "m/44'/0'/0'/1/5",
    "m/44'/0'/0'/1/7",
];
/// Full paths (depth 1 and 3 hardened, and the BIP44 prefixes).
const FULL_PATHS: [&str; 5] = ["m/0'", "m/0'/1'/2'", "m/44'/0'/0'", "m/44'/0'/0'/0", "m/44'/0'/0'/0/0"];
/// SLIP-10 paths (all hardened).
const SLIP_PATHS: [&str; 4] = ["m/0'", "m/0'/1'/2'", "m/44'/0'/0'", "m/44'/0'/0'/0'/0'"];

fn decode<T: DeserializeOwned>(journal: &[u8]) -> T {
    from_slice(journal).expect("bad journal")
}

fn p(s: &str) -> Vec<u32> {
    parse_path(s).unwrap()
}

fn leaf<S: Scheme>(path: &[u32]) -> S::Node {
    build::derive_nodes::<S>(&SEED, path).pop().unwrap()
}

// ---------------------------------------------------------------------------
// Honest inputs
// ---------------------------------------------------------------------------

/// hard or pruned: journal = host statement = (address, SHA256(w_leaf)).
fn check_anchor<S: Scheme>(f: Family, r: Relation, path: &[u32]) {
    let g = guest(f, r).unwrap();
    let input = build::anchor_input::<S>(&SEED, path);
    let st: DerivStatement = decode(&execute(&g, &input).unwrap());
    let expected = match r {
        Relation::Hard => relations::hard::<S>(&input),
        _ => relations::pruned::<S>(&input),
    };
    assert_eq!(st, expected, "{} {}", g.name, build::format_path(path));
    let l = leaf::<S>(path);
    assert_eq!(st.k_leaf, S::public_key(&l).unwrap());
    assert_eq!(st.h_w, sha256(&S::witness_key(&l)));
}

/// qday_hard or qday_pruned: journal = host statement, and it passes the
/// classical key checks of the verifier.
fn check_qday<S: Scheme>(f: Family, r: Relation, path: &[u32]) {
    let g = guest(f, r).unwrap();
    let input = build::qday_input::<S>(&SEED, path);
    let st: QdayStatement = decode(&execute(&g, &input).unwrap());
    let expected = match r {
        Relation::QdayHard => relations::qday_hard::<S>(&input),
        _ => relations::qday_pruned::<S>(&input),
    };
    assert_eq!(st, expected, "{} {}", g.name, build::format_path(path));
    let l = leaf::<S>(path);
    assert!(build::check_qday::<S>(&st, &S::public_key(&l).unwrap()));
    assert_eq!(st.h_w, sha256(&S::witness_key(&l)));
}

fn check_full<S: Scheme>(f: Family, path: &[u32]) {
    let g = guest(f, Relation::Full).unwrap();
    let input = build::full_input(&SEED, path);
    let st: FullStatement = decode(&execute(&g, &input).unwrap());
    assert_eq!(st, relations::full::<S>(&input), "{} {}", g.name, build::format_path(path));
    let l = leaf::<S>(path);
    assert_eq!(st.k_leaf, S::public_key(&l).unwrap());
    assert_eq!(st.h_w, sha256(&S::witness_key(&l)));
}

/// qday_full: journal = host statement, and it passes the classical key
/// checks of the verifier.
fn check_qday_full<S: Scheme>(f: Family, path: &[u32]) {
    let g = guest(f, Relation::QdayFull).unwrap();
    let input = build::qday_full_input::<S>(&SEED, path);
    let st: QdayFullStatement = decode(&execute(&g, &input).unwrap());
    assert_eq!(st, relations::qday_full::<S>(&input), "{} {}", g.name, build::format_path(path));
    let l = leaf::<S>(path);
    assert!(build::check_qday_full::<S>(&st, &S::public_key(&l).unwrap()));
    assert_eq!(st.h_w, sha256(&S::witness_key(&l)));
}

/// sign: the h_w of the signing proof is the one of the derivation proof.
fn check_sign<S: Scheme>(path: &[u32]) {
    let w = S::witness_key(&leaf::<S>(path));
    let input = build::sign_input(&w, MSG);
    let st: SignStatement = decode(&execute(&sign_guest(), &input).unwrap());
    assert_eq!(st, relations::sign(&input));
    assert_eq!(st.h_w, sha256(&w));
    assert_eq!(st.h_msg, build::hash_msg(MSG));
}

// ---------------------------------------------------------------------------
// Invalid inputs
// ---------------------------------------------------------------------------

fn rejects_common<S: Scheme>(f: Family) {
    let path = p("m/44'/0'/0'");
    let address = S::public_key(&leaf::<S>(&path)).unwrap();
    let g = guest(f, Relation::Hard).unwrap();

    // non-hardened anchor index
    let mut input = build::anchor_input::<S>(&SEED, &path);
    input.anchor_index &= !HARDENED;
    assert!(execute(&g, &input).is_err(), "{}: non-hardened anchor", g.name);

    // other parent (wrong NS_n): the key is not the address
    let mut input = build::anchor_input::<S>(&SEED, &path);
    input.parent = leaf::<S>(&p("m/44'/0'/1'"));
    let st: DerivStatement = decode(&execute(&g, &input).unwrap());
    assert_ne!(st.k_leaf, address, "{}: other parent", g.name);

    // qday_hard with a public key but no suffix step
    let gq = guest(f, Relation::QdayHard).unwrap();
    let mut input = build::qday_input::<S>(&SEED, &path);
    input.parent_pks.push(address.clone());
    assert!(execute(&gq, &input).is_err(), "{}: key without step", gq.name);

    // full: other seed (wrong K_n): the key is not the address
    let g = guest(f, Relation::Full).unwrap();
    let mut input = build::full_input(&SEED, &path);
    input.seed[0] ^= 1;
    if let Ok(j) = execute(&g, &input) {
        let st: FullStatement = decode(&j);
        assert_ne!(st.k_leaf, address, "{}: other seed", g.name);
    }

    // sign: another message gives another statement
    let w = S::witness_key(&leaf::<S>(&path));
    let st: SignStatement = decode(&execute(&sign_guest(), &build::sign_input(&w, b"other")).unwrap());
    assert_ne!(st.h_msg, build::hash_msg(MSG), "sign: other message");

    // sign: other witness key (wrong NW): h_w does not match
    let mut w2 = w;
    w2[0] ^= 1;
    let st: SignStatement = decode(&execute(&sign_guest(), &build::sign_input(&w2, MSG)).unwrap());
    assert_ne!(st.h_w, sha256(&w), "sign: other witness key");
}

fn rejects_normal<S: Scheme>(f: Family) {
    let path = p("m/44'/0'/0'/0/0");
    let address = S::public_key(&leaf::<S>(&path)).unwrap();

    // hard rejects a suffix, pruned rejects an empty suffix
    let input = build::anchor_input::<S>(&SEED, &path);
    assert!(execute(&guest(f, Relation::Hard).unwrap(), &input).is_err(), "hard with suffix");
    let input = build::anchor_input::<S>(&SEED, &p("m/44'/0'/0'"));
    assert!(execute(&guest(f, Relation::Pruned).unwrap(), &input).is_err(), "pruned without suffix");

    // hardened index in the suffix
    let g = guest(f, Relation::Pruned).unwrap();
    let mut input = build::anchor_input::<S>(&SEED, &path);
    input.suffix[0] |= HARDENED;
    assert!(execute(&g, &input).is_err(), "{}: hardened suffix index", g.name);

    // qday_pruned: missing public key
    let g = guest(f, Relation::QdayPruned).unwrap();
    let mut input = build::qday_input::<S>(&SEED, &path);
    input.parent_pks.pop();
    assert!(execute(&g, &input).is_err(), "{}: missing key", g.name);

    // qday_pruned: wrong public key, the verifier check fails
    let mut input = build::qday_input::<S>(&SEED, &path);
    input.parent_pks[0] = S::public_key(&leaf::<S>(&p("m/44'/0'/1'"))).unwrap();
    let st: QdayStatement = decode(&execute(&g, &input).unwrap());
    assert!(!build::check_qday::<S>(&st, &address), "{}: wrong key accepted", g.name);

    // full: wrong a
    let g = guest(f, Relation::Full).unwrap();
    let mut input = build::full_input(&SEED, &path);
    input.a += 1;
    assert!(execute(&g, &input).is_err(), "{}: wrong a", g.name);

    // qday_full: missing public key, wrong public key, wrong a
    let g = guest(f, Relation::QdayFull).unwrap();
    let mut input = build::qday_full_input::<S>(&SEED, &path);
    input.parent_pks.pop();
    assert!(execute(&g, &input).is_err(), "{}: missing key", g.name);
    let mut input = build::qday_full_input::<S>(&SEED, &path);
    input.parent_pks[0] = S::public_key(&leaf::<S>(&p("m/44'/0'/1'"))).unwrap();
    let st: QdayFullStatement = decode(&execute(&g, &input).unwrap());
    assert!(!build::check_qday_full::<S>(&st, &address), "{}: wrong key accepted", g.name);
    let mut input = build::qday_full_input::<S>(&SEED, &path);
    input.a += 1;
    assert!(execute(&g, &input).is_err(), "{}: wrong a", g.name);
}

// ---------------------------------------------------------------------------
// Tests
// ---------------------------------------------------------------------------

fn run_all<S: Scheme>(f: Family) {
    for s in HARD_PATHS {
        check_anchor::<S>(f, Relation::Hard, &p(s));
        check_qday::<S>(f, Relation::QdayHard, &p(s));
        check_sign::<S>(&p(s));
    }
    for s in PRUNED_PATHS {
        check_anchor::<S>(f, Relation::Pruned, &p(s));
        check_qday::<S>(f, Relation::QdayPruned, &p(s));
        check_sign::<S>(&p(s));
    }
    for s in FULL_PATHS {
        check_full::<S>(f, &p(s));
        check_qday_full::<S>(f, &p(s));
    }
    rejects_common::<S>(f);
    rejects_normal::<S>(f);
}

#[test]
fn qbip32_secp256k1() {
    run_all::<Qbip32Secp256k1>(Family::Qbip32Secp256k1);
}

#[test]
fn qbip32_ed25519() {
    run_all::<Qbip32Ed25519>(Family::Qbip32Ed25519);
}

#[test]
fn bip32_secp256k1() {
    run_all::<Bip32Secp256k1>(Family::Bip32Secp256k1);
}

#[test]
fn bip32_ed25519() {
    run_all::<Bip32Ed25519>(Family::Bip32Ed25519);
}

#[test]
fn slip10_ed25519() {
    let f = Family::Slip10Ed25519;
    for s in SLIP_PATHS {
        check_anchor::<Slip10Ed25519>(f, Relation::Hard, &p(s));
        check_qday::<Slip10Ed25519>(f, Relation::QdayHard, &p(s));
        check_sign::<Slip10Ed25519>(&p(s));
        check_full::<Slip10Ed25519>(f, &p(s));
        check_qday_full::<Slip10Ed25519>(f, &p(s));
    }
    rejects_common::<Slip10Ed25519>(f);
    // a non-hardened step makes the full path invalid
    let input = build::full_input(&SEED, &p("m/44'/0"));
    assert!(execute(&guest(f, Relation::Full).unwrap(), &input).is_err(), "slip10 full with a non-hardened step");
    // SLIP-10 has no pruned or qday_pruned guest
    assert!(guest(f, Relation::Pruned).is_none());
    assert!(guest(f, Relation::QdayPruned).is_none());
}
