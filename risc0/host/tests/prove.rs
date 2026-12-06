//! Real RISC Zero proofs (succinct receipts), one relation per scheme: the
//! receipt verifies against the image ID of its guest, and the journal is
//! the statement computed on the host. These tests are slow, so they are
//! ignored by default:
//!
//!   cargo test --release -p zkposp-host --test prove -- --ignored --test-threads=1
//!
//! The full matrix of relations and paths is in `executor.rs`.

use std::sync::OnceLock;

use risc0_zkvm::Receipt;
use zkposp_core::build::{self, parse_path};
use zkposp_core::sha::sha256;
use zkposp_core::types::{DerivStatement, FullStatement, SignStatement};
use zkposp_core::{relations, Scheme};
use zkposp_core::{Bip32Ed25519, Bip32Secp256k1, Qbip32Ed25519, Qbip32Secp256k1, Slip10Ed25519};
use zkposp_host::{guest, prove, sign_guest, Family, Relation};

const SEED: [u8; 32] = [
    0xa1, 0xb2, 0xc3, 0xd4, 0xe5, 0xf6, 0x07, 0x08, 0x09, 0x0a, 0x0b, 0x0c, 0x0d, 0x0e, 0x0f, 0x10,
    0x11, 0x12, 0x13, 0x14, 0x15, 0x16, 0x17, 0x18, 0x19, 0x1a, 0x1b, 0x1c, 0x1d, 0x1e, 0x1f, 0x20,
];
const MSG: &[u8] = b"zkposp test message";

/// BIP44 path of an address (all hardened for SLIP-10).
fn bip44(f: Family) -> Vec<u32> {
    match f {
        Family::Slip10Ed25519 => parse_path("m/44'/0'/0'/0'/0'").unwrap(),
        _ => parse_path("m/44'/0'/0'/0/1").unwrap(),
    }
}

/// Proves the anchor relation `r` (hard or pruned) on `path`, verifies the
/// receipt and compares the journal with the host statement.
fn prove_anchor<S: Scheme>(f: Family, r: Relation, path: &[u32]) {
    let g = guest(f, r).unwrap();
    let input = build::anchor_input::<S>(&SEED, path);
    let (receipt, m) = prove(&g, &input, None);
    receipt.verify(g.id).unwrap_or_else(|e| panic!("{}: the receipt does not verify: {e}", g.name));
    let st: DerivStatement = receipt.journal.decode().unwrap();
    let expected = match r {
        Relation::Hard => relations::hard::<S>(&input),
        _ => relations::pruned::<S>(&input),
    };
    assert_eq!(st, expected, "{}: journal", g.name);
    eprintln!("{} {}: proved in {:.1} s, {} bytes", g.name, build::format_path(path), m.prove_s, m.size_bytes);
}

/// Proves the full-path relation on `path`, verifies the receipt and
/// compares the journal with the host statement.
fn prove_full<S: Scheme>(f: Family, path: &[u32]) {
    let g = guest(f, Relation::Full).unwrap();
    let input = build::full_input(&SEED, path);
    let (receipt, m) = prove(&g, &input, None);
    receipt.verify(g.id).unwrap_or_else(|e| panic!("{}: the receipt does not verify: {e}", g.name));
    let st: FullStatement = receipt.journal.decode().unwrap();
    assert_eq!(st, relations::full::<S>(&input), "{}: journal", g.name);
    eprintln!("{} {}: proved in {:.1} s, {} bytes", g.name, build::format_path(path), m.prove_s, m.size_bytes);
}

/// One anchor relation (pruned; hard for SLIP-10) and the full path on the
/// BIP44 path of an address.
fn prove_and_verify<S: Scheme>(f: Family) {
    let path = bip44(f);
    if f == Family::Slip10Ed25519 {
        prove_anchor::<S>(f, Relation::Hard, &path);
    } else {
        prove_anchor::<S>(f, Relation::Pruned, &path);
    }
    prove_full::<S>(f, &path);
}

#[test]
#[ignore]
fn prove_and_verify_qbip32_secp256k1() {
    prove_and_verify::<Qbip32Secp256k1>(Family::Qbip32Secp256k1);
}

#[test]
#[ignore]
fn prove_and_verify_qbip32_ed25519() {
    prove_and_verify::<Qbip32Ed25519>(Family::Qbip32Ed25519);
}

#[test]
#[ignore]
fn prove_and_verify_bip32_secp256k1() {
    prove_and_verify::<Bip32Secp256k1>(Family::Bip32Secp256k1);
}

#[test]
#[ignore]
fn prove_and_verify_bip32_ed25519() {
    prove_and_verify::<Bip32Ed25519>(Family::Bip32Ed25519);
}

#[test]
#[ignore]
fn prove_and_verify_slip10_ed25519() {
    prove_and_verify::<Slip10Ed25519>(Family::Slip10Ed25519);
}

#[test]
#[ignore]
fn prove_and_verify_sign() {
    // The signing guest: the receipt verifies, the journal is (H(M), h_w),
    // and h_w is SHA256 of the witness key of the leaf.
    let path = bip44(Family::Qbip32Secp256k1);
    let w = Qbip32Secp256k1::witness_key(&build::derive_nodes::<Qbip32Secp256k1>(&SEED, &path).pop().unwrap());
    let input = build::sign_input(&w, MSG);
    let g = sign_guest();
    let (receipt, m) = prove(&g, &input, None);
    receipt.verify(g.id).unwrap_or_else(|e| panic!("sign: the receipt does not verify: {e}"));
    let st: SignStatement = receipt.journal.decode().unwrap();
    assert_eq!(st, relations::sign(&input), "sign: journal");
    assert_eq!(st.h_msg, build::hash_msg(MSG), "sign: H(M)");
    assert_eq!(st.h_w, sha256(&w), "sign: h_w");
    eprintln!("sign: proved in {:.1} s, {} bytes", m.prove_s, m.size_bytes);
}

/// One receipt of qbip32_secp256k1_hard on m/44'/0'/0', made once and
/// shared by the two tests below.
fn hard_receipt() -> &'static (Receipt, DerivStatement) {
    static R: OnceLock<(Receipt, DerivStatement)> = OnceLock::new();
    R.get_or_init(|| {
        let g = guest(Family::Qbip32Secp256k1, Relation::Hard).unwrap();
        let input = build::anchor_input::<Qbip32Secp256k1>(&SEED, &parse_path("m/44'/0'/0'").unwrap());
        let (receipt, _) = prove(&g, &input, None);
        (receipt, relations::hard::<Qbip32Secp256k1>(&input))
    })
}

#[test]
#[ignore]
fn receipt_with_other_image_id_rejected() {
    let (receipt, _) = hard_receipt();
    let own = guest(Family::Qbip32Secp256k1, Relation::Hard).unwrap();
    receipt.verify(own.id).expect("own image ID");
    let others = [
        guest(Family::Qbip32Secp256k1, Relation::Pruned).unwrap(),
        guest(Family::Qbip32Secp256k1, Relation::QdayHard).unwrap(),
        guest(Family::Qbip32Ed25519, Relation::Hard).unwrap(),
        guest(Family::Bip32Secp256k1, Relation::Hard).unwrap(),
        sign_guest(),
    ];
    for g in others {
        assert!(receipt.verify(g.id).is_err(), "receipt of qbip32_secp256k1_hard verified with the image ID of {}", g.name);
    }
}

#[test]
#[ignore]
fn journal_other_than_statement_rejected() {
    // The verifier compares the journal with the statement it expects. With
    // one byte of the statement changed, the comparison fails.
    let (receipt, expected) = hard_receipt();
    let st: DerivStatement = receipt.journal.decode().unwrap();
    assert_eq!(&st, expected, "honest statement");
    let mut other = expected.clone();
    other.k_leaf[0] ^= 1;
    assert_ne!(st, other, "other address");
    let mut other = expected.clone();
    other.h_w[0] ^= 1;
    assert_ne!(st, other, "other h_w");
}