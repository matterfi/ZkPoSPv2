//! Correctness and rejection tests of the signing relation (SPEC.md, Section 7).

mod common;

use common::{BIP44, node_at, seed1_32};
use zkposp_binius64_reference::{Qbip32Secp256k1, Scheme, keccak256, relations, sha256_parts};
use zkposp_binius64_relations::{common::Proof, zkposp::sign};

fn inputs() -> ([u8; 32], [u8; 32]) {
	let w = Qbip32Secp256k1::witness_key(&node_at::<Qbip32Secp256k1>(&seed1_32(), &BIP44));
	let m = sha256_parts(&[b"zkposp test message"]);
	(w, m)
}

#[test]
fn statement_matches_reference_and_proof_verifies() {
	let s = sign::setup().unwrap();
	let (w, m) = inputs();
	let (st, proof) = sign::prove(&s, &w, &m).unwrap();
	let expected = relations::sign(&relations::sign_input(&w, &m)).unwrap();
	assert_eq!(st.m, expected.m);
	assert_eq!(st.h_w, expected.h_w);
	assert_eq!(st.h_w, keccak256(&w));
	assert!(sign::verify(&s, &st, &proof));
	assert!(sign::verify_with_derivation_binding(&s, &expected.h_w, &st, &proof));
}

#[test]
fn rejects_changed_statement_message_and_proof() {
	let s = sign::setup().unwrap();
	let (w, m) = inputs();
	let (st, proof) = sign::prove(&s, &w, &m).unwrap();

	let mut bad = st.clone();
	bad.h_w[0] ^= 1;
	assert!(!sign::verify(&s, &bad, &proof), "changed h_w accepted");

	let mut bad = st.clone();
	bad.m[31] ^= 0x80;
	assert!(!sign::verify(&s, &bad, &proof), "changed message accepted");

	let mut bytes = proof.bytes.clone();
	let mid = bytes.len() / 2;
	bytes[mid] ^= 1;
	assert!(!sign::verify(&s, &st, &Proof { bytes }), "changed proof accepted");

	assert!(!sign::verify_with_derivation_binding(&s, &[0u8; 32], &st, &proof));
}

#[test]
fn proof_for_other_witness_key_does_not_verify() {
	let s = sign::setup().unwrap();
	let (w, m) = inputs();
	let (st, _) = sign::prove(&s, &w, &m).unwrap();
	let (_, other) = sign::prove(&s, &[0x42; 32], &m).unwrap();
	assert!(!sign::verify(&s, &st, &other));
}
