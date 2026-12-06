//! Correctness and rejection tests of the SLIP-10-Ed25519 relations
//! (SPEC.md, Section 7). Seed: the 64-byte SEED1. Path: m/44'/501'/0'/0'/0'.

mod common;

use common::{BIP44_SLIP10, seed1};
use zkposp_binius64_reference::{HARDENED, Scheme, Slip10Ed25519, keccak256, relations as reference};
use zkposp_binius64_relations::ed25519::slip10::{
	ChainWitness, Statement, StartWitness, check_keys, full_path, hard, node_at, qday,
};

const H: u32 = HARDENED;

fn flip_variants(st: &Statement) -> Vec<(&'static str, Statement)> {
	let mut v = Vec::new();
	let mut s = st.clone();
	s.h_w[5] ^= 1;
	v.push(("h_w", s));
	if st.ns.is_empty() {
		let mut s = st.clone();
		s.k_leaf[10] ^= 1;
		v.push(("k_leaf", s));
	} else {
		// Post-Q-day: K_leaf is not in the proof; the complete verifier checks
		// it against the last scalar.
		let mut s = st.clone();
		s.k_leaf[10] ^= 1;
		v.push(("k_leaf (post-Q-day)", s));
		let mut s = st.clone();
		s.ns[0][31] ^= 1;
		v.push(("ns[0]", s));
	}
	let mut s = st.clone();
	s.p += 1;
	v.push(("p", s));
	v
}

#[test]
fn hard_bip44_leaf() {
	let seed = seed1();
	let s = hard::setup().unwrap();
	let (st, proof) = hard::prove(&s, &seed, &BIP44_SLIP10).unwrap();
	let r = reference::hard::<Slip10Ed25519>(&reference::AnchorInput {
		parent: node_at(&seed, &BIP44_SLIP10[..4]).unwrap(),
		anchor_index: BIP44_SLIP10[4],
		suffix: vec![],
	})
	.unwrap();
	assert_eq!(st.k_leaf, r.k_leaf);
	assert_eq!(st.h_w, r.h_w);
	assert!(hard::verify(&s, &st, &proof));
	for (name, bad) in flip_variants(&st) {
		assert!(!hard::verify(&s, &bad, &proof), "changed {name} accepted");
	}
	// The circuit alone rejects a non-hardened index.
	let parent = node_at(&seed, &BIP44_SLIP10[..4]).unwrap();
	let bad = ChainWitness { start: StartWitness::Parent(parent), indices: vec![0] };
	assert!(s.prove_unchecked(&bad, &st).is_err(), "non-hardened index accepted");
}

#[test]
fn full_path_bip44() {
	let seed = seed1();
	let s = full_path::setup_for_path(64, &BIP44_SLIP10).unwrap();
	let (st, proof) = full_path::prove(&s, &seed, &BIP44_SLIP10).unwrap();
	let r = reference::full::<Slip10Ed25519>(&reference::FullInput {
		seed: seed.clone(),
		p: 5,
		indices: BIP44_SLIP10.to_vec(),
	})
	.unwrap();
	assert_eq!((st.p, st.t), (5, 0));
	assert_eq!(st.k_leaf, r.k_leaf);
	assert_eq!(st.h_w, r.h_w);
	assert!(full_path::verify(&s, &st, &proof));
	for (name, bad) in flip_variants(&st) {
		assert!(!full_path::verify(&s, &bad, &proof), "changed {name} accepted");
	}
	// A path with a non-hardened step has no SLIP-10 circuit.
	assert!(full_path::setup(64, 3, 2).is_err());
}

#[test]
fn full_path_slip10_test_vector_1() {
	// Published SLIP-0010 Ed25519 test vector 1: seed 000102...0f, chain m/0H,
	// public key 8c8a13df...350c, chain code 8b59aa11...9c69. The witness key
	// is the chain code, so h_w = Keccak256(c) is checked against it.
	let seed: Vec<u8> = (0u8..16).collect();
	let s = full_path::setup(16, 1, 0).unwrap();
	let (st, proof) = full_path::prove(&s, &seed, &[H]).unwrap();
	let c = hex::decode("8b59aa11380b624e81507a27fedda59fea6d0b779a778918a2fd3590e16e9c69").unwrap();
	assert_eq!(st.h_w, keccak256(&c));
	assert_eq!(
		hex::encode(&st.k_leaf),
		"8c8a13df77a28f3445213a0f432fde644acaa215fc72dcdf300d5efaa85d350c"
	);
	assert!(full_path::verify(&s, &st, &proof));
}

#[test]
fn qday_hard_bip44_leaf() {
	let seed = seed1();
	let s = qday::hard::setup().unwrap();
	let (st, proof) = qday::hard::prove(&s, &seed, &BIP44_SLIP10).unwrap();
	let leaf = node_at(&seed, &BIP44_SLIP10).unwrap();
	assert_eq!(st.ns, vec![Slip10Ed25519::scalar(&leaf)]);
	// The published value is the signing scalar a = clamp(SHA512(kL)[:32]),
	// not kL.
	assert_eq!(st.ns[0], zkposp_binius64_reference::slip10::signing_scalar(&leaf.kl));
	assert_ne!(st.ns[0], leaf.kl);
	assert_eq!(st.h_w, keccak256(&Slip10Ed25519::witness_key(&leaf)));
	assert!(check_keys(&st));
	assert!(qday::hard::verify(&s, &st, &proof));
	for (name, bad) in flip_variants(&st) {
		assert!(!qday::hard::verify(&s, &bad, &proof), "changed {name} accepted");
	}
	// The proof alone does not bind K_leaf: only the complete verifier
	// rejects a substituted leaf key.
	let mut other = st.clone();
	other.k_leaf[10] ^= 1;
	assert!(qday::hard::verify_proof_only(&s, &other, &proof));
	// The circuit rejects kL as the published scalar.
	let parent = node_at(&seed, &BIP44_SLIP10[..4]).unwrap();
	let wit = ChainWitness { start: StartWitness::Parent(parent), indices: vec![BIP44_SLIP10[4]] };
	let mut kl = st.clone();
	kl.ns = vec![leaf.kl];
	assert!(s.prove_unchecked(&wit, &kl).is_err(), "kL accepted as the published scalar");
	assert!(!qday::hard::verify(&s, &other, &proof), "substituted K_leaf accepted");
}

#[test]
fn qday_full_bip44() {
	let seed = seed1();
	let s = qday::full::setup_for_path(64, &BIP44_SLIP10).unwrap();
	let (st, proof) = qday::full::prove(&s, &seed, &BIP44_SLIP10).unwrap();
	let r = reference::qday_full::<Slip10Ed25519>(&reference::QdayFullInput {
		seed: seed.clone(),
		p: 5,
		indices: BIP44_SLIP10.to_vec(),
		parent_pks: vec![],
	})
	.unwrap();
	assert_eq!(st.ns, r.ns);
	assert_eq!(st.h_w, r.h_w);
	assert!(check_keys(&st));
	assert!(qday::full::verify(&s, &st, &proof));
	for (name, bad) in flip_variants(&st) {
		assert!(!qday::full::verify(&s, &bad, &proof), "changed {name} accepted");
	}
	// The circuit alone rejects a wrong seed for the statement.
	let wit = ChainWitness { start: StartWitness::Seed(vec![7u8; 64]), indices: BIP44_SLIP10.to_vec() };
	assert!(s.prove_unchecked(&wit, &st).is_err(), "wrong seed accepted");
}
