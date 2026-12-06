//! Correctness and rejection tests of the QBIP32-secp256k1 relations
//! (SPEC.md, Section 7).

mod common;

use common::{BIP44, seed1, seed1_32};
use zkposp_binius64_reference::{
	HARDENED, Qbip32Secp256k1, Scheme, relations as reference,
};
use zkposp_binius64_relations::secp256k1::qbip32::{
	self as q, ChainWitness, Statement, StartWitness, check_keys, full_path, hard, node_at, pruned,
	qday,
};

const H: u32 = HARDENED;

/// Reference statement of the anchor relations on `path`.
fn ref_anchor(seed: &[u8], path: &[u32]) -> reference::AnchorInput<zkposp_binius64_reference::QNode> {
	let a = q::anchor_position(path).unwrap();
	reference::AnchorInput {
		parent: node_at(seed, &path[..a]).unwrap(),
		anchor_index: path[a],
		suffix: path[a + 1..].to_vec(),
	}
}

fn pks(path_nodes: &[zkposp_binius64_reference::QNode]) -> Vec<Vec<u8>> {
	path_nodes.iter().map(|n| Qbip32Secp256k1::public_key(n).unwrap()).collect()
}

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
		let mut s = st.clone();
		let last = s.ns.len() - 1;
		s.ns[last][0] ^= 1;
		v.push(("ns[last]", s));
		if !st.pub_keys.is_empty() {
			let mut s = st.clone();
			s.pub_keys[0][7] ^= 1;
			v.push(("pub_keys[0]", s));
		}
	}
	let mut s = st.clone();
	s.t += 1;
	v.push(("t", s));
	v
}

#[test]
fn hard_bip44_anchor() {
	let seed = seed1_32();
	let path = &BIP44[..3];
	let s = hard::setup().unwrap();
	let (st, proof) = hard::prove(&s, &seed, path).unwrap();
	let r = reference::hard::<Qbip32Secp256k1>(&ref_anchor(&seed, path)).unwrap();
	assert_eq!(st.k_leaf.to_vec(), r.k_leaf);
	assert_eq!(st.h_w, r.h_w);
	assert_eq!((st.p, st.t), (1, 0));
	assert!(hard::verify(&s, &st, &proof));
	for (name, bad) in flip_variants(&st) {
		assert!(!hard::verify(&s, &bad, &proof), "changed {name} accepted");
	}
	// The leaf of a pruned path is not a hardened anchor.
	assert!(hard::prove(&s, &seed, &BIP44).is_err());
}

#[test]
fn pruned_bip44_and_rejections() {
	let seed = seed1_32();
	let s = pruned::setup(2).unwrap();
	let (st, proof) = pruned::prove(&s, &seed, &BIP44).unwrap();
	let r = reference::pruned::<Qbip32Secp256k1>(&ref_anchor(&seed, &BIP44)).unwrap();
	assert_eq!(st.k_leaf.to_vec(), r.k_leaf);
	assert_eq!(st.h_w, r.h_w);
	assert!(pruned::verify(&s, &st, &proof));
	for (name, bad) in flip_variants(&st) {
		assert!(!pruned::verify(&s, &bad, &proof), "changed {name} accepted");
	}

	// The circuit alone rejects a hardened index in the suffix: the anchor
	// node m/44'/0'/0' and the suffix index 2^31 + 0.
	let parent = node_at(&seed, &BIP44[..2]).unwrap();
	let bad = ChainWitness { start: StartWitness::Parent(parent.clone()), indices: vec![H, H, 0] };
	assert!(s.prove_unchecked(&bad, &st).is_err(), "hardened index in the suffix accepted");
	// ... and a non-hardened anchor index.
	let bad = ChainWitness { start: StartWitness::Parent(parent.clone()), indices: vec![0, 0, 0] };
	assert!(s.prove_unchecked(&bad, &st).is_err(), "non-hardened anchor accepted");
	// ... and a parent with NS = 0.
	let mut zero = parent.clone();
	zero.ns = zkposp_binius64_reference::qbip32::U256([0; 4]);
	let bad = ChainWitness { start: StartWitness::Parent(zero), indices: vec![H, 0, 0] };
	assert!(s.prove_unchecked(&bad, &st).is_err(), "NS = 0 accepted");
	// ... and an honest witness with a wrong statement.
	let good = ChainWitness { start: StartWitness::Parent(parent), indices: vec![H, 0, 0] };
	let mut wrong = st.clone();
	wrong.k_leaf[3] ^= 1;
	assert!(s.prove_unchecked(&good, &wrong).is_err(), "wrong K_leaf accepted");
}

#[test]
fn pruned_seed1_test_vector_path() {
	// Path m/0H/1/2H/2/1000000000 of the SEED1 test vector, with the first
	// 32 bytes of SEED1 (QBIP32 seeds have 32 bytes): anchor 2H, parent
	// m/0H/1, suffix 2/1000000000.
	let seed = seed1_32();
	let path = [H, 1, H | 2, 2, 1_000_000_000];
	let s = pruned::setup(2).unwrap();
	let (st, proof) = pruned::prove(&s, &seed, &path).unwrap();
	let leaf = node_at(&seed, &path).unwrap();
	assert_eq!(st.k_leaf.to_vec(), Qbip32Secp256k1::public_key(&leaf).unwrap());
	assert_eq!(st.h_w, zkposp_binius64_reference::keccak256(&Qbip32Secp256k1::witness_key(&leaf)));
	assert!(pruned::verify(&s, &st, &proof));
}

#[test]
fn full_path_bip44() {
	let seed = seed1_32();
	let s = full_path::setup_for_path(32, &BIP44).unwrap();
	let (st, proof) = full_path::prove(&s, &seed, &BIP44).unwrap();
	let r = reference::full::<Qbip32Secp256k1>(&reference::FullInput {
		seed: seed.to_vec(),
		p: 3,
		indices: BIP44.to_vec(),
	})
	.unwrap();
	assert_eq!((st.p, st.t), (r.p, r.t));
	assert_eq!(st.k_leaf.to_vec(), r.k_leaf);
	assert_eq!(st.h_w, r.h_w);
	assert!(full_path::verify(&s, &st, &proof));
	for (name, bad) in flip_variants(&st) {
		assert!(!full_path::verify(&s, &bad, &proof), "changed {name} accepted");
	}
	// Another seed gives another statement: the proof does not verify for it.
	let mut other = seed;
	other[0] ^= 1;
	let (st2, _) = full_path::prove(&s, &other, &BIP44).unwrap();
	assert_ne!(st2.k_leaf, st.k_leaf);
	assert!(!full_path::verify(&s, &st2, &proof));
}

#[test]
fn qday_hard_bip44_anchor() {
	let seed = seed1_32();
	let path = &BIP44[..3];
	let s = qday::hard::setup().unwrap();
	let (st, proof) = qday::hard::prove(&s, &seed, path).unwrap();
	let input = ref_anchor(&seed, path);
	let r = reference::qday_hard::<Qbip32Secp256k1>(&reference::QdayInput {
		parent: input.parent,
		anchor_index: input.anchor_index,
		suffix: vec![],
		parent_pks: vec![],
	})
	.unwrap();
	assert_eq!(st.ns, r.ns);
	assert_eq!(st.h_w, r.h_w);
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
	assert!(!qday::hard::verify(&s, &other, &proof), "substituted K_leaf accepted");
}

#[test]
fn qday_pruned_bip44_and_wrong_parent_key() {
	let seed = seed1_32();
	let s = qday::pruned::setup(2).unwrap();
	let (st, proof) = qday::pruned::prove(&s, &seed, &BIP44).unwrap();
	let input = ref_anchor(&seed, &BIP44);
	let nodes = [node_at(&seed, &BIP44[..3]).unwrap(), node_at(&seed, &BIP44[..4]).unwrap()];
	let r = reference::qday_pruned::<Qbip32Secp256k1>(&reference::QdayInput {
		parent: input.parent.clone(),
		anchor_index: input.anchor_index,
		suffix: input.suffix.clone(),
		parent_pks: pks(&nodes),
	})
	.unwrap();
	assert_eq!(st.ns, r.ns);
	let st_pks: Vec<Vec<u8>> = st.pub_keys.iter().map(|k| k.to_vec()).collect();
	assert_eq!(st_pks, r.pub_keys);
	assert_eq!(st.h_w, r.h_w);
	assert!(check_keys(&st));
	assert!(qday::pruned::verify(&s, &st, &proof));
	for (name, bad) in flip_variants(&st) {
		assert!(!qday::pruned::verify(&s, &bad, &proof), "changed {name} accepted");
	}

	// A wrong parent public key changes the tweak, so the public scalars no
	// longer match: the circuit rejects the pair.
	let wit = ChainWitness { start: StartWitness::Parent(input.parent), indices: BIP44[2..].to_vec() };
	let mut wrong = st.clone();
	wrong.pub_keys[1] = wrong.pub_keys[0].clone();
	assert!(s.prove_unchecked(&wit, &wrong).is_err(), "wrong parent public key accepted");
	// The key check outside the proof fails as well.
	assert!(!check_keys(&wrong));
}

#[test]
fn qday_full_bip44() {
	let seed = seed1_32();
	let s = qday::full::setup_for_path(32, &BIP44).unwrap();
	let (st, proof) = qday::full::prove(&s, &seed, &BIP44).unwrap();
	let nodes = [node_at(&seed, &BIP44[..3]).unwrap(), node_at(&seed, &BIP44[..4]).unwrap()];
	let r = reference::qday_full::<Qbip32Secp256k1>(&reference::QdayFullInput {
		seed: seed.to_vec(),
		p: 3,
		indices: BIP44.to_vec(),
		parent_pks: pks(&nodes),
	})
	.unwrap();
	assert_eq!((st.p, st.t), (r.p, r.t));
	assert_eq!(st.ns, r.ns);
	assert_eq!(st.h_w, r.h_w);
	assert!(check_keys(&st));
	assert!(qday::full::verify(&s, &st, &proof));
	for (name, bad) in flip_variants(&st) {
		assert!(!qday::full::verify(&s, &bad, &proof), "changed {name} accepted");
	}
}

/// QBIP32 seeds have 32 bytes or more: no circuit for shorter seeds.
#[test]
fn seed_lengths() {
	for len in [16usize, 31] {
		assert!(full_path::setup(len, 1, 0).is_err(), "full_path with a {len}-byte seed");
		assert!(qday::full::setup(len, 1, 0).is_err(), "qday full with a {len}-byte seed");
	}
	assert!(full_path::setup(33, 1, 0).is_ok());
	assert!(node_at(&seed1(), &[]).is_ok());
}

/// Full-path proof from the 64-byte seed 1 of the QBIP-32 specification on
/// m/0H/1: the leaf key is the public key of the specification vector.
#[test]
fn full_path_specification_vector() {
	let path = [H, 1];
	let s = full_path::setup_for_path(64, &path).unwrap();
	let (st, proof) = full_path::prove(&s, &seed1(), &path).unwrap();
	assert_eq!(hex::encode(&st.k_leaf), "0256006f761977deb2782696e672300c59195d95a59e18786002476ee88e40b099");
	assert!(full_path::verify(&s, &st, &proof));
}
