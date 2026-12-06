//! Correctness and rejection tests of the QBIP32-Ed25519 relations
//! (SPEC.md, Section 7).
//!
//! Seed: 0x01^32 (a 32-byte QBIP32 seed, as in the full-path perf tests), and
//! the 64-byte seeds of the QBIP-32 specification vectors.

mod common;

use common::{BIP44, seed_qe};
use zkposp_binius64_reference::{
	HARDENED, Qbip32Ed25519, Scheme, relations as reference,
};
use zkposp_binius64_relations::ed25519::qbip32::{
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
	path_nodes.iter().map(|n| Qbip32Ed25519::public_key(n).unwrap()).collect()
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
	let seed = seed_qe();
	let path = &BIP44[..3];
	let s = hard::setup().unwrap();
	let (st, proof) = hard::prove(&s, &seed, path).unwrap();
	let r = reference::hard::<Qbip32Ed25519>(&ref_anchor(&seed, path)).unwrap();
	assert_eq!(st.k_leaf, r.k_leaf);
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
	let seed = seed_qe();
	let s = pruned::setup(2).unwrap();
	let (st, proof) = pruned::prove(&s, &seed, &BIP44).unwrap();
	let r = reference::pruned::<Qbip32Ed25519>(&ref_anchor(&seed, &BIP44)).unwrap();
	assert_eq!(st.k_leaf, r.k_leaf);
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

/// Seed 2 of the QBIP-32 specification (64 bytes): bit 253 of the raw root
/// scalar is set, and the root clears it. The circuit proves m/0, and the
/// leaf key is the public key of the specification vector.
#[test]
fn root_with_bit_253_set() {
	let seed = hex::decode(
		"393ebf7b8544fde82b5215bf14fa45898aabb793facdfb4ad8c146a7cb7a41245d937e19857027abb1ac5eac5c3627de5a410b49ff1173f24bba7d662e8fee5e",
	)
	.unwrap();
	let path = [0u32];
	let s = full_path::setup_for_path(64, &path).unwrap();
	let (st, proof) = full_path::prove(&s, &seed, &path).unwrap();
	assert_eq!(hex::encode(&st.k_leaf), "8568692d2ebed31bf0ccb9e27a6a23ede5b25e5e1d166798450b8d6cbb86779f");
	assert!(full_path::verify(&s, &st, &proof));
}

#[test]
fn full_path_bip44() {
	let seed = [1u8; 32];
	let s = full_path::setup_for_path(32, &BIP44).unwrap();
	let (st, proof) = full_path::prove(&s, &seed, &BIP44).unwrap();
	let r = reference::full::<Qbip32Ed25519>(&reference::FullInput {
		seed: seed.to_vec(),
		p: 3,
		indices: BIP44.to_vec(),
	})
	.unwrap();
	assert_eq!((st.p, st.t), (r.p, r.t));
	assert_eq!(st.k_leaf, r.k_leaf);
	assert_eq!(st.h_w, r.h_w);
	assert!(full_path::verify(&s, &st, &proof));
	for (name, bad) in flip_variants(&st) {
		assert!(!full_path::verify(&s, &bad, &proof), "changed {name} accepted");
	}
	// Another seed gives another statement: the proof does not verify for it.
	// (the first byte change that gives a valid root; there are no retries)
	let other = (1u8..=255)
		.map(|v| {
			let mut o = seed;
			o[0] ^= v;
			o
		})
		.find(|o| node_at(o, &[]).is_ok())
		.unwrap();
	let (st2, _) = full_path::prove(&s, &other, &BIP44).unwrap();
	assert_ne!(st2.k_leaf, st.k_leaf);
	assert!(!full_path::verify(&s, &st2, &proof));
}

#[test]
fn qday_hard_bip44_anchor() {
	let seed = seed_qe();
	let path = &BIP44[..3];
	let s = qday::hard::setup().unwrap();
	let (st, proof) = qday::hard::prove(&s, &seed, path).unwrap();
	let input = ref_anchor(&seed, path);
	let r = reference::qday_hard::<Qbip32Ed25519>(&reference::QdayInput {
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
	let seed = seed_qe();
	let s = qday::pruned::setup(2).unwrap();
	let (st, proof) = qday::pruned::prove(&s, &seed, &BIP44).unwrap();
	let input = ref_anchor(&seed, &BIP44);
	let nodes = [node_at(&seed, &BIP44[..3]).unwrap(), node_at(&seed, &BIP44[..4]).unwrap()];
	let r = reference::qday_pruned::<Qbip32Ed25519>(&reference::QdayInput {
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
	let seed = [1u8; 32];
	let s = qday::full::setup_for_path(32, &BIP44).unwrap();
	let (st, proof) = qday::full::prove(&s, &seed, &BIP44).unwrap();
	let nodes = [node_at(&seed, &BIP44[..3]).unwrap(), node_at(&seed, &BIP44[..4]).unwrap()];
	let r = reference::qday_full::<Qbip32Ed25519>(&reference::QdayFullInput {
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

// ---------------------------------------------------------------------------
// Domain of the seed and of NS (paper, QBIP32 section). These tests bypass
// the native reference: the statement is computed by hand, without domain
// checks, and the circuit alone must reject the witness.
// ---------------------------------------------------------------------------

/// QBIP32 seeds have 32 bytes or more: no circuit for shorter seeds.
#[test]
fn seed_lengths() {
	for len in [16usize, 31] {
		assert!(full_path::setup(len, 1, 0).is_err(), "full_path with a {len}-byte seed");
		assert!(qday::full::setup(len, 1, 0).is_err(), "qday full with a {len}-byte seed");
	}
	assert!(full_path::setup(33, 1, 0).is_ok());
	assert!(node_at(&common::seed1(), &[]).is_ok());
}

/// Full-path proof from the 64-byte seed 1 of the QBIP-32 specification on
/// m/0H/1: the leaf key is the public key of the specification vector.
#[test]
fn full_path_specification_vector() {
	let path = [H, 1];
	let s = full_path::setup_for_path(64, &path).unwrap();
	let (st, proof) = full_path::prove(&s, &common::seed1(), &path).unwrap();
	assert_eq!(hex::encode(&st.k_leaf), "3cfad206bf52e923d9f83bc9e4b119c6403f7d5bb2b9c5ffc48b1c2366424424");
	assert!(full_path::verify(&s, &st, &proof));
}

/// (a + 8·t[0..28]) mod 2^256, little-endian, without domain checks.
fn wrap_add8(a: &[u8; 32], t: &[u8]) -> [u8; 32] {
	let mut t8 = [0u8; 32];
	let mut carry = 0u16;
	for i in 0..32 {
		let v = (((if i < 28 { t[i] } else { 0 }) as u16) << 3) | carry;
		t8[i] = v as u8;
		carry = v >> 8;
	}
	let mut r = [0u8; 32];
	let mut carry = 0u16;
	for i in 0..32 {
		let v = a[i] as u16 + t8[i] as u16 + carry;
		r[i] = v as u8;
		carry = v >> 8;
	}
	r
}

/// Post-Q-day hardened-only statement of one hardened step from `parent`,
/// computed by hand: NS wraps mod 2^256 and no domain is checked.
fn manual_qday_hard(parent: &zkposp_binius64_reference::QNode, index: u32) -> Statement {
	use zkposp_binius64_reference::{hash::hash768, keccak256, qbip32::U256};
	let mut data = [0u8; 68];
	data[..32].copy_from_slice(&parent.ns.to_le_bytes());
	data[32..64].copy_from_slice(&parent.nw.to_le_bytes());
	data[64..].copy_from_slice(&index.to_be_bytes());
	let t = hash768(&parent.nc.to_le_bytes(), &data);
	let ns = wrap_add8(&parent.ns.to_le_bytes(), &t[..28]);
	let nw = parent.nw.wrapping_add(U256::from_le_bytes(t[32..64].try_into().unwrap()));
	Statement { p: 1, t: 0, ns: vec![ns], pub_keys: vec![], k_leaf: vec![0u8; 32], h_w: keccak256(&nw.to_be_bytes()) }
}

#[test]
fn manual_statement_matches_honest_proof() {
	// Control: for an honest parent the hand-made statement is the one of the
	// prover, and the circuit accepts it.
	let seed = seed_qe();
	let s = qday::hard::setup().unwrap();
	let (st, _) = qday::hard::prove(&s, &seed, &BIP44[..3]).unwrap();
	let parent = node_at(&seed, &BIP44[..2]).unwrap();
	let manual = manual_qday_hard(&parent, H);
	assert_eq!((manual.ns.clone(), manual.h_w), (st.ns.clone(), st.h_w));
	let wit = ChainWitness { start: StartWitness::Parent(parent), indices: vec![H] };
	assert!(s.prove_unchecked(&wit, &manual).is_ok());
}

#[test]
fn parent_not_multiple_of_8_rejected() {
	let seed = seed_qe();
	let s = qday::hard::setup().unwrap();
	let honest = node_at(&seed, &BIP44[..2]).unwrap();
	for bit in 0..3 {
		let mut parent = honest.clone();
		parent.ns.0[0] ^= 1 << bit;
		// The native reference rejects it.
		assert!(Qbip32Ed25519::hardened_child(&parent, H).is_none());
		// The circuit alone rejects it, with the statement of that parent.
		let st = manual_qday_hard(&parent, H);
		let wit = ChainWitness { start: StartWitness::Parent(parent), indices: vec![H] };
		assert!(s.prove_unchecked(&wit, &st).is_err(), "parent NS with bit {bit} set accepted");
	}
}

#[test]
fn overflowing_child_scalar_rejected() {
	let seed = seed_qe();
	let s = qday::hard::setup().unwrap();
	let mut parent = node_at(&seed, &BIP44[..2]).unwrap();
	// 2^256 - 8: a multiple of 8, not a multiple of l, so a valid parent
	// scalar; NS + 8·T_S[0..28] overflows unless T_S[0..28] = 0.
	let mut top = [0xffu8; 32];
	top[0] = 0xf8;
	parent.ns = zkposp_binius64_reference::qbip32::U256::from_le_bytes(&top);
	assert!(Qbip32Ed25519::hardened_child(&parent, H).is_none());
	let st = manual_qday_hard(&parent, H);
	// The wrapped scalar is what an addition mod 2^256 would give.
	assert_ne!(st.ns[0], top);
	let wit = ChainWitness { start: StartWitness::Parent(parent), indices: vec![H] };
	assert!(s.prove_unchecked(&wit, &st).is_err(), "wrapped child scalar accepted");
}
