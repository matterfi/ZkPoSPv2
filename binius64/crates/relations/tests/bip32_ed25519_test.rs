//! Correctness and rejection tests of the BIP32-Ed25519 relations
//! (SPEC.md, Section 7). Seed: the first [b; 32] with a valid root, as in the
//! perf tests. Path: m/44'/1815'/0'/0/0.

mod common;

use common::BIP44_CARDANO as BIP44;
use zkposp_binius64_reference::{
	HARDENED, Bip32Ed25519, Scheme, relations as reference,
};
use zkposp_binius64_relations::ed25519::bip32::{
	self as q, ChainWitness, Statement, StartWitness, check_keys, full_path, hard, node_at, perf_seed, pruned,
	qday,
};

const H: u32 = HARDENED;

/// Reference statement of the anchor relations on `path`.
fn ref_anchor(seed: &[u8], path: &[u32]) -> reference::AnchorInput<zkposp_binius64_reference::EdNode> {
	let a = q::anchor_position(path).unwrap();
	reference::AnchorInput {
		parent: node_at(seed, &path[..a]).unwrap(),
		anchor_index: path[a],
		suffix: path[a + 1..].to_vec(),
	}
}

fn pks(path_nodes: &[zkposp_binius64_reference::EdNode]) -> Vec<Vec<u8>> {
	path_nodes.iter().map(|n| Bip32Ed25519::public_key(n).unwrap()).collect()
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
	let seed = perf_seed();
	let path = &BIP44[..3];
	let s = hard::setup().unwrap();
	let (st, proof) = hard::prove(&s, &seed, path).unwrap();
	let r = reference::hard::<Bip32Ed25519>(&ref_anchor(&seed, path)).unwrap();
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
	let seed = perf_seed();
	let s = pruned::setup(2).unwrap();
	let (st, proof) = pruned::prove(&s, &seed, &BIP44).unwrap();
	let r = reference::pruned::<Bip32Ed25519>(&ref_anchor(&seed, &BIP44)).unwrap();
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
	// ... and an honest witness with a wrong statement.
	let good = ChainWitness { start: StartWitness::Parent(parent), indices: vec![H, 0, 0] };
	let mut wrong = st.clone();
	wrong.k_leaf[3] ^= 1;
	assert!(s.prove_unchecked(&good, &wrong).is_err(), "wrong K_leaf accepted");
}

#[test]
fn invalid_root_rejected_without_retry() {
	// A seed whose kL has bit 253 set is not valid.
	let seed = (0u8..=255)
		.map(|i| [i; 32])
		.find(|s| Bip32Ed25519::root(s).is_none())
		.expect("no invalid seed found");
	let s = full_path::setup(32, 1, 0).unwrap();
	assert!(full_path::prove(&s, &seed, &[H]).is_err());
	// The circuit alone rejects it too.
	let (st, _) = full_path::prove(&s, &perf_seed(), &[H]).unwrap();
	let wit = ChainWitness { start: StartWitness::Seed(seed.to_vec()), indices: vec![H] };
	assert!(s.prove_unchecked(&wit, &st).is_err(), "invalid root accepted");
}

#[test]
fn full_path_bip44() {
	let seed = perf_seed();
	let s = full_path::setup_for_path(32, &BIP44).unwrap();
	let (st, proof) = full_path::prove(&s, &seed, &BIP44).unwrap();
	let r = reference::full::<Bip32Ed25519>(&reference::FullInput {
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
	let seed = perf_seed();
	let path = &BIP44[..3];
	let s = qday::hard::setup().unwrap();
	let (st, proof) = qday::hard::prove(&s, &seed, path).unwrap();
	let input = ref_anchor(&seed, path);
	let r = reference::qday_hard::<Bip32Ed25519>(&reference::QdayInput {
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
	let seed = perf_seed();
	let s = qday::pruned::setup(2).unwrap();
	let (st, proof) = qday::pruned::prove(&s, &seed, &BIP44).unwrap();
	let input = ref_anchor(&seed, &BIP44);
	let nodes = [node_at(&seed, &BIP44[..3]).unwrap(), node_at(&seed, &BIP44[..4]).unwrap()];
	let r = reference::qday_pruned::<Bip32Ed25519>(&reference::QdayInput {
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
	let seed = perf_seed();
	let s = qday::full::setup_for_path(32, &BIP44).unwrap();
	let (st, proof) = qday::full::prove(&s, &seed, &BIP44).unwrap();
	let nodes = [node_at(&seed, &BIP44[..3]).unwrap(), node_at(&seed, &BIP44[..4]).unwrap()];
	let r = reference::qday_full::<Bip32Ed25519>(&reference::QdayFullInput {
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

/// HMAC-SHA512 (RFC 2104), written out so that the statements below do not
/// depend on the reference derivation, whose checks they bypass.
fn hmac_sha512(key: &[u8], data: &[u8]) -> [u8; 64] {
	use sha2::{Digest, Sha512};
	let mut k = [0u8; 128];
	k[..key.len()].copy_from_slice(key); // chain codes have 32 bytes
	let (mut ipad, mut opad) = ([0x36u8; 128], [0x5cu8; 128]);
	for i in 0..128 {
		ipad[i] ^= k[i];
		opad[i] ^= k[i];
	}
	let inner = Sha512::new().chain_update(ipad).chain_update(data).finalize();
	let outer = Sha512::new().chain_update(opad).chain_update(inner).finalize();
	outer.as_slice().try_into().unwrap()
}

/// (a + 8·z[0..28]) mod 2^256, little-endian: the update without the overflow check.
fn wrap_add8(a: &[u8; 32], z: &[u8]) -> [u8; 32] {
	let mut z8 = [0u8; 32];
	let mut carry = 0u16;
	for i in 0..32 {
		let v = (((if i < 28 { z[i] } else { 0 }) as u16) << 3) | carry;
		z8[i] = v as u8;
		carry = v >> 8;
	}
	let mut r = [0u8; 32];
	let mut carry = 0u16;
	for i in 0..32 {
		let v = a[i] as u16 + z8[i] as u16 + carry;
		r[i] = v as u8;
		carry = v >> 8;
	}
	r
}

/// Statement of the post-Q-day hardened-only relation for `parent` and the
/// hardened `index`, computed by hand without the domain checks.
fn manual_qday_hard(parent: &zkposp_binius64_reference::EdNode, index: u32) -> Statement {
	use zkposp_binius64_reference::{bip32_ed25519::TAG_HARDENED, hash::keccak256};
	let idx = index.to_le_bytes();
	let mut data = vec![0x00u8];
	data.extend_from_slice(&parent.kl);
	data.extend_from_slice(&parent.kr);
	data.extend_from_slice(&idx);
	let z = hmac_sha512(&parent.cc, &data);
	let kl = wrap_add8(&parent.kl, &z[..28]);
	let w = keccak256(&[TAG_HARDENED, &parent.kl[..], &parent.kr[..], &parent.cc[..], &idx[..]].concat());
	Statement { p: 1, t: 0, ns: vec![kl], pub_keys: vec![], k_leaf: vec![0u8; 32], h_w: keccak256(&w) }
}

#[test]
fn manual_statement_matches_honest_proof() {
	// Control: for an honest parent the hand-made statement is the one of the
	// prover, and the circuit accepts it.
	let seed = perf_seed();
	let s = qday::hard::setup().unwrap();
	let (st, _) = qday::hard::prove(&s, &seed, &BIP44[..3]).unwrap();
	let parent = node_at(&seed, &BIP44[..2]).unwrap();
	let manual = manual_qday_hard(&parent, BIP44[2]);
	assert_eq!((manual.ns.clone(), manual.h_w), (st.ns.clone(), st.h_w));
	let wit = ChainWitness { start: StartWitness::Parent(parent), indices: vec![BIP44[2]] };
	assert!(s.prove_unchecked(&wit, &manual).is_ok());
}

#[test]
fn parent_not_multiple_of_8_rejected() {
	let seed = perf_seed();
	let s = qday::hard::setup().unwrap();
	let honest = node_at(&seed, &BIP44[..2]).unwrap();
	for bit in 0..3 {
		let mut parent = honest;
		parent.kl[0] ^= 1 << bit;
		// The native reference rejects it.
		assert!(Bip32Ed25519::hardened_child(&parent, BIP44[2]).is_none());
		// The circuit alone rejects it, with the statement of that parent.
		let st = manual_qday_hard(&parent, BIP44[2]);
		let wit = ChainWitness { start: StartWitness::Parent(parent), indices: vec![BIP44[2]] };
		assert!(s.prove_unchecked(&wit, &st).is_err(), "parent kL with bit {bit} set accepted");
	}
}

#[test]
fn overflowing_child_kl_rejected() {
	let seed = perf_seed();
	let s = qday::hard::setup().unwrap();
	let mut parent = node_at(&seed, &BIP44[..2]).unwrap();
	// 2^256 - 8: a multiple of 8, so a valid parent; kL + 8·Z[0:28] overflows
	// unless Z[0:28] = 0.
	let mut top = [0xffu8; 32];
	top[0] = 0xf8;
	parent.kl = top;
	assert!(Bip32Ed25519::hardened_child(&parent, BIP44[2]).is_none());
	let st = manual_qday_hard(&parent, BIP44[2]);
	let wit = ChainWitness { start: StartWitness::Parent(parent), indices: vec![BIP44[2]] };
	assert!(s.prove_unchecked(&wit, &st).is_err(), "wrapped child kL accepted");
}

