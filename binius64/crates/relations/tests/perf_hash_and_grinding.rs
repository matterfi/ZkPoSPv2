//! Comparison of parameter choices for the 128-bit query phase (rate 1/8):
//! Merkle hash suite SHA-256 (the one used) or Blake3, both with
//! 32-byte digests, and 16 or 20 grinding bits. Relations: the signing
//! relation and the QBIP32 full path on m/44'/0'/0'/0/0 over both curves.

mod common;

use binius_hash::{Blake3HashSuite, Sha256HashSuite};
use common::{BIP44, print_cores, seed1_32, seed_qe};
use zkposp_binius64_relations::{
	chain::full_witness,
	common::{Setup, Timing},
	secp256k1::qbip32::full_path,
	zkposp::sign::{self, SignWitness},
};

const REPS: usize = 5;

fn row(name: &str, suite: &str, bits: usize, t: Timing) {
	println!(
		"{name:<22} {suite:<7} {bits:>2} bits  witness {:>7.3} s  setup {:>7.3} s  prove {:>7.3} s  verify {:>7.3} s  size {:>7} B",
		t.witness.as_secs_f64(),
		t.setup.as_secs_f64(),
		t.prove.as_secs_f64(),
		t.verify.as_secs_f64(),
		t.size
	);
}

fn compare<R: zkposp_binius64_relations::common::Relation>(name: &str, s: &Setup<R>, w: &R::Witness) {
	for bits in [16, 20] {
		row(name, "sha256", bits, s.timing_with::<Sha256HashSuite>(w, bits, REPS).unwrap());
		row(name, "blake3", bits, s.timing_with::<Blake3HashSuite>(w, bits, REPS).unwrap());
	}
}

#[test]
fn hash_suite_and_grinding_comparison() {
	print_cores();
	let s = sign::setup().unwrap();
	compare("sign", &s, &SignWitness { w: [7u8; 32], m: [9u8; 32] });
	let (_, wit) = full_witness(&seed1_32(), &BIP44, false);
	let s = full_path::setup_for_path(32, &BIP44).unwrap();
	compare("qbip32-secp full path", &s, &wit);
	let (_, wit) = full_witness(&seed_qe(), &BIP44, false);
	let s = zkposp_binius64_relations::ed25519::qbip32::full_path::setup_for_path(32, &BIP44).unwrap();
	compare("qbip32-ed full path", &s, &wit);
}
