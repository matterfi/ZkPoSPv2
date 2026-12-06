//! Constraint and value counts of the relations at the full BIP44 path, with
//! the next power of two. The proof size changes in steps when a count crosses
//! a power of two, so these counts show how far each relation is from a step.

mod common;

use binius_core::constraint_system::ConstraintSystem;
use common::BIP44;
use zkposp_binius64_relations::{ed25519, secp256k1, zkposp::sign};

fn row(name: &str, cs: &ConstraintSystem) {
	let and = cs.and_constraints.len();
	let imul = cs.imul_constraints.len();
	let bmul = cs.bmul_constraints.len();
	let private = cs.n_private;
	let consts = cs.constants.len();
	println!(
		"{name:<26} AND {and:>7} (next 2^{:>2})  IMUL {imul:>6} (next 2^{:>2})  BMUL {bmul:>6}  private words {private:>7} (next 2^{:>2})  constants {consts:>6}",
		and.next_power_of_two().trailing_zeros(),
		imul.next_power_of_two().trailing_zeros(),
		private.next_power_of_two().trailing_zeros()
	);
}

#[test]
fn constraint_counts() {
	row("sign", sign::setup().unwrap().constraint_system());
	row("qbip32-secp hard", secp256k1::qbip32::hard::setup().unwrap().constraint_system());
	row("qbip32-secp pruned k=2", secp256k1::qbip32::pruned::setup(2).unwrap().constraint_system());
	row("qbip32-secp full", secp256k1::qbip32::full_path::setup_for_path(32, &BIP44).unwrap().constraint_system());
	row("qbip32-secp qday full", secp256k1::qbip32::qday::full::setup_for_path(32, &BIP44).unwrap().constraint_system());
	row("bip32-secp full", secp256k1::bip32::full_path::setup_for_path(64, &BIP44).unwrap().constraint_system());
	row("qbip32-ed hard", ed25519::qbip32::hard::setup().unwrap().constraint_system());
	row("qbip32-ed pruned k=2", ed25519::qbip32::pruned::setup(2).unwrap().constraint_system());
	row("qbip32-ed full", ed25519::qbip32::full_path::setup_for_path(32, &BIP44).unwrap().constraint_system());
	row("qbip32-ed qday full", ed25519::qbip32::qday::full::setup_for_path(32, &BIP44).unwrap().constraint_system());
	row("bip32-ed hard", ed25519::bip32::hard::setup().unwrap().constraint_system());
	row("slip10 hard", ed25519::slip10::hard::setup().unwrap().constraint_system());
}
