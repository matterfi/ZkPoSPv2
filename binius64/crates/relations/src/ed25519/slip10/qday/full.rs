//! SLIP-10-Ed25519 post-Q-day full-path relation R_deriv^{qday-full}.
//!
//! Witness: the seed, p hardened indices, then t non-hardened indices.
//! Inputs: a seed and a path.

use anyhow::{Result, bail};

use crate::chain::{Chain, Shape, Start, Statement, full_witness, hardened_prefix, prove_shape};
use crate::common::{Proof, Setup};
use crate::ed25519::slip10::Slip10Ed as S;

pub fn shape(seed_len: usize, p: usize, t: usize) -> Shape {
	Shape { start: Start::Seed { len: seed_len }, hardened: p, normal: t, qday: true }
}

pub fn setup(seed_len: usize, p: usize, t: usize) -> Result<Setup<Chain<S>>> {
	if t != 0 {
		bail!("SLIP-10/Ed25519 has no non-hardened derivation");
	}
	if !(16..=64).contains(&seed_len) {
		bail!("SLIP-10 seeds have 16 to 64 bytes");
	}
	Setup::new(&shape(seed_len, p, t))
}

/// Setup for the shape of `path` with a seed of `seed_len` bytes.
pub fn setup_for_path(seed_len: usize, path: &[u32]) -> Result<Setup<Chain<S>>> {
	let p = hardened_prefix(path);
	setup(seed_len, p, path.len() - p)
}

pub fn prove(s: &Setup<Chain<S>>, seed: &[u8], path: &[u32]) -> Result<(Statement, Proof)> {
	let (shape, wit) = full_witness(seed, path, true);
	prove_shape(s, shape, &wit)
}

/// Complete verification: the public-key checks outside the proof
/// ([`crate::chain::check_keys`]), then the proof.
pub fn verify(s: &Setup<Chain<S>>, statement: &Statement, proof: &Proof) -> bool {
	crate::chain::verify_qday(s, statement, proof)
}

/// Proof verification only, without the public-key checks. Not a complete
/// verifier.
pub fn verify_proof_only(s: &Setup<Chain<S>>, statement: &Statement, proof: &Proof) -> bool {
	s.verify(statement, proof)
}
