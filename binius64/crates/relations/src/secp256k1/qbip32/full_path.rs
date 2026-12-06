//! QBIP32-secp256k1 full-path relation R_deriv^{full-path}.
//!
//! Witness: the seed, p hardened indices, then t non-hardened indices.
//! Inputs: a seed and a path.

use anyhow::Result;

use crate::chain::{Chain, Shape, Start, Statement, full_witness, hardened_prefix, prove_shape};
use crate::common::{Proof, Setup};
use crate::secp256k1::qbip32::Qbip32Secp as S;

pub fn shape(seed_len: usize, p: usize, t: usize) -> Shape {
	Shape { start: Start::Seed { len: seed_len }, hardened: p, normal: t, qday: false }
}

pub fn setup(seed_len: usize, p: usize, t: usize) -> Result<Setup<Chain<S>>> {
	Setup::new(&shape(seed_len, p, t))
}

/// Setup for the shape of `path` with a seed of `seed_len` bytes.
pub fn setup_for_path(seed_len: usize, path: &[u32]) -> Result<Setup<Chain<S>>> {
	let p = hardened_prefix(path);
	setup(seed_len, p, path.len() - p)
}

pub fn prove(s: &Setup<Chain<S>>, seed: &[u8], path: &[u32]) -> Result<(Statement, Proof)> {
	let (shape, wit) = full_witness(seed, path, false);
	prove_shape(s, shape, &wit)
}

pub fn verify(s: &Setup<Chain<S>>, statement: &Statement, proof: &Proof) -> bool {
	s.verify(statement, proof)
}
