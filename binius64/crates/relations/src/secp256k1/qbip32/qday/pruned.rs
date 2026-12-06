//! QBIP32-secp256k1 post-Q-day pruned relation R_deriv^{qday-pruned}.
//!
//! Witness: the parent of the anchor, the anchor index and k >= 1
//! non-hardened indices.
//! Inputs: a seed and a path whose anchor is the last hardened index (the
//! parent of the anchor is derived natively), or the parent node and the
//! indices `anchor ‖ suffix` directly.

use anyhow::{Result, bail};

use crate::chain::{Chain, Shape, Start, Statement, anchor_witness, anchor_witness_from_parent, prove_shape};
use crate::common::{Proof, Setup};
use crate::secp256k1::qbip32::Qbip32Secp as S;

type RefNode = <<S as crate::chain::SchemeCircuit>::Ref as zkposp_binius64_reference::Scheme>::Node;

/// Shape for k non-hardened steps after the anchor.
pub fn shape(k: usize) -> Shape {
	Shape { start: Start::Parent, hardened: 1, normal: k, qday: true }
}

pub fn setup(k: usize) -> Result<Setup<Chain<S>>> {
	if k == 0 {
		bail!("the pruned relation needs k >= 1 non-hardened steps");
	}
	Setup::new(&shape(k))
}

pub fn prove(s: &Setup<Chain<S>>, seed: &[u8], path: &[u32]) -> Result<(Statement, Proof)> {
	let (shape, wit) = anchor_witness::<S>(seed, path, true)?;
	if shape.normal == 0 {
		bail!("the path has no non-hardened step after the anchor");
	}
	prove_shape(s, shape, &wit)
}

/// Prove from the parent of the anchor and the indices `anchor ‖ suffix`.
pub fn prove_from_parent(s: &Setup<Chain<S>>, parent: RefNode, indices: &[u32]) -> Result<(Statement, Proof)> {
	let (shape, wit) = anchor_witness_from_parent(parent, indices, true);
	if shape.normal == 0 {
		bail!("the path has no non-hardened step after the anchor");
	}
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
