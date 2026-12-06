//! Signing relation, shared by all schemes (SPEC.md, Section 5).
//!
//! Statement: (M, h_w). Witness: the 32-byte witness key w.
//! Relation: Keccak256(w) = h_w. The message M is not a circuit input: it is
//! bound to the proof through the Fiat–Shamir transcript (Binius64
//! `prove_sig` / `verify_sig`).

use anyhow::Result;
use binius_frontend::{CircuitBuilder, Wire, WitnessFiller};
use zkposp_binius64_gadgets::{fill_bytes, inout_bytes, keccak_binding, witness_bytes};
use zkposp_binius64_reference::keccak256;

use crate::common::{Proof, Relation, Setup};

/// Statement of the signing relation.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SignStatement {
	pub m: [u8; 32],
	pub h_w: [u8; 32],
}

/// Witness of the signing relation, with the message to sign.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SignWitness {
	pub w: [u8; 32],
	pub m: [u8; 32],
}

/// The signing circuit.
pub struct Sign {
	w: Vec<Wire>,
	h_w: Vec<Wire>,
}

impl Relation for Sign {
	type Shape = ();
	type Witness = SignWitness;
	type Statement = SignStatement;

	fn build(_shape: &(), b: &mut CircuitBuilder) -> Self {
		let w = witness_bytes(b, 32);
		let h_w = inout_bytes(b, 32);
		keccak_binding(b, "h_w", &w, 32, &h_w);
		Self { w, h_w }
	}

	fn statement(&self, witness: &SignWitness) -> Result<SignStatement> {
		Ok(SignStatement { m: witness.m, h_w: keccak256(&witness.w) })
	}

	fn assign_witness(&self, witness: &SignWitness, f: &mut WitnessFiller<'_>) -> Result<()> {
		fill_bytes(f, &self.w, &witness.w);
		Ok(())
	}

	fn assign_statement(&self, statement: &SignStatement, f: &mut WitnessFiller<'_>) -> Result<()> {
		fill_bytes(f, &self.h_w, &statement.h_w);
		Ok(())
	}

	fn message(statement: &SignStatement) -> Option<Vec<u8>> {
		Some(statement.m.to_vec())
	}
}

/// Build the signing circuit and run the key setup.
pub fn setup() -> Result<Setup<Sign>> {
	Setup::new(&())
}

/// Prove that the prover knows w with Keccak256(w) = h_w, bound to `m`.
pub fn prove(s: &Setup<Sign>, w: &[u8; 32], m: &[u8; 32]) -> Result<(SignStatement, Proof)> {
	s.prove(&SignWitness { w: *w, m: *m })
}

/// Verify a signing proof.
pub fn verify(s: &Setup<Sign>, statement: &SignStatement, proof: &Proof) -> bool {
	s.verify(statement, proof)
}

/// Cross-proof check: the derivation statement and the signing statement
/// have the same h_w.
pub fn verify_with_derivation_binding(
	s: &Setup<Sign>,
	deriv_h_w: &[u8; 32],
	statement: &SignStatement,
	proof: &Proof,
) -> bool {
	*deriv_h_w == statement.h_w && s.verify(statement, proof)
}
