//! Prove/verify driver shared by all relations.
//!
//! Proof system parameters (SPEC.md, D5): Binius64 ZK configuration, SHA-256
//! Merkle hash suite, Reed–Solomon rate 1/8 (`log_inv_rate = 3`) and a FRI
//! query phase of 128 bits under unique-decoding accounting: a proof of work
//! of [`GRINDING_BITS`] bits right before the query indices are sampled, and
//! [`N_TEST_QUERIES`] queries for the remaining 108 bits.
//!
//! Every proof is bound to its parameters: the first value the Fiat–Shamir
//! transcript absorbs is SHA-256(ctx ‖ M), where ctx is the digest of the
//! parameter set and of the constraint system (see [`params_digest`]) and M is
//! the message of the signing relation (empty for the other relations). A
//! verifier with other parameters or another circuit rejects the proof.

mod zk;

use std::time::{Duration, Instant};

use anyhow::{Result, anyhow, ensure};
use binius_frontend::{Circuit, CircuitBuilder, WitnessFiller};
use binius_core::constraint_system::ValueVec;
use binius_hash_prover::ParallelHashSuite;
use binius_prover::{OptimalPackedB128, zk_config::ZKProver};
use binius_utils::{DeserializeBytes, SerializeBytes};
use binius_verifier::zk_config::ZKVerifier;
use digest::Output;
use sha2::{Digest, Sha256};
pub use zk::{StdZKProver, StdZKVerifier, check_proof_zk, create_proof_zk};

/// Log of the inverse rate of the Reed–Solomon code: rate 1/8.
pub const LOG_INV_RATE: usize = 3;

/// Target of the FRI query phase in bits (unique decoding).
pub const SECURITY_BITS: usize = 128;

/// Proof-of-work bits paid right before the FRI query indices are sampled.
pub const GRINDING_BITS: usize = 20;

/// Number of FRI queries of `SECURITY_BITS - GRINDING_BITS` = 108 bits at
/// [`LOG_INV_RATE`]: ceil(108 / -log2((1 + 1/8) / 2)) = 131.
pub const N_TEST_QUERIES: usize = 131;

/// Domain-separation tag of the parameter digest.
const PARAMS_TAG: &[u8] = b"zkposp-binius64/params/v1";

/// The parameter digest ctx = SHA-256(tag ‖ security bits ‖ grinding bits ‖
/// log_inv_rate ‖ number of queries ‖ relation name ‖ constraint system),
/// with the integers as 8-byte little-endian values and the name with its
/// length.
pub fn params_digest(
	security_bits: usize,
	grinding_bits: usize,
	log_inv_rate: usize,
	n_test_queries: usize,
	relation: &str,
	cs: &binius_core::constraint_system::ConstraintSystem,
) -> [u8; 32] {
	let mut cs_bytes = Vec::new();
	cs.serialize(&mut cs_bytes).expect("a constraint system serializes");
	let mut h = Sha256::new();
	h.update(PARAMS_TAG);
	for v in [security_bits, grinding_bits, log_inv_rate, n_test_queries, relation.len()] {
		h.update((v as u64).to_le_bytes());
	}
	h.update(relation.as_bytes());
	h.update((cs_bytes.len() as u64).to_le_bytes());
	h.update(&cs_bytes);
	h.finalize().into()
}

/// Result of [`Setup::timing_with`]: medians and the proof size in bytes.
#[derive(Clone, Copy, Debug)]
pub struct Timing {
	/// Generation of the wire values (not included in `prove`).
	pub witness: Duration,
	pub setup: Duration,
	pub prove: Duration,
	pub verify: Duration,
	pub size: usize,
}

/// A serialized Binius64 proof.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Proof {
	pub bytes: Vec<u8>,
}

impl Proof {
	/// Proof size in bytes.
	pub fn size(&self) -> usize {
		self.bytes.len()
	}
}

/// One relation as a Binius64 circuit of a fixed shape.
pub trait Relation: Sized {
	/// The shape of the circuit (for example the number of steps).
	type Shape: Clone;
	/// The private input of the prover.
	type Witness;
	/// The public statement.
	type Statement: Clone;

	/// Check that the relation is defined for `shape` (for example the seed
	/// length). [`Setup::new`] calls it before [`Relation::build`].
	fn check_shape(_shape: &Self::Shape) -> Result<()> {
		Ok(())
	}

	/// Add the wires and constraints of the relation to `b`.
	fn build(shape: &Self::Shape, b: &mut CircuitBuilder) -> Self;

	/// The statement of `witness`, computed with the native reference.
	/// Fails if `witness` is not valid for the reference.
	fn statement(&self, witness: &Self::Witness) -> Result<Self::Statement>;

	/// Fill the private input wires from `witness`.
	fn assign_witness(&self, witness: &Self::Witness, f: &mut WitnessFiller<'_>) -> Result<()>;

	/// Fill the public wires from `statement`.
	fn assign_statement(&self, statement: &Self::Statement, f: &mut WitnessFiller<'_>) -> Result<()>;

	/// The message bound to the proof through Fiat–Shamir, if any.
	fn message(_statement: &Self::Statement) -> Option<Vec<u8>> {
		None
	}
}

/// A built circuit with its ZK prover and verifier.
pub struct Setup<R: Relation> {
	relation: R,
	circuit: Circuit,
	prover: StdZKProver,
	verifier: StdZKVerifier,
	/// Digest of the parameter set and of the constraint system.
	params: [u8; 32],
	/// Time of circuit build + key setup.
	pub setup_time: Duration,
}

impl<R: Relation> Setup<R> {
	/// Build the circuit for `shape` and run the ZK key setup.
	pub fn new(shape: &R::Shape) -> Result<Self> {
		R::check_shape(shape)?;
		let t0 = Instant::now();
		let mut b = CircuitBuilder::new();
		let relation = R::build(shape, &mut b);
		let circuit = b.build();
		let cs = circuit.constraint_system().clone();
		let verifier =
			StdZKVerifier::setup_with_security(cs.clone(), LOG_INV_RATE, SECURITY_BITS, GRINDING_BITS)?;
		// Floor on the queries and the grinding: the verifier must not run with less.
		ensure!(
			verifier.n_test_queries() >= N_TEST_QUERIES && verifier.grinding_bits() >= GRINDING_BITS,
			"{} queries and {} grinding bits, fewer than {N_TEST_QUERIES} and {GRINDING_BITS}",
			verifier.n_test_queries(),
			verifier.grinding_bits()
		);
		let prover = StdZKProver::setup(&verifier)?;
		let params = params_digest(
			SECURITY_BITS,
			verifier.grinding_bits(),
			LOG_INV_RATE,
			verifier.n_test_queries(),
			std::any::type_name::<R>(),
			&cs,
		);
		Ok(Self { relation, circuit, prover, verifier, params, setup_time: t0.elapsed() })
	}

	/// The value whose hash the transcript absorbs first: ctx ‖ M.
	fn bound_message(&self, statement: &R::Statement) -> Vec<u8> {
		let mut m = self.params.to_vec();
		if let Some(msg) = R::message(statement) {
			m.extend_from_slice(&msg);
		}
		m
	}

	/// The parameter digest of this setup.
	pub fn params_digest(&self) -> [u8; 32] {
		self.params
	}

	/// Number of FRI queries of this setup.
	pub fn n_test_queries(&self) -> usize {
		self.verifier.n_test_queries()
	}

	/// Witness generation + proving (SPEC.md, D4). The statement is computed
	/// with the native reference; the circuit checks it.
	pub fn prove(&self, witness: &R::Witness) -> Result<(R::Statement, Proof)> {
		let statement = self.relation.statement(witness)?;
		let proof = self.prove_unchecked(witness, &statement)?;
		Ok((statement, proof))
	}

	/// Prove `statement` with `witness` without the native check. Used by the
	/// rejection tests: the circuit alone must reject an invalid pair.
	pub fn prove_unchecked(&self, witness: &R::Witness, statement: &R::Statement) -> Result<Proof> {
		let values = self.values(witness, statement)?;
		let message = self.bound_message(statement);
		let bytes = create_proof_zk(&self.prover, &values, Some(&message))?;
		Ok(Proof { bytes })
	}

	/// All wire values of the circuit for `witness` and `statement`.
	fn values(&self, witness: &R::Witness, statement: &R::Statement) -> Result<ValueVec> {
		let mut f = self.circuit.new_witness_filler();
		self.relation.assign_witness(witness, &mut f)?;
		self.relation.assign_statement(statement, &mut f)?;
		self.circuit
			.populate_wire_witness(&mut f)
			.map_err(|e| anyhow!("not a valid witness: {e:?}"))?;
		Ok(f.into_value_vec())
	}

	/// Timing of this relation with the Merkle hash suite `H` and
	/// `grinding_bits` (rate 1/8, 128-bit query phase): median witness
	/// generation, key setup, prove and verify times over `reps` runs, and the
	/// proof size. Used only
	/// to compare parameter choices (tests/perf_hash_and_grinding.rs); the
	/// relations themselves always use the parameters above.
	pub fn timing_with<H>(&self, witness: &R::Witness, grinding_bits: usize, reps: usize) -> Result<Timing>
	where
		H: ParallelHashSuite,
		Output<H::LeafHash>: SerializeBytes + DeserializeBytes,
	{
		let statement = self.relation.statement(witness)?;
		let message = self.bound_message(&statement);
		let cs = self.circuit.constraint_system().clone();
		let (mut wit, mut setup, mut prove, mut verify) = (vec![], vec![], vec![], vec![]);
		let mut size = 0;
		for _ in 0..reps {
			let t = Instant::now();
			let values = self.values(witness, &statement)?;
			wit.push(t.elapsed());
			let t = Instant::now();
			let verifier =
				ZKVerifier::<H>::setup_with_security(cs.clone(), LOG_INV_RATE, SECURITY_BITS, grinding_bits)?;
			let prover = ZKProver::<OptimalPackedB128, H>::setup(&verifier)?;
			setup.push(t.elapsed());
			let t = Instant::now();
			let bytes = create_proof_zk(&prover, &values, Some(&message))?;
			prove.push(t.elapsed());
			size = bytes.len();
			let t = Instant::now();
			check_proof_zk(&verifier, &values, bytes, Some(&message))?;
			verify.push(t.elapsed());
		}
		let median = |mut v: Vec<Duration>| {
			v.sort();
			v[v.len() / 2]
		};
		Ok(Timing { witness: median(wit), setup: median(setup), prove: median(prove), verify: median(verify), size })
	}

	/// Verify `proof` against `statement`.
	pub fn verify(&self, statement: &R::Statement, proof: &Proof) -> bool {
		let mut f = self.circuit.new_witness_filler();
		if self.relation.assign_statement(statement, &mut f).is_err() {
			return false;
		}
		let values = f.into_value_vec();
		let message = self.bound_message(statement);
		check_proof_zk(&self.verifier, &values, proof.bytes.clone(), Some(&message)).is_ok()
	}

	/// The relation circuit (its wires and shape).
	pub fn relation(&self) -> &R {
		&self.relation
	}

	/// Number of AND, IMUL and BMUL constraints of the circuit.
	pub fn n_constraints(&self) -> (usize, usize, usize) {
		let cs = self.circuit.constraint_system();
		(cs.and_constraints.len(), cs.imul_constraints.len(), cs.bmul_constraints.len())
	}

	/// The constraint system of the circuit.
	pub fn constraint_system(&self) -> &binius_core::constraint_system::ConstraintSystem {
		self.circuit.constraint_system()
	}
}

#[cfg(test)]
mod tests {
	use super::*;
	use crate::zkposp::sign;

	#[test]
	fn parameters_are_rate_1_8_131_queries_and_20_grinding_bits() {
		assert_eq!(
			binius_verifier::fri::calculate_n_test_queries(SECURITY_BITS - GRINDING_BITS, LOG_INV_RATE),
			N_TEST_QUERIES
		);
		let s = sign::setup().unwrap();
		assert_eq!(s.n_test_queries(), N_TEST_QUERIES);
		assert_eq!(s.verifier.grinding_bits(), GRINDING_BITS);
		assert_eq!(s.verifier.log_inv_rate(), LOG_INV_RATE);
	}

	#[test]
	fn params_digest_changes_with_every_parameter() {
		let s = sign::setup().unwrap();
		let cs = s.circuit.constraint_system();
		let base = params_digest(128, 20, 3, 131, "r", cs);
		assert_eq!(base, params_digest(128, 20, 3, 131, "r", cs));
		assert_ne!(base, params_digest(96, 20, 3, 131, "r", cs));
		assert_ne!(base, params_digest(128, 16, 3, 131, "r", cs));
		assert_ne!(base, params_digest(128, 20, 1, 131, "r", cs));
		assert_ne!(base, params_digest(128, 20, 3, 130, "r", cs));
		assert_ne!(base, params_digest(128, 20, 3, 131, "s", cs));
		let other = crate::secp256k1::qbip32::qday::hard::setup().unwrap();
		assert_ne!(base, params_digest(128, 20, 3, 131, "r", other.circuit.constraint_system()));
	}

	/// A proof is bound to the parameter digest: the same proof checked
	/// without it, or with the digest of other parameters, is rejected.
	#[test]
	fn proof_is_bound_to_the_parameters() {
		let s = sign::setup().unwrap();
		let (st, proof) = sign::prove(&s, &[7u8; 32], &[9u8; 32]).unwrap();
		assert!(sign::verify(&s, &st, &proof));
		let mut f = s.circuit.new_witness_filler();
		s.relation.assign_statement(&st, &mut f).unwrap();
		let values = f.into_value_vec();
		// Message alone, without the parameter digest.
		let m = <sign::Sign as Relation>::message(&st).unwrap();
		assert!(check_proof_zk(&s.verifier, &values, proof.bytes.clone(), Some(&m)).is_err());
		// Digest of the 96-bit, rate-1/2 parameters.
		let mut other = params_digest(96, 0, 1, 232, std::any::type_name::<sign::Sign>(), s.circuit.constraint_system()).to_vec();
		other.extend_from_slice(&m);
		assert!(check_proof_zk(&s.verifier, &values, proof.bytes.clone(), Some(&other)).is_err());
		// The bound message of this setup is accepted.
		let mut bound = s.params.to_vec();
		bound.extend_from_slice(&m);
		assert!(check_proof_zk(&s.verifier, &values, proof.bytes.clone(), Some(&bound)).is_ok());
	}

	/// Verifiers with other parameters reject a proof made with these ones,
	/// even given the bound message of this setup: 96 bits, rate 1/2 and no
	/// grinding, and the same rate and queries without grinding.
	#[test]
	fn verifier_with_other_parameters_rejects() {
		let s = sign::setup().unwrap();
		let (st, proof) = sign::prove(&s, &[7u8; 32], &[9u8; 32]).unwrap();
		let cs = s.circuit.constraint_system().clone();
		let mut f = s.circuit.new_witness_filler();
		s.relation.assign_statement(&st, &mut f).unwrap();
		let values = f.into_value_vec();
		let mut bound = s.params.to_vec();
		bound.extend_from_slice(&<sign::Sign as Relation>::message(&st).unwrap());
		assert!(check_proof_zk(&s.verifier, &values, proof.bytes.clone(), Some(&bound)).is_ok());
		let old = StdZKVerifier::setup_with_security(cs.clone(), 1, 96, 0).unwrap();
		assert_eq!(old.n_test_queries(), 232);
		assert!(check_proof_zk(&old, &values, proof.bytes.clone(), Some(&bound)).is_err());
		let no_grind = StdZKVerifier::setup_with_security(cs, LOG_INV_RATE, 108, 0).unwrap();
		assert_eq!(no_grind.n_test_queries(), N_TEST_QUERIES);
		assert!(check_proof_zk(&no_grind, &values, proof.bytes, Some(&bound)).is_err());
	}

	/// Changing one byte of the proof (65 spread positions and the last 64
	/// bytes) makes verification fail. The tampered grinding nonce has its own
	/// test in the transcript crate.
	#[test]
	fn changed_proof_bytes_rejected() {
		let s = sign::setup().unwrap();
		let (st, proof) = sign::prove(&s, &[7u8; 32], &[9u8; 32]).unwrap();
		let n = proof.bytes.len();
		for i in (0..n).step_by(n / 64).chain(n - 64..n) {
			let mut bad = proof.clone();
			bad.bytes[i] ^= 1;
			assert!(!sign::verify(&s, &st, &bad), "byte {i} of {n} changed and accepted");
		}
	}
}
