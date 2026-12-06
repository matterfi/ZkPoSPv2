// Copyright 2025 Irreducible Inc.
// Copyright 2026 The Binius Developers
// Modified by MatterFi Inc., 2026: copied from binius-examples (src/lib.rs), without the
// tracing spans, so that this crate does not depend on binius-examples. Licensed under the
// Apache License 2.0 or the MIT License, at your option (LICENSES/Binius64-*.txt), as
// Binius64.

//! ZK prover and verifier types and the prove/verify calls of Binius64.

use anyhow::Result;
use binius_core::constraint_system::ValueVec;
use binius_hash::sha256::Sha256HashSuite;
use binius_hash_prover::ParallelHashSuite;
use binius_prover::{OptimalPackedB128, zk_config::ZKProver};
use binius_utils::{DeserializeBytes, SerializeBytes};
use binius_verifier::{
	config::StdChallenger,
	transcript::{ProverTranscript, VerifierTranscript},
	zk_config::ZKVerifier,
};
use digest::Output;

/// Standard ZK verifier using SHA256 compression
pub type StdZKVerifier = ZKVerifier<Sha256HashSuite>;
/// Standard ZK prover using SHA256 compression
pub type StdZKProver = ZKProver<OptimalPackedB128, Sha256HashSuite>;

/// Run the ZK prover and return the raw proof transcript bytes.
pub fn create_proof_zk<H>(
	prover: &ZKProver<OptimalPackedB128, H>,
	witness: &ValueVec,
	message: Option<&[u8]>,
) -> Result<Vec<u8>>
where
	H: ParallelHashSuite,
	Output<H::LeafHash>: SerializeBytes + DeserializeBytes,
{
	let challenger = StdChallenger::default();
	let mut prover_transcript = ProverTranscript::new(challenger);
	let mut rng = rand::rng();
	match message {
		Some(message) => prover.prove_sig(witness, message, &mut rng, &mut prover_transcript)?,
		None => prover.prove(witness, &mut rng, &mut prover_transcript)?,
	}
	Ok(prover_transcript.finalize())
}

/// Verify a ZK proof given its raw transcript bytes.
pub fn check_proof_zk<H>(
	verifier: &ZKVerifier<H>,
	witness: &ValueVec,
	proof_bytes: Vec<u8>,
	message: Option<&[u8]>,
) -> Result<()>
where
	H: ParallelHashSuite,
	Output<H::LeafHash>: SerializeBytes + DeserializeBytes,
{
	let challenger = StdChallenger::default();
	let mut verifier_transcript = VerifierTranscript::new(challenger, proof_bytes);
	match message {
		Some(message) => verifier.verify_sig(witness.inout(), message, &mut verifier_transcript)?,
		None => verifier.verify(witness.inout(), &mut verifier_transcript)?,
	}
	verifier_transcript.finalize()?;
	Ok(())
}
