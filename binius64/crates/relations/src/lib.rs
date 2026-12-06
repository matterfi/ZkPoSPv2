//! ZKPoSP relations as Binius64 circuits (SPEC.md, Sections 5 and 6).
//!
//! Every relation has the same life cycle:
//! 1. `Setup::new(shape)` builds the circuit and runs the ZK key setup once.
//! 2. `Setup::prove(witness)` generates the witness values and the proof,
//!    and returns the public statement with the proof.
//! 3. `Setup::verify(statement, proof)` checks the proof against the
//!    statement only.

pub mod chain;
pub mod common;
pub mod ed25519;
pub mod secp256k1;
pub mod zkposp;
