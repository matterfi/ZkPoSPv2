//! Post-Q-day relations of QBIP32-Ed25519. The verifier also runs
//! [`super::check_keys`] outside the proof.

pub mod full;
pub mod hard;
pub mod pruned;
