//! Post-Q-day relations of BIP32-secp256k1. The verifier also runs
//! [`super::check_keys`] outside the proof.

pub mod full;
pub mod hard;
pub mod pruned;
