//! Common entry point of the guest programs.

use risc0_zkvm::guest::env;
use serde::{de::DeserializeOwned, Serialize};

/// Read the input, run the relation (it panics on an invalid witness), and
/// commit the statement to the journal.
pub fn run<I: DeserializeOwned, O: Serialize>(relation: fn(&I) -> O) {
    let input: I = env::read();
    let statement = relation(&input);
    env::commit(&statement);
}
