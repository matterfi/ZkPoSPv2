//! ZKPoSP derivation schemes, statements and relations.
//!
//! Every relation is a pure function `fn(&Input) -> Statement` that panics
//! when the input is not a valid witness. A guest reads the input, calls the
//! function and commits the statement. The host calls the same functions to
//! build the expected statements and to test the relations without the zkVM.
//!
//! Schemes (see `scheme::Scheme`):
//!   * QBIP32 on secp256k1 and on Ed25519   (`Qbip32Secp256k1`, `Qbip32Ed25519`)
//!   * BIP32-secp256k1 with witness key w   (`Bip32Secp256k1`)
//!   * BIP32-Ed25519 with witness key w     (`Bip32Ed25519`)
//!   * SLIP-10/Ed25519, hardened only       (`Slip10Ed25519`)
//!
//! Relations (see `relations`): hard, pruned, full, qday_hard, qday_pruned,
//! and one signing relation `sign` for all schemes.

pub mod bip32ed;
pub mod bip32secp;
pub mod build;
pub mod qbip32;
pub mod relations;
pub mod scheme;
pub mod sha;
pub mod slip10;
pub mod types;

pub use bip32ed::Bip32Ed25519;
pub use bip32secp::Bip32Secp256k1;
pub use scheme::{Scheme, HARDENED};
pub use slip10::Slip10Ed25519;

pub type Qbip32Secp256k1 = qbip32::Qbip32<qbip32::Secp256k1>;
pub type Qbip32Ed25519 = qbip32::Qbip32<qbip32::Ed25519>;
