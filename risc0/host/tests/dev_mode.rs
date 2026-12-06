//! A receipt made with RISC0_DEV_MODE=1 is not a proof: it verifies only
//! while dev mode is on. This test runs in its own process (its own test
//! file), because it sets RISC0_DEV_MODE, and with it set every proof of the
//! process would be a fake receipt.
//!
//!   cargo test --release -p zkposp-host --test dev_mode

use zkposp_core::build::{self, parse_path};
use zkposp_core::Qbip32Secp256k1;
use zkposp_host::{guest, prove, Family, Relation};

const SEED: [u8; 32] = [7u8; 32];

#[test]
fn dev_mode_receipt_rejected() {
    let g = guest(Family::Qbip32Secp256k1, Relation::Hard).unwrap();
    let input = build::anchor_input::<Qbip32Secp256k1>(&SEED, &parse_path("m/44'/0'/0'").unwrap());
    std::env::set_var("RISC0_DEV_MODE", "1");
    let (receipt, _) = prove(&g, &input, None);
    assert!(receipt.verify(g.id).is_ok(), "with dev mode on, the fake receipt verifies");
    std::env::remove_var("RISC0_DEV_MODE");
    assert!(receipt.verify(g.id).is_err(), "with dev mode off, the fake receipt must not verify");
}