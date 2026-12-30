# Changelog

## Unreleased

- RISC Zero implementation: `risc0-zkvm` 3.1.0 to 3.2.0 and `risc0-build` 3.0.7 to 3.0.8. RISC Zero 3.2.0 fixes
  soundness bugs of 3.1.0 in the rv32im circuit (range of the paging index) and in the recursion circuit
  (unconstrained write address). Both circuits are used by the succinct receipts of this implementation.
  Provers and verifiers must both be updated. Receipts made with 3.1.0 are rejected by 3.2.0 and must be
  generated again. The relations and the Binius64 implementation are unchanged.

## v2.0.0 (2026-12-06)

First source-available release.

- Binius64 implementation of all ZKPoSP relations for QBIP32 (secp256k1, Ed25519), BIP32-secp256k1,
  BIP32-Ed25519 and SLIP-10/Ed25519: hardened-only, pruned (not for SLIP-10) and full-path derivation
  relations, their post-Q-day variants, and the signing relation; 128-bit query phase (rate 1/8, 20 grinding bits,
  131 queries), with the parameters and the constraint system bound in the transcript.
- RISC Zero implementation of the same relations (`risc0-zkvm` 3.1.0, succinct receipts), with SHA-256
  instead of Keccak-256 for the hash binding and the BIP32 witness-key chain.
- QBIP32 follows the QBIP-32 specification, revision 17, with the SHA-256 witness update at
  non-hardened steps; all 24 specification vectors are checked (`spec/qbip32/`).
- HASH768 is KMAC256 as specified in NIST SP 800-185 for every key length, including keys whose encoding
  fills whole Keccak blocks (for example 131 bytes), which `tiny_keccak::Kmac` gets wrong
  (debris/tiny-keccak#63); known-answer tests in both implementations (`spec/qbip32/gen_hash768_kat.py`).
- BIP32-Ed25519: the child update kL + 8·Z[0:28] is an integer addition that must not overflow, and the
  anchor parent kL must be a multiple of 8, in the circuit and in both native implementations.
- Dependencies: the `Cargo.lock` files are committed; no GPL-licensed crate is part of the build, and the
  unused Binius64 examples crate, which depended on GPL-3.0 crates, is removed from the vendored copy;
  `THIRD-PARTY-NOTICES` lists every third-party crate with its licence, and `LICENSES/` holds the texts.
