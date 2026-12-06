# ZkPoSPv2

Hierarchical deterministic wallets derive all the keys of a wallet from a single seed, and the elliptic-curve signatures that authorize their transactions can be forged by an adversary able to compute discrete logarithms, which a large quantum computer would do with Shor's algorithm. ZKPoSP (Zero-Knowledge Proof of Seed Provenance) keeps the existing wallet public keys and addresses and replaces the classical signature with two zero-knowledge proofs: a derivation proof, made once per key, which shows that the public key was derived from a secret seed along a derivation path and binds it to a secret witness key, and a signing proof, made for every message, which shows knowledge of that witness key, so that the cost of signing does not depend on the depth of the derivation.

This repository contains two implementations of ZKPoSP for QBIP32 (over secp256k1 and Ed25519), BIP32-secp256k1, BIP32-Ed25519 and SLIP-10/Ed25519, with hardened-only, pruned and full-path derivation relations (SLIP-10, which has hardened derivation only, has no pruned relation), their post-Q-day variants, and the signing relation.

## Paper

ZKPoSP is described in the paper *ZKPoSP: Post-Quantum Zero-Knowledge Proofs for Hierarchical Deterministic Wallets*, https://eprint.iacr.org/2026/1508. Revisions of the paper and releases of this repository are independent, so details such as parameters, measurements or the revision of the QBIP-32 specification that is followed may differ between them; for the code, this repository is authoritative, in particular `binius64/SPEC.md` and `risc0/README.md`.

## Contents

| Folder | Content |
|---|---|
| `binius64/` | Main implementation: all relations as circuits on the Binius64 zk-SNARK, a native reference implementation, correctness tests and performance tests. Includes a copy of Binius64, without its unused examples crate and with two changes (`binius64/README.md`, `THIRD-PARTY-NOTICES`). |
| `risc0/` | Alternative implementation: one RISC Zero zkVM guest for each scheme and relation, host tests and a benchmark program. It uses SHA-256 where Binius64 uses Keccak-256 (hash binding of the witness key, BIP32 witness-key chain). |
| `spec/qbip32/` | Test vectors of the QBIP-32 specification (revision 17), shared by both implementations, with an independent Python implementation that checks them. |

## Building and testing

The two implementations are independent Cargo workspaces with different toolchains, and `rust-toolchain.toml` is read from the working directory, so every command runs inside `binius64/` or `risc0/`, not from the root of the repository.

- **Binius64**: Rust 1.98.1, installed by `rustup` from `binius64/rust-toolchain.toml`. `./run_all_tests.sh` runs the correctness tests and `./run_all_performance_tests.sh` the performance tests; see `binius64/README.md`.
- **RISC Zero**: the RISC Zero toolchain (`rzup`) for `risc0-zkvm` 3.1.0; `cargo build --release` and `cargo test --release`, with the real proofs and the benchmark program described in `risc0/README.md` and the installation in `risc0/SETUP.md`.

## Results

Binius64, on an AMD Ryzen 9 9950X3D with 32 threads, mean of 3 runs, for a full BIP44 path (detailed tables in `binius64/README.md`):

| Proof | Prove | Verify | Size |
|---|---|---|---|
| Derivation, pruned or full-path | 0.23 to 0.31 s | 0.20 to 0.34 s | 0.39 to 0.42 MB |
| Derivation, post-Q-day | 0.12 to 0.13 s | 0.15 to 0.16 s | 0.29 to 0.30 MB |
| Signing (all schemes) | 0.07 s | 79 to 80 ms | 0.28 MB |

The query phase targets 128 bits (rate 1/8, 20 grinding bits before 131 FRI queries; `binius64/SPEC.md`, D5). The RISC Zero implementation produces smaller succinct receipts with faster verification, at a much higher proving time; its benchmark program (`risc0/README.md`) writes the measurements.

## Security notes

This is experimental research software that has not been independently audited; its security rests on the assumptions stated in the paper. The RISC Zero implementation produces succinct receipts, and while RISC Zero targets zero-knowledge for its zkVM, it has not published a proof that the system is zero-knowledge (https://dev.risczero.com/api/security-model, advisory GHSA-5xgj-pmjj-gw49), so zero-knowledge is not claimed for that implementation. Vulnerabilities should be reported privately as described in `SECURITY.md`.

## Citing

`CITATION.cff` gives the citation of the paper, and GitHub shows it under "Cite this repository".

## License

This repository is source-available. It is not open-source software. It is licensed by MatterFi Inc. under the MatterFi Source-Available Personal Use License, Version 1.0 (see LICENSE). If the summary below differs from LICENSE, LICENSE controls.

| Activity | Under the License |
|---|---|
| Read and review the code | Permitted |
| Reproduce results, benchmark, test security and publish findings, including by organizations | Permitted (Review Use) |
| Study, test, and generate or verify proofs with your own keys and wallets | Permitted (Personal Use) |
| Use the code to develop or improve a product, service or technology | Requires separate MatterFi authorization |
| Run proofs or verification for anyone else, or as a service | Requires separate MatterFi authorization |
| Integrate into your own private wallet software, for your own assets | Permitted (Personal Use) |
| Integrate into a wallet or other product made available to others, or into an exchange, custodian, node, protocol, network or DAO | Requires separate MatterFi authorization |
| Publish or distribute the code or a modified version (other than platform copies and research excerpts as LICENSE permits) | Requires separate MatterFi authorization |
| Use the code to train or develop AI or machine learning models | Requires separate MatterFi authorization |

### Experimental software

This is unaudited research software. Its security rests on assumptions described in the accompanying paper that are not fully established. Existing blockchains generally do not verify these proofs, and this code does not by itself make any digital asset quantum-safe. The zero-knowledge property of the RISC Zero implementation has not been confirmed. Do not rely on experimental software to safeguard digital assets. You use it at your own risk.

### Commercial and verification licensing

Commercial use, deployment for others and verification licensing are available from MatterFi Inc. Contact jakub@matterfi.com. See COMMERCIAL.md.

### Patents

The technology in this repository is patent pending. See PATENTS.md.
