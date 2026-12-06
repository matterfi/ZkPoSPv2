# Binius64 implementation

The ZKPoSP relations on the Binius64 proof system. The specification is
`SPEC.md`.

## Layout

```
binius64-local/        Binius64 at commit 487127b4 (2026-11-20), without the unused
                       crates/examples, and with two changes:
                       ZKVerifier::setup_with_security (explicit query-phase
                       target and grinding bits, serialized with the keys), and
                       FRI grinding before the query indices, with the nonce
                       search on all threads
crates/reference/      native reference of the relations
crates/gadgets/        circuit gadgets (byte words, HASH768, Keccak, HMAC-SHA512, secp256k1, Ed25519)
crates/relations/      the relations; tests/*_test.rs and tests/perf_*.rs
run_all_tests.sh
run_all_performance_tests.sh
```

## Requirements

Rust 1.98.1 (installed by `rustup` from `rust-toolchain.toml`) and internet
access for the first build (crates.io). Git is not needed.

## Commands

All commands run in the folder `binius64`.

Correctness tests:

    nohup ./run_all_tests.sh > /dev/null 2>&1 &

Performance tests:

    nohup ./run_all_performance_tests.sh > /dev/null 2>&1 &

Both scripts write `test-logs/<script>_<timestamp>.log`, then a `.done` file
when they finish. The result is at the end of the log, after `SUMMARY`.
Each perf test also writes `crates/relations/target/perf_<name>.txt`.

## Results

Machine: AMD Ryzen 9 9950X3D, 32 threads, `RUSTFLAGS="-C target-cpu=native"`.
Run of 2026-12-05: all 34 perf targets pass. Parameters (SPEC.md, D5): ZK,
rate 1/8, SHA-256 Merkle hash, 20 grinding bits, 131 queries. Mean of 3 runs.
P = prove (witness generation + proving), V = verify. The one-time setup per
circuit (0.13-1.57 s) is not included.

Derivation proofs at the full BIP44 path, P (s) / V (ms) / proof (MB):

| Scheme | Pruned | Full-path | Post-Q-day pruned | Post-Q-day full-path |
|---|---|---|---|---|
| QBIP32-secp256k1 | 0.231 / 201.7 / 0.421 | 0.231 / 208.9 / 0.421 | 0.123 / 145.5 / 0.291 | 0.124 / 150.9 / 0.295 |
| QBIP32-Ed25519 | 0.288 / 328.3 / 0.396 | 0.302 / 327.0 / 0.421 | 0.124 / 147.0 / 0.285 | 0.125 / 155.1 / 0.289 |
| BIP32-secp256k1 | 0.230 / 208.6 / 0.421 | 0.228 / 207.8 / 0.421 | 0.126 / 150.5 / 0.299 | 0.130 / 154.0 / 0.304 |
| BIP32-Ed25519 | 0.307 / 332.4 / 0.421 | 0.305 / 342.8 / 0.421 | 0.124 / 153.0 / 0.293 | 0.134 / 163.9 / 0.297 |
| SLIP-10-Ed25519 (*) | 0.274 / 307.9 / 0.391 | 0.279 / 306.6 / 0.391 | 0.122 / 146.7 / 0.289 | 0.122 / 150.7 / 0.293 |

Paths: m/44'/0'/0'/0/0; BIP32-Ed25519 m/44'/1815'/0'/0/0; SLIP-10
m/44'/501'/0'/0'/0'. (*) SLIP-10 is hardened-only: its pruned columns are the
hardened-only relation. BIP32-secp256k1 pruned: from the anchor parent
k = 0x01^32, c = 0x02^32.

Signing proof (shared by all schemes): P 0.069-0.075 s, V 78.9-80.2 ms,
275,752 bytes (0.276 MB), 579 AND constraints.