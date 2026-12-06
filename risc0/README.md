# RISC Zero implementation

One RISC Zero workspace for all ZKPoSP relations: QBIP32 (secp256k1,
Ed25519), BIP32-secp256k1, BIP32-Ed25519 and SLIP-10/Ed25519.

## Layout

```
risc0/
├── hashes/         HASH768 (KMAC256)
├── core/           schemes, statements, relations (same code in guest and host)
│   └── src/
│       ├── scheme.rs      trait Scheme: root, hardened/normal child, keys, witness key
│       ├── qbip32/        QBIP32 + the two curves (only the Curve trait differs)
│       ├── bip32secp.rs   BIP32-secp256k1 with witness key w
│       ├── bip32ed.rs     BIP32-Ed25519 with witness key w
│       ├── slip10.rs      SLIP-10/Ed25519
│       ├── types.rs       inputs and statements (shared by all schemes)
│       ├── relations.rs   hard, pruned, full, qday_hard, qday_pruned, qday_full, sign
│       └── build.rs       input builders, path parser, post-Q-day verifier check
├── methods/        builds the guest package
│   └── guest/      one package; one file in src/bin/ per guest (29 guests)
└── host/           prover/verifier helpers, bench binary, executor tests
```

## Relations

All derivation relations use the hash binding h_w = SHA256(w_leaf), where
w is the witness key: NW for QBIP32 (serialized big-endian), w for BIP32,
the chain code c for SLIP-10.

| relation      | statement                         | schemes          |
|---------------|-----------------------------------|------------------|
| `hard`        | (K_leaf, h_w)                     | all              |
| `pruned`      | (K_leaf, h_w)                     | all but SLIP-10  |
| `full`        | (a, t, K_leaf, h_w)               | all              |
| `qday_hard`   | (NS_leaf, h_w)                    | all              |
| `qday_pruned` | (NS_0..NS_k, K_0..K_{k-1}, h_w)   | all but SLIP-10  |
| `qday_full`   | (a, t, NS_a..NS_{a+t}, K_a..K_{a+t-1}, h_w) | all    |
| `sign`        | (h_msg, h_w), h_w = SHA256(w)     | one guest for all |

For SLIP-10, `full` and `qday_full` have hardened steps only (t = 0).
The signing relation is the one of the paper, ((M, h_w), w) with
h_w = SHA256(w). The guest commits h_msg = SHA256(M) to the journal, so the
receipt binds the message.

`hard`/`pruned` start from the parent of the last hardened node (the
anchor). The parent public keys of the non-hardened steps are computed in
the guest. In the post-Q-day relations they are inputs and go to the
statement; the verifier checks K_j = NS_j·G and NS_leaf·G = K_leaf outside
the proof (this time is included in the verify time).

Roots and acceptance rules (QBIP-32 specification, revision 17):

* QBIP32 seed: 32 bytes or more; a shorter seed is invalid.
* QBIP32 root: secp256k1 needs 0 < NS_0 < n; if not, the seed S is replaced
  by the 96-byte root output N and the root is computed again. Ed25519
  clears bits 0, 1, 2, 253, 255 of NS_0 and sets bit 254 (bit 253 as in the
  test vectors of the specification); every seed is valid.
* QBIP32 child: on secp256k1 a tweak is accepted iff 0 < T_S < n, T_W != 0
  and NS_child != 0; on Ed25519 iff T_S[0..28] != 0, T_W != 0 and, at a
  non-hardened step, NS_child mod l != 0. Otherwise the tweak is replaced by
  HASH768(NC, T) and checked again. The relations of the paper, and so the
  guests, accept only the first attempt: a node that needs a retry
  (probability below 2^-120 per node) has no proof.
* Anchor parent: its scalar must be valid (0 < k < n on secp256k1; for
  QBIP32 on Ed25519, a multiple of 8 and not a multiple of l).
* QBIP32 on Ed25519: NS_child = NS_par + 8·T_S[0..28] is an integer
  addition; a result of 2^256 or more makes the index invalid.
* BIP32-Ed25519: kL_child = kL_par + 8·Z[0:28] is an integer addition (a
  result of 2^256 or more makes the index invalid), and the parent kL must be
  a multiple of 8; kR_child = kR_par + Z[32:64] mod 2^256.
* BIP32-Ed25519 root: if bit 253 of SHA512(seed)[0:32] is set, the seed is
  discarded (`root` returns `None`).
* SLIP-10/Ed25519: kL is the RFC 8032 private key; the signing scalar is
  s = Clamp(SHA512(kL)[0:32]) and K = s·B. The post-Q-day relation
  publishes s.

Witness keys:

* QBIP32 non-hardened step: NW = SHA256(NW_par ‖ ⟨x⟩₄), T_W is not used.
  This is the one change to the QBIP-32 specification, for security: the
  specification uses NW_par + T_W, and T_W is public at a non-hardened step.
  The QBIP32 unit tests check all 24 secp256k1 and Ed25519 vectors of the
  specification with this change (`core/src/qbip32/spec_vectors.rs`).
* BIP32-secp256k1: w0 = SHA256("ZKPoSP-secp256k1 root" ‖ seed),
  hardened w = SHA256("ZKPoSP-secp256k1 hardened" ‖ ser32(k_par) ‖ c_par ‖ ⟨i⟩₄),
  non-hardened w = SHA256(w_par ‖ ⟨i⟩₄); ⟨i⟩₄ big-endian.
* BIP32-Ed25519: w0 = SHA256("ZKPoSP-ed25519 root" ‖ seed),
  hardened w = SHA256("ZKPoSP-ed25519 hardened" ‖ kL ‖ kR ‖ c ‖ ⟨i⟩₄),
  non-hardened w = SHA256(w_par ‖ ⟨i⟩₄); ⟨i⟩₄ little-endian.

## Accelerated crates

The guest package is its own workspace, so the `[patch.crates-io]` of the
root `Cargo.toml` does not reach it. The patches for k256, crypto-bigint and
curve25519-dalek are in `methods/guest/Cargo.toml`, and every guest uses them.

## Tests

* `core` (no zkVM): all 24 secp256k1 and Ed25519 vectors of the QBIP-32
  specification, with the SHA-256 non-hardened witness; the Ed25519 root of
  seed2 clears bit 253; seed lengths; the retry rules of the specification
  and the first-attempt rule of the relations; the tweak checks; an invalid
  parent scalar is rejected; BIP-32 test vector 1; SLIP-10 test vector 1
  (kL, c and K); the witness keys of BIP32; every relation on the BIP44
  prefixes, with modified inputs.
* `host/tests/executor.rs` (RISC Zero executor, no proofs): every guest on
  fixed paths (depth 1 and 3 hardened, BIP44 change/index (0,0) (0,1)
  (1,0) (1,5) (1,7), full BIP44 prefixes), and invalid inputs (other parent,
  other seed, wrong witness key, other message, non-hardened anchor,
  hardened suffix index, wrong or missing post-Q-day public keys, wrong a,
  a non-hardened step in a SLIP-10 full path). The
  guests print the panic messages of the rejected inputs; this is expected.
* `host/tests/dev_mode.rs`: a receipt made with `RISC0_DEV_MODE=1` verifies
  only while dev mode is on; with dev mode off it is rejected.
* `host/tests/prove.rs` (real proofs, ignored by default because they are
  slow): for each scheme, one anchor relation (pruned; hard for SLIP-10) and
  the full path on a BIP44 address, and the signing guest.
  Each receipt verifies against the image ID of its guest, and its journal
  is the statement computed on the host. A receipt does not verify with the
  image ID of another guest.

## Lock files

The risc0 crates are pinned to `risc0-zkvm =3.1.0` and `risc0-build =3.0.7`.
`Cargo.lock` and `methods/guest/Cargo.lock` are committed, so that the host
and the guests (and so the image IDs) are built from the same dependency
versions.

## Commands

Build:

```bash
cargo build --release
```

Tests:

```bash
cargo test --release
```

Real proofs (slow; run them in the background, the log is in the file):

```bash
nohup cargo test --release -p zkposp-host --test prove -- --ignored --test-threads=1 > prove.log 2>&1 & disown
```

Benchmark (default: all schemes, all variants, the BIP44 prefixes):

```bash
cargo run --release --bin bench -- --csv results.csv
```

Options: `--scheme <name|all>`, `--variant <split|qday|full|qday_full|all>`,
`--path <m/...>` (repeatable), `--seed <hex>`, `--segment-po2 <n>`,
`--csv <file>`. For each row the table gives, for the derivation proof (D)
and the signing proof (S): prove time, verify time, size of the serialized
succinct receipt, user cycles, total cycles and segments. The CSV is
written after each row, so a stopped run keeps its rows.

LaTeX tables (one per scheme and variant, and a summary with costs, as in the
benchmark section of the paper):

```bash
cargo run --release --bin tables -- --csv results.csv --out tables.tex
```

Option: `--price-per-second <usd>` (default 9.65e-5). The captions use
`\text`, so the LaTeX document needs `amsmath`.