# Binius64 implementation: specification


## 1. Goal

Implement the ZKPoSP relations on the Binius64 proof system, with correctness
tests and performance tests.

The relations are those of the ZKPoSP paper (https://eprint.iacr.org/2026/1508;
revisions of the paper and releases of this repository are independent). The
executable specification is the native reference in `crates/reference`, with
the design notes of Section 5.3. The QBIP32 derivation follows the QBIP-32
specification (revision 17,
https://gist.github.com/justusranvier/0a8cb67be3bc102220ed2c0a7112455b) with
one change for security (Section 5.2).

## 2. Decisions

| # | Decision |
|---|----------|
| D1 | Standalone project folder `binius64/`, with a copy of Binius64 in `binius64-local/` (Section 3). |
| D2 | 3 runs per measurement. |
| D3 | Fixed inputs for the perf tests (seed bytes, paths, coin types, anchor parents), listed in Section 8.1. |
| D4 | Prove time = witness generation + proving. The one-time setup (circuit build + key setup) is measured and printed on its own line. |
| D5 | Binius64 ZK config, SHA-256 Merkle hash suite, rate 1/8 (`log_inv_rate = 3`), a 20-bit proof of work (grinding) right before the FRI query indices, and 131 FRI queries for the other 108 bits: 128 bits for the query phase under unique decoding. The grinding bits count only against a classical prover (a quantum search halves them). Every proof absorbs first SHA-256(ctx ‖ M), with ctx the digest of the parameters and of the constraint system and M the message of the signing relation (empty otherwise). |
| D6 | Perf tests at every BIP44 depth of each scheme, the full-path relation without hardened steps, and the signing relation (Section 8). |
| D7 | Crate prefix: `zkposp-binius64`. |

## 3. Folder structure

```
binius64/
  Cargo.toml                    workspace: members = crates/*, exclude = binius64-local
  rust-toolchain.toml           channel = "1.98.1" (as Binius64)
  README.md                     build, test and run instructions
  SPEC.md                       this file
  run_all_tests.sh
  run_all_performance_tests.sh
  binius64-local/               Binius64 at commit 487127b4 (2026-11-20), without the
                                unused crates/examples; two changes:
                                ZKVerifier/ZKProver take an explicit security target
                                and grinding bits; FRI grinds before the query
                                indices, nonce search on all threads
                                (each modified file has a "Modified by MatterFi"
                                header; changes marked "zkposp-binius64 addition/change")
  crates/
    reference/                  native specification and test vectors
    gadgets/                    circuit gadgets shared by the relations
    relations/
      src/common/               prove/verify driver
      src/chain.rs              circuit family of the derivation relations (one per scheme)
      src/secp256k1/qbip32/     hard, pruned, full_path, qday/{hard,pruned,full}
      src/secp256k1/bip32/      the same six relations
      src/ed25519/qbip32/       the same six relations
      src/ed25519/bip32/        the same six relations (BIP32-Ed25519, KL17)
      src/ed25519/slip10/       hard, full_path, qday/{hard,full}
      src/zkposp/sign/          signing relation, shared by all schemes
      tests/<relation>_test.rs  correctness and rejection tests
      tests/perf_*.rs           performance tests (Section 8)
  test-logs/                    created by the scripts
```

Crate names: `zkposp-binius64-reference`, `zkposp-binius64-gadgets`,
`zkposp-binius64-relations`.
All Binius64 crates are path dependencies into `binius64-local/crates/`.

## 4. Conventions

- Byte strings inside a circuit are little-endian packed 64-bit words
  ("byte words"), the layout of the Binius64 Keccak gadget.
- secp256k1 scalars are 32-byte big-endian. Ed25519 scalars are 32-byte
  little-endian. Both are converted to `BigUint` limbs inside the circuit.
- Public keys: secp256k1 compressed SEC1 (33 bytes); Ed25519 compressed
  point (32 bytes).
- Index encoding `<x>_4` and `ser32(x)`: 4 bytes big-endian.
- Hardened index: `x >= 2^31`. Every index is range checked in the circuit.

### Hash functions

| Use | Function |
|-----|----------|
| QBIP32 HASH768 | KMAC256(key, data, 768, "") -> T_S ‖ T_W ‖ T_C |
| QBIP32 non-hardened NW update | SHA-256(NW_par ‖ <x>_4) |
| BIP32, BIP32-Ed25519, SLIP-10 derivation | HMAC-SHA512 (and the SHA-512 / SHA-256 of the BIP32-Ed25519 root) |
| BIP32 witness-key chain | Keccak-256, tags "ZKPoSP-secp256k1 root/hardened", "ZKPoSP-ed25519 root/hardened" |
| Hash binding h_w, signing relation | Keccak-256 (0x01 padding, not SHA3-256) |

QBIP32 root: `HASH768(seed, "QBIP-32: <curve>")`. Hardened step data:
`NS ‖ NW ‖ <x>_4` (68 bytes). Non-hardened step data: `K_par ‖ <x>_4`.

## 5. Relations

### 5.1 List

For each scheme: QBIP32-secp256k1, BIP32-secp256k1, QBIP32-Ed25519,
BIP32-Ed25519, SLIP-10-Ed25519.

| Relation | Witness | Statement |
|----------|---------|-----------|
| hard | parent node of the anchor, anchor index | (K_leaf, h_w) |
| pruned | parent node of the anchor, anchor index, k >= 1 non-hardened indices | (K_leaf, h_w) |
| full_path | seed, p hardened indices, t non-hardened indices | (p, t, K_leaf, h_w) |
| qday_hard | as hard | (NS_0, h_w) |
| qday_pruned | as pruned, parent public keys | (NS_0..NS_k, K_0..K_{k-1}, h_w) |
| qday_full | as full_path, parent public keys | (p, t, NS_p..NS_{p+t}, K_p..K_{p+t-1}, h_w) |
| sign (shared) | w | (M, h_w) |

h_w = Keccak256(w_leaf), with w_leaf the witness key of the leaf: NW for
QBIP32, w for BIP32-secp256k1 and BIP32-Ed25519, the chain code for SLIP-10.
SLIP-10 has no non-hardened steps, so it has no pruned and no qday_pruned
relation.

In the code, the six relations of a scheme share one statement type with
the fields p, t, ns, pub_keys, K_leaf and h_w. A field that a relation does not
have is empty, and p = 1 for the hard and pruned relations (the anchor step).
In the post-Q-day relations K_leaf is not bound by the circuit.

In the post-Q-day relations the verifier checks `pub_keys[j] = NS_j·G` and
`K_leaf = NS_last·G` outside the proof (`qday_check_keys`). The `verify`
function of every post-Q-day relation is the complete verifier: these key
checks, then the proof (`chain::verify_qday`). `verify_proof_only` checks the
proof alone and is not a complete verifier. The caller must also check that
K_leaf is the intended key.

Published post-Q-day scalars: NS for QBIP32, k for BIP32-secp256k1, kL for
BIP32-Ed25519, and for SLIP-10 the signing scalar a = clamp(SHA512(kL)[:32])
(SHA-512 and the clamping are in the circuit), not kL.

### 5.2 Invalid values

QBIP32 (QBIP-32 specification, revision 17), in the reference:
- Seed: 32 bytes or more. Setup fails for a shorter seed.
- Root, secp256k1: 0 < NS < n; otherwise S := N (the 96-byte output) and the
  root is computed again. Root, Ed25519: NS is clamped (bits 0, 1, 2, 253, 255
  cleared, bit 254 set); every seed is valid. The specification text does not
  mention bit 253, but its test vectors clear it.
- Tweak, secp256k1: 0 < T_S < n, T_W != 0, NS_child != 0. Tweak, Ed25519:
  T_S[0..28] != 0, T_W != 0, and NS_child mod l != 0 at a non-hardened step.
  A rejected tweak T is replaced by HASH768(NC, T) and checked again.
- Change for security: the non-hardened witness update is
  NW = SHA256(NW_par || <x>_4) (NW_par big-endian on both curves) instead of
  NW_par + T_W, since T_W is public at a non-hardened step. Below a
  non-hardened step, the witnesses differ from the specification vectors, and
  so do the scalars and public keys of the hardened descendants (their tweak
  takes NW as input). On BIP44 paths (no hardened step after a non-hardened
  one) the public keys are those of the specification.
- Test vectors: all 24 secp256k1 and Ed25519 vectors of the specification are
  checked (`reference/src/spec_vectors.rs`, with the values of this change
  computed by an independent Python implementation).

The circuits prove only the first attempt: a retried root or tweak, and an
Ed25519 hardened child with NS mod l = 0, have no proof. Each case has
probability below 2^-120 per node. Other invalid values, rejected by the
circuit:
- BIP32-secp256k1: I_L < n and k_child != 0.
- Other Ed25519 schemes: the conditions checked by the native reference for each
  scheme (`crates/reference`).

Domains, checked by the circuit and the reference:
- QBIP32-secp256k1 anchor parent: 0 < NS < n.
- QBIP32-Ed25519 anchor parent: NS is a multiple of 8 and NS mod l != 0.
- QBIP32-Ed25519 update: NS + 8·T_S[0..28] is an integer addition; a final
  carry makes the witness invalid (no reduction mod 2^256). NW keeps the
  addition mod 2^256.
- BIP32-Ed25519 anchor parent: kL is a multiple of 8.
- BIP32-Ed25519 update: kL + 8·Z[0:28] is an integer addition; a final carry
  makes the witness invalid. kR keeps the addition mod 2^256.
- SLIP-10 seed: 16 to 64 bytes. BIP32 seeds: as in BIP32.

### 5.3 Design notes

1. Retries as in the QBIP-32 specification in the reference; the circuits
   prove only the first attempt (Section 5.2).
2. Signing relation: only `Keccak256(w) = h_w` is proved. The message M is
   bound through the Fiat–Shamir transcript (Binius64 `prove_sig`), as in the
   paper. The circuit does not compute h = Keccak256(w ‖ M); the native reference
   checks it on its input.
3. SLIP-10 public key: the RFC 8032 key of kL (Section 5.4).

### 5.4 SLIP-10 public key

The public key of a SLIP-10 node is the RFC 8032 key of its private key kL:
a = clamp(SHA512(kL)[:32]), K = a·B, as in SLIP-0010 wallets (test vector 1,
m/0H: 8c8a13df...350c).

### 5.5 Fixed-shape circuits

A Binius64 circuit has a fixed shape. One circuit is built for each relation
and each shape (p, t, or k). The perf tests build the circuit for the shape of
their path. Inside a circuit there is no depth multiplexer.

## 6. Relation API

The one-time setup of D4 needs its own call, so each relation has three
functions:

```rust
pub fn setup(<shape>) -> Result<Setup<R>>;   // circuit build + ZK key setup, timed once
pub fn prove(s: &Setup<R>, <inputs of the perf test>) -> Result<(Statement, Proof)>;
pub fn verify(s: &Setup<R>, statement: &Statement, proof: &Proof) -> bool;
```

`Setup` (crate `relations`, module `common`) holds the circuit, the ZK prover
and the ZK verifier. `prove` fills the input wires, generates the witness
values and proves; the statement is computed with the native reference and
checked by the circuit. `verify` fills only the public wires from the
statement and verifies the proof.

The signing relation takes the message M in `prove`, and reads it from the
statement in `verify`. `Proof` holds the serialized Binius64 proof bytes. The
proof size is the length of these bytes.

## 7. Correctness tests (`run_all_tests.sh`)

For each relation:
- the statement computed by the circuit equals the statement of the native
  reference, for the inputs of the perf tests and for the SEED1 test vector
  (root and path m/0H/1/2H/2/1000000000 for QBIP32-secp256k1);
- `verify` accepts an honest proof;
- `verify` rejects a proof against a changed statement (one bit of K_leaf,
  h_w, an NS, p or t) and, for sign, a different message;
- witness generation fails for an invalid witness (wrong index type, rejected
  tweak, wrong parent public key in the post-Q-day relations).

Gadget tests: HASH768 against the reference KMAC256 (`crates/reference/src/hash.rs`),
including keys whose encoding fills whole Keccak blocks; byte-word conversions;
Ed25519 point operations against `curve25519-dalek`.

The script runs `cargo test -p <crate> --release -- --test-threads=1` for each
crate, logs to `test-logs/run_all_tests_<timestamp>.log`, writes a `.done`
marker, and ends with the SUMMARY block.

## 8. Performance tests (`run_all_performance_tests.sh`)

### 8.1 List

The tests behind the result tables (every BIP44 depth,
and the full-path relation with p = 0) and the signing proof.

| Scheme (seed) | Files | Cases |
|---|---|---|
| QBIP32-secp (first 32 bytes of SEED1) | perf_deriv_hardened_fixed_base, perf_deriv_qday_hardened | m/44', m/44'/0', m/44'/0'/0' |
| | perf_deriv_pruned_fixed_base, perf_deriv_qday_pruned | m/44'/0'/0'/0, m/44'/0'/0'/0/0 |
| | perf_deriv_full_path_scaling, perf_deriv_qday_full_path | depths 1-5 of m/44'/0'/0'/0/0 |
| | perf_deriv_full_path | m/0/0 (p = 0) |
| QBIP32-Ed (0x01^32 (*)) | perf_deriv_ed25519_hardened, perf_deriv_ed25519_qday_hardened | m/44', m/44'/0', m/44'/0'/0' |
| | perf_deriv_ed25519_pruned_fixed_base, perf_deriv_ed25519_qday_pruned | depths 4, 5 |
| | perf_deriv_ed25519_full_path_scaling, perf_deriv_ed25519_qday_full_path | depths 1-5 |
| BIP32-secp (64-byte SEED1) | perf_deriv_bip32_hardened, perf_deriv_bip32_qday_hardened | m/44', m/44'/0', m/44'/0'/0' |
| | perf_deriv_bip32_pruned, perf_deriv_bip32_qday_pruned | m/.../0'/0, m/.../0'/0/0 from the anchor parent k = 0x01^32, c = 0x02^32 |
| | perf_deriv_bip32_full_path, perf_deriv_bip32_qday_full_path | depths 1-5 |
| | perf_deriv_bip32_full_path_nonhardened | m/0 ... m/0/0/0/0/0 (p = 0) |
| BIP32-Ed (first [b; 32] with a valid root) | perf_deriv_bip32_ed25519_hardened, perf_deriv_bip32_ed25519_qday_hardened | m/44', m/44'/1815', m/44'/1815'/0' |
| | perf_deriv_bip32_ed25519_pruned, perf_deriv_bip32_ed25519_qday_pruned | depths 4, 5 of m/44'/1815'/0'/0/0 |
| | perf_deriv_bip32_ed25519_full_path, perf_deriv_bip32_ed25519_qday_full_path | depths 1-5 |
| | perf_deriv_bip32_ed25519_full_path_nonhardened | m/0 ... m/0/0/0/0/0 (p = 0) |
| SLIP-10 (64-byte SEED1) | perf_deriv_slip10_hardened, perf_deriv_slip10_qday_hardened, perf_deriv_slip10_full_path, perf_deriv_slip10_qday_full_path | depths 1-5 of m/44'/501'/0'/0'/0' |
| all | perf_zkposp_sign | leaf witness key of each scheme |
| sign, QBIP32 full path (both curves) | perf_hash_and_grinding | parameter comparison only: SHA-256 or Blake3 Merkle hashing, 16 or 20 grinding bits, witness generation time (not in the paper tables) |
| several | perf_constraint_counts | AND, IMUL, BMUL constraints, private words and constants of each relation |

(*) 0x01^32 instead of the first 32 bytes of SEED1 (chosen when Ed25519 roots
with bit 253 set were rejected; kept so that the measurements stay
comparable). The anchor relations start from the anchor parent, so their cost
does not depend on the seed.

A hardened prefix uses the hardened-only relation, a deeper path the
pruned relation; the parent of the anchor is derived natively.

### 8.2 What is measured

- setup: circuit build + ZK prover and verifier setup, once per circuit;
- prove: witness generation + proving (D4), 3 runs;
- verify: classical relations, proof verification; post-Q-day relations,
  the complete verification (key checks outside the proof, then the proof);
  3 runs;
- size: length of the serialized proof in bytes.

### 8.3 Output

Each run prints:

```
depth=5 run=1/3 path=m/44'/0'/0'/0/0 prove=0.123s verify=45.678ms size=593812B
```

Then one setup line and the table:

```
setup=1.234s (circuit build + key setup, once)
=== R_deriv^pruned BIP44 valid endpoints: averages over 3 runs ===
Depth Path                    Prove (s)  Verify (ms)  Proof (bytes) Proof (MB)
```

Each test writes its report to `crates/relations/target/perf_<name>.txt`. The script runs the
`perf_*.rs` targets one by one with `--release -- --nocapture
--test-threads=1`, logs to `test-logs/run_all_performance_tests_<timestamp>.log`,
writes a `.done` marker, and ends with the SUMMARY block. The build uses `RUSTFLAGS="-C target-cpu=native"`.

