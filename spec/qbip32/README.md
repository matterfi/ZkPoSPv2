# QBIP-32 specification vectors

Shared by both implementations. `vectors.json` holds the secp256k1 and Ed25519
test vectors of the QBIP-32 specification, revision 17
(https://gist.github.com/justusranvier/0a8cb67be3bc102220ed2c0a7112455b):
24 nodes, 96 values.

* `qbip32_spec.py vectors.json`: an independent implementation written from
  the specification text (pycryptodome KMAC256, Python integers for the
  curves); checks all 96 values.
* `gen_rust_vectors.py vectors.json <out.rs>`: writes the Rust table with the
  values of the specification and the values with the security change of this
  project (SHA256(NW_par || <x>_4) at non-hardened steps).
* `gen_hash768_kat.py`: writes the known-answer tests of HASH768 (KMAC256) for
  both implementations (`risc0/hashes/tests/hash768_kat.rs`,
  `binius64/crates/reference/tests/hash768_kat.rs`), with expected values from
  pycryptodome and the root outputs checked against `vectors.json`;
  `--check` fails if either file is out of date.
* `vectors.json` was produced from the test data of MatterFi's opentxs, which
  is not public.

Requires `pip install pycryptodome`. After changing `vectors.json` or the
scripts, regenerate both tables from this folder and check they are identical:

```
python3 gen_rust_vectors.py vectors.json ../../binius64/crates/reference/src/spec_vectors.rs
python3 gen_rust_vectors.py vectors.json ../../risc0/core/src/qbip32/spec_vectors.rs
cmp ../../binius64/crates/reference/src/spec_vectors.rs ../../risc0/core/src/qbip32/spec_vectors.rs
```
