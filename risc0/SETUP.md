# Environment Setup & Benchmark Execution

Purpose of this document: everything needed to install on a new machine, build the
project, and reproduce the benchmark of the paper.

---

## 1. What this actually requires (in plain terms)

The binaries to execute are not normal Rust binaries. Building them compiles **two** things:

1. **Guest programs** — the code that runs *inside* the RISC Zero zkVM. These are
   cross-compiled to a RISC-V target by a special Rust compiler build that RISC Zero
   ships itself (not the one from `rustup stable`).
2. **Host program** — the normal native binary (for the architecture of the
   machine) that generates and verifies the zero-knowledge proofs. This is the
   CPU-heavy part.

So the toolchain isn't just "Rust" — it's Rust **plus** RISC Zero's own toolchain
manager (`rzup`) plus the exact `risc0-zkvm` version the project is pinned to.

---

## 2. Exact versions

| Component | Version required | Where it's pinned |
|---|---|---|
| `risc0-zkvm` | **3.2.0** (exact, `=` pin) | `core/Cargo.toml`, `host/Cargo.toml`, `methods/Cargo.toml`, `methods/guest/Cargo.toml` |
| `risc0-build` | **3.0.8** (exact, `=` pin) | `methods/Cargo.toml` |
| Rust edition | 2021 | all `Cargo.toml` |
| `rust-toolchain.toml` channel | `risc0` (a rustup toolchain name registered by `rzup`, not `stable`/`nightly`) | root `rust-toolchain.toml` |
| `k256` | `=0.13.3`, patched from RISC Zero's fork (`k256/v0.13.3-risczero.1`) | `core/Cargo.toml`, `methods/guest/Cargo.toml`; root and guest `[patch.crates-io]` |
| `crypto-bigint` | patched from RISC Zero's fork (`v0.5.5-risczero.0`) | root and guest `[patch.crates-io]` |
| `curve25519-dalek` | `4.x`, patched from RISC Zero's fork (`curve25519-4.1.3-risczero.0`) | `core/Cargo.toml`; root and guest `[patch.crates-io]` |

Because `risc0-zkvm = "=3.2.0"` is an *exact* pin, the RISC Zero toolchain
installed by `rzup` must match it, or the build will fail.

---

## 3. Step-by-step installation

### 3.1 Base OS
Reference platform: Linux (Ubuntu 22.04/24.04) or macOS (Intel or Apple Silicon),
64-bit. RISC Zero does not currently ship a Windows-native prover; Windows users
need WSL2.

### 3.2 Build tools
```bash
# Ubuntu/Debian
sudo apt update && sudo apt install -y build-essential pkg-config git curl

# macOS
xcode-select --install
```
`git` is required: the patched crates of Section 2 are fetched from GitHub.

### 3.3 Rust (via rustup)
```bash
curl --proto '=https' --tlsv1.2 -sSf https://sh.rustup.rs | sh
source "$HOME/.cargo/env"
rustc --version   # any recent stable
```

### 3.4 RISC Zero toolchain (`rzup`)
```bash
curl -L https://risczero.com/install | bash
# reload shell / source rc file as instructed by the installer
rzup --version
```

### 3.5 Install the pinned RISC Zero toolchain and `cargo-risczero`
```bash
rzup install cargo-risczero 3.2.0
rzup install rust
```
Verify:
```bash
cargo risczero --version        # should report 3.2.0
rustup toolchain list            # should list a "risc0" toolchain
```

---

## zkposp

All commands run in the `zkposp` folder.

### Build
```bash
cargo build --release
```
The first build takes a while: it clones the three patched git dependencies and
compiles the guest ELF binaries and the host binaries.

### Tests (fast, no proof generation)
```bash
cargo test --release
```

### Benchmark used for the paper
```bash
cargo run --release --bin bench -- --csv results.csv
```
It covers all schemes, all variants and the BIP44 prefixes. The LaTeX tables of
the paper are generated from the CSV with:
```bash
cargo run --release --bin tables -- --csv results.csv --out tables.tex
```

---

## 4. Hardware expectations

This is CPU-bound zero-knowledge proving, not a lightweight benchmark:
- The benchmark uses `default_prover()` with **no GPU feature enabled**, so
  timings depend entirely on CPU performance.
- Per-proof proving time is on the order of tens of seconds to a few minutes on a
  modern desktop CPU, depending on the project and proof type.
- Recommend **at least 16 GB RAM** and a multi-core CPU; proving is both
  memory- and compute-intensive.