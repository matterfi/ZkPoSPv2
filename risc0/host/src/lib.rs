//! Prover, verifier and benchmark helpers for all ZKPoSP relations.

use std::time::Instant;

use methods::*;
use risc0_zkvm::{default_executor, default_prover, ExecutorEnv, ProverOpts, Receipt};
use serde::Serialize;
use zkposp_core::build::{self, hash_msg};
use zkposp_core::sha::sha256;
use zkposp_core::types::{DerivStatement, FullStatement, QdayFullStatement, QdayStatement, SignStatement};
use zkposp_core::{relations, Scheme, HARDENED};
use zkposp_core::{Bip32Ed25519, Bip32Secp256k1, Qbip32Ed25519, Qbip32Secp256k1, Slip10Ed25519};

// ---------------------------------------------------------------------------
// Schemes, variants, relations, guests
// ---------------------------------------------------------------------------

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Family {
    Qbip32Secp256k1,
    Qbip32Ed25519,
    Bip32Secp256k1,
    Bip32Ed25519,
    Slip10Ed25519,
}

impl Family {
    pub const ALL: [Family; 5] = [
        Family::Qbip32Secp256k1,
        Family::Qbip32Ed25519,
        Family::Bip32Secp256k1,
        Family::Bip32Ed25519,
        Family::Slip10Ed25519,
    ];

    pub fn name(self) -> &'static str {
        match self {
            Family::Qbip32Secp256k1 => "qbip32-secp256k1",
            Family::Qbip32Ed25519 => "qbip32-ed25519",
            Family::Bip32Secp256k1 => "bip32-secp256k1",
            Family::Bip32Ed25519 => "bip32-ed25519",
            Family::Slip10Ed25519 => "slip10-ed25519",
        }
    }

    pub fn from_name(s: &str) -> Option<Family> {
        Family::ALL.into_iter().find(|f| f.name() == s)
    }

    /// Default benchmark paths: the BIP44 prefixes (all hardened for SLIP-10).
    pub fn default_paths(self) -> Vec<Vec<u32>> {
        let paths: [&str; 5] = match self {
            Family::Slip10Ed25519 => ["m/44'", "m/44'/0'", "m/44'/0'/0'", "m/44'/0'/0'/0'", "m/44'/0'/0'/0'/0'"],
            _ => ["m/44'", "m/44'/0'", "m/44'/0'/0'", "m/44'/0'/0'/0", "m/44'/0'/0'/0/0"],
        };
        paths.iter().map(|p| build::parse_path(p).unwrap()).collect()
    }
}

/// Split: hard or pruned (by the shape of the path). Qday: qday_hard or
/// qday_pruned. Full: full path from the seed. QdayFull: post-Q-day full path.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Variant {
    Split,
    Qday,
    Full,
    QdayFull,
}

impl Variant {
    pub const ALL: [Variant; 4] = [Variant::Split, Variant::Qday, Variant::Full, Variant::QdayFull];

    pub fn name(self) -> &'static str {
        match self {
            Variant::Split => "split",
            Variant::Qday => "qday",
            Variant::Full => "full",
            Variant::QdayFull => "qday_full",
        }
    }

    pub fn from_name(s: &str) -> Option<Variant> {
        Variant::ALL.into_iter().find(|v| v.name() == s)
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Relation {
    Hard,
    Pruned,
    Full,
    QdayHard,
    QdayPruned,
    QdayFull,
}

impl Relation {
    pub fn name(self) -> &'static str {
        match self {
            Relation::Hard => "hard",
            Relation::Pruned => "pruned",
            Relation::Full => "full",
            Relation::QdayHard => "qday_hard",
            Relation::QdayPruned => "qday_pruned",
            Relation::QdayFull => "qday_full",
        }
    }

    /// Relation of a variant for a path.
    pub fn for_path(v: Variant, path: &[u32]) -> Relation {
        let suffix = path.last().is_some_and(|&i| i < HARDENED);
        match (v, suffix) {
            (Variant::Split, false) => Relation::Hard,
            (Variant::Split, true) => Relation::Pruned,
            (Variant::Qday, false) => Relation::QdayHard,
            (Variant::Qday, true) => Relation::QdayPruned,
            (Variant::Full, _) => Relation::Full,
            (Variant::QdayFull, _) => Relation::QdayFull,
        }
    }
}

pub struct Guest {
    pub name: &'static str,
    pub elf: &'static [u8],
    pub id: [u32; 8],
}

macro_rules! g {
    ($name:literal, $elf:ident, $id:ident) => {
        Some(Guest { name: $name, elf: $elf, id: $id })
    };
}

/// Guest program of a derivation relation; `None` if the scheme does not have it.
pub fn guest(f: Family, r: Relation) -> Option<Guest> {
    use Family::*;
    use Relation::*;
    match (f, r) {
        (Qbip32Secp256k1, Hard) => g!("qbip32_secp256k1_hard", QBIP32_SECP256K1_HARD_ELF, QBIP32_SECP256K1_HARD_ID),
        (Qbip32Secp256k1, Pruned) => g!("qbip32_secp256k1_pruned", QBIP32_SECP256K1_PRUNED_ELF, QBIP32_SECP256K1_PRUNED_ID),
        (Qbip32Secp256k1, Full) => g!("qbip32_secp256k1_full", QBIP32_SECP256K1_FULL_ELF, QBIP32_SECP256K1_FULL_ID),
        (Qbip32Secp256k1, QdayHard) => g!("qbip32_secp256k1_qday_hard", QBIP32_SECP256K1_QDAY_HARD_ELF, QBIP32_SECP256K1_QDAY_HARD_ID),
        (Qbip32Secp256k1, QdayPruned) => g!("qbip32_secp256k1_qday_pruned", QBIP32_SECP256K1_QDAY_PRUNED_ELF, QBIP32_SECP256K1_QDAY_PRUNED_ID),
        (Qbip32Ed25519, Hard) => g!("qbip32_ed25519_hard", QBIP32_ED25519_HARD_ELF, QBIP32_ED25519_HARD_ID),
        (Qbip32Ed25519, Pruned) => g!("qbip32_ed25519_pruned", QBIP32_ED25519_PRUNED_ELF, QBIP32_ED25519_PRUNED_ID),
        (Qbip32Ed25519, Full) => g!("qbip32_ed25519_full", QBIP32_ED25519_FULL_ELF, QBIP32_ED25519_FULL_ID),
        (Qbip32Ed25519, QdayHard) => g!("qbip32_ed25519_qday_hard", QBIP32_ED25519_QDAY_HARD_ELF, QBIP32_ED25519_QDAY_HARD_ID),
        (Qbip32Ed25519, QdayPruned) => g!("qbip32_ed25519_qday_pruned", QBIP32_ED25519_QDAY_PRUNED_ELF, QBIP32_ED25519_QDAY_PRUNED_ID),
        (Bip32Secp256k1, Hard) => g!("bip32_secp256k1_hard", BIP32_SECP256K1_HARD_ELF, BIP32_SECP256K1_HARD_ID),
        (Bip32Secp256k1, Pruned) => g!("bip32_secp256k1_pruned", BIP32_SECP256K1_PRUNED_ELF, BIP32_SECP256K1_PRUNED_ID),
        (Bip32Secp256k1, Full) => g!("bip32_secp256k1_full", BIP32_SECP256K1_FULL_ELF, BIP32_SECP256K1_FULL_ID),
        (Bip32Secp256k1, QdayHard) => g!("bip32_secp256k1_qday_hard", BIP32_SECP256K1_QDAY_HARD_ELF, BIP32_SECP256K1_QDAY_HARD_ID),
        (Bip32Secp256k1, QdayPruned) => g!("bip32_secp256k1_qday_pruned", BIP32_SECP256K1_QDAY_PRUNED_ELF, BIP32_SECP256K1_QDAY_PRUNED_ID),
        (Bip32Ed25519, Hard) => g!("bip32_ed25519_hard", BIP32_ED25519_HARD_ELF, BIP32_ED25519_HARD_ID),
        (Bip32Ed25519, Pruned) => g!("bip32_ed25519_pruned", BIP32_ED25519_PRUNED_ELF, BIP32_ED25519_PRUNED_ID),
        (Bip32Ed25519, Full) => g!("bip32_ed25519_full", BIP32_ED25519_FULL_ELF, BIP32_ED25519_FULL_ID),
        (Bip32Ed25519, QdayHard) => g!("bip32_ed25519_qday_hard", BIP32_ED25519_QDAY_HARD_ELF, BIP32_ED25519_QDAY_HARD_ID),
        (Bip32Ed25519, QdayPruned) => g!("bip32_ed25519_qday_pruned", BIP32_ED25519_QDAY_PRUNED_ELF, BIP32_ED25519_QDAY_PRUNED_ID),
        (Slip10Ed25519, Hard) => g!("slip10_ed25519_hard", SLIP10_ED25519_HARD_ELF, SLIP10_ED25519_HARD_ID),
        (Slip10Ed25519, Full) => g!("slip10_ed25519_full", SLIP10_ED25519_FULL_ELF, SLIP10_ED25519_FULL_ID),
        (Slip10Ed25519, QdayHard) => g!("slip10_ed25519_qday_hard", SLIP10_ED25519_QDAY_HARD_ELF, SLIP10_ED25519_QDAY_HARD_ID),
        (Slip10Ed25519, QdayFull) => g!("slip10_ed25519_qday_full", SLIP10_ED25519_QDAY_FULL_ELF, SLIP10_ED25519_QDAY_FULL_ID),
        (Slip10Ed25519, Pruned | QdayPruned) => None,
        (Qbip32Secp256k1, QdayFull) => g!("qbip32_secp256k1_qday_full", QBIP32_SECP256K1_QDAY_FULL_ELF, QBIP32_SECP256K1_QDAY_FULL_ID),
        (Qbip32Ed25519, QdayFull) => g!("qbip32_ed25519_qday_full", QBIP32_ED25519_QDAY_FULL_ELF, QBIP32_ED25519_QDAY_FULL_ID),
        (Bip32Secp256k1, QdayFull) => g!("bip32_secp256k1_qday_full", BIP32_SECP256K1_QDAY_FULL_ELF, BIP32_SECP256K1_QDAY_FULL_ID),
        (Bip32Ed25519, QdayFull) => g!("bip32_ed25519_qday_full", BIP32_ED25519_QDAY_FULL_ELF, BIP32_ED25519_QDAY_FULL_ID),
    }
}

/// The signing guest, the same for all schemes.
pub fn sign_guest() -> Guest {
    Guest { name: "sign", elf: SIGN_ELF, id: SIGN_ID }
}

// ---------------------------------------------------------------------------
// Proving and executing
// ---------------------------------------------------------------------------

/// Cost of one proof.
#[derive(Clone, Debug)]
pub struct Measure {
    pub prove_s: f64,
    pub verify_ms: f64,
    /// Size of the bincode-serialized succinct receipt.
    pub size_bytes: usize,
    pub user_cycles: u64,
    pub total_cycles: u64,
    pub segments: usize,
}

fn env<I: Serialize>(input: &I, segment_po2: Option<u32>) -> ExecutorEnv<'static> {
    let mut b = ExecutorEnv::builder();
    b.write(input).expect("cannot write the input");
    if let Some(po2) = segment_po2 {
        b.segment_limit_po2(po2);
    }
    b.build().expect("cannot build the executor environment")
}

/// Succinct proof of `guest` on `input`. Returns the receipt and the measure
/// without the verification time.
pub fn prove<I: Serialize>(guest: &Guest, input: &I, segment_po2: Option<u32>) -> (Receipt, Measure) {
    let env = env(input, segment_po2);
    let t = Instant::now();
    let info = default_prover()
        .prove_with_opts(env, guest.elf, &ProverOpts::succinct())
        .unwrap_or_else(|e| panic!("{}: proving failed: {e}", guest.name));
    let prove_s = t.elapsed().as_secs_f64();
    let size_bytes = bincode::serialize(&info.receipt).expect("cannot serialize the receipt").len();
    let m = Measure {
        prove_s,
        verify_ms: 0.0,
        size_bytes,
        user_cycles: info.stats.user_cycles,
        total_cycles: info.stats.total_cycles,
        segments: info.stats.segments as usize,
    };
    (info.receipt, m)
}

/// Run `guest` on `input` in the executor (no proof). Returns the journal,
/// or the error if the guest panics.
pub fn execute<I: Serialize>(guest: &Guest, input: &I) -> Result<Vec<u8>, String> {
    let env = env(input, None);
    default_executor()
        .execute(env, guest.elf)
        .map(|s| s.journal.bytes)
        .map_err(|e| e.to_string())
}

// ---------------------------------------------------------------------------
// One benchmark row: derivation proof + signing proof for one path
// ---------------------------------------------------------------------------

pub struct Row {
    pub family: Family,
    pub variant: Variant,
    pub relation: Relation,
    pub path: String,
    pub deriv: Measure,
    pub sign: Measure,
}

/// Prove, then verify as the verifier does, timing the verification. The
/// verifier knows the address K_leaf and the message.
fn bench_row<S: Scheme>(
    family: Family,
    variant: Variant,
    path: &[u32],
    seed: &[u8],
    msg: &[u8],
    segment_po2: Option<u32>,
) -> Row {
    let relation = Relation::for_path(variant, path);
    let guest = guest(family, relation)
        .unwrap_or_else(|| panic!("{} has no {} relation", family.name(), relation.name()));
    let leaf = build::derive_nodes::<S>(seed, path).pop().unwrap();
    let address = S::public_key(&leaf).expect("invalid leaf key");
    let w = S::witness_key(&leaf);

    // Derivation proof. `expected` is the statement computed on the host.
    let (h_w, deriv) = match relation {
        Relation::Hard | Relation::Pruned => {
            let input = build::anchor_input::<S>(seed, path);
            let expected = if relation == Relation::Hard {
                relations::hard::<S>(&input)
            } else {
                relations::pruned::<S>(&input)
            };
            let (receipt, mut m) = prove(&guest, &input, segment_po2);
            let t = Instant::now();
            receipt.verify(guest.id).expect("derivation proof does not verify");
            let st: DerivStatement = receipt.journal.decode().expect("bad journal");
            assert_eq!(st.k_leaf, address, "K_leaf is not the address");
            m.verify_ms = t.elapsed().as_secs_f64() * 1e3;
            assert_eq!(st, expected);
            (st.h_w, m)
        }
        Relation::QdayHard | Relation::QdayPruned => {
            let input = build::qday_input::<S>(seed, path);
            let expected = if relation == Relation::QdayHard {
                relations::qday_hard::<S>(&input)
            } else {
                relations::qday_pruned::<S>(&input)
            };
            let (receipt, mut m) = prove(&guest, &input, segment_po2);
            let t = Instant::now();
            receipt.verify(guest.id).expect("derivation proof does not verify");
            let st: QdayStatement = receipt.journal.decode().expect("bad journal");
            // classical checks K_j = NS_j·G and K_leaf = NS_leaf·G
            assert!(build::check_qday::<S>(&st, &address), "post-Q-day key check failed");
            m.verify_ms = t.elapsed().as_secs_f64() * 1e3;
            assert_eq!(st, expected);
            (st.h_w, m)
        }
        Relation::Full => {
            let input = build::full_input(seed, path);
            let expected = relations::full::<S>(&input);
            let (receipt, mut m) = prove(&guest, &input, segment_po2);
            let t = Instant::now();
            receipt.verify(guest.id).expect("derivation proof does not verify");
            let st: FullStatement = receipt.journal.decode().expect("bad journal");
            assert_eq!(st.k_leaf, address, "K_leaf is not the address");
            m.verify_ms = t.elapsed().as_secs_f64() * 1e3;
            assert_eq!(st, expected);
            (st.h_w, m)
        }
        Relation::QdayFull => {
            let input = build::qday_full_input::<S>(seed, path);
            let expected = relations::qday_full::<S>(&input);
            let (receipt, mut m) = prove(&guest, &input, segment_po2);
            let t = Instant::now();
            receipt.verify(guest.id).expect("derivation proof does not verify");
            let st: QdayFullStatement = receipt.journal.decode().expect("bad journal");
            // classical checks K_j = NS_j·G and K_leaf = NS_leaf·G
            assert!(build::check_qday_full::<S>(&st, &address), "post-Q-day key check failed");
            m.verify_ms = t.elapsed().as_secs_f64() * 1e3;
            assert_eq!(st, expected);
            (st.h_w, m)
        }
    };
    assert_eq!(h_w, sha256(&w));

    // Signing proof.
    let sign = sign_guest();
    let input = build::sign_input(&w, msg);
    let (receipt, mut sm) = prove(&sign, &input, segment_po2);
    let t = Instant::now();
    receipt.verify(sign.id).expect("signing proof does not verify");
    let st: SignStatement = receipt.journal.decode().expect("bad journal");
    assert_eq!(st.h_msg, hash_msg(msg), "h_msg is not SHA256(msg)");
    assert_eq!(st.h_w, h_w, "the two proofs have different h_w");
    sm.verify_ms = t.elapsed().as_secs_f64() * 1e3;

    Row {
        family,
        variant,
        relation,
        path: build::format_path(path),
        deriv,
        sign: sm,
    }
}

/// One benchmark row for any scheme.
pub fn run_row(
    family: Family,
    variant: Variant,
    path: &[u32],
    seed: &[u8],
    msg: &[u8],
    segment_po2: Option<u32>,
) -> Row {
    match family {
        Family::Qbip32Secp256k1 => bench_row::<Qbip32Secp256k1>(family, variant, path, seed, msg, segment_po2),
        Family::Qbip32Ed25519 => bench_row::<Qbip32Ed25519>(family, variant, path, seed, msg, segment_po2),
        Family::Bip32Secp256k1 => bench_row::<Bip32Secp256k1>(family, variant, path, seed, msg, segment_po2),
        Family::Bip32Ed25519 => bench_row::<Bip32Ed25519>(family, variant, path, seed, msg, segment_po2),
        Family::Slip10Ed25519 => bench_row::<Slip10Ed25519>(family, variant, path, seed, msg, segment_po2),
    }
}
