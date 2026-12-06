//! Benchmark of all ZKPoSP relations: prove time, verify time, proof size
//! and cycles of the derivation proof and of the signing proof.
//!
//! Usage:
//!   bench [--scheme <name|all>]... [--variant <split|qday|full|qday_full|all>]...
//!         [--path <m/...>]... [--seed <hex>] [--segment-po2 <n>] [--csv <file>]
//!
//! Schemes:  qbip32-secp256k1 qbip32-ed25519 bip32-secp256k1 bip32-ed25519 slip10-ed25519
//! Variants: split (hard or pruned), qday (qday_hard or qday_pruned), full,
//!           qday_full (post-Q-day full path)
//! Default paths: the BIP44 prefixes m/44' ... m/44'/0'/0'/0/0
//!                (m/44' ... m/44'/0'/0'/0'/0' for slip10-ed25519).
//! slip10-ed25519 has no non-hardened step: its full and qday_full proofs
//! have hardened steps only.

use std::fs::File;
use std::io::Write;

use zkposp_core::build::parse_path;
use zkposp_core::HARDENED;
use zkposp_host::{run_row, Family, Row, Variant};

const DEFAULT_SEED: &str = "a1b2c3d4e5f60708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f20";
const MESSAGE: &[u8] = b"zkposp test message";

struct Args {
    families: Vec<Family>,
    variants: Vec<Variant>,
    paths: Vec<Vec<u32>>,
    seed: Vec<u8>,
    segment_po2: Option<u32>,
    csv: Option<String>,
}

fn usage() -> ! {
    eprintln!(
        "usage: bench [--scheme <name|all>]... [--variant <split|qday|full|qday_full|all>]... \
         [--path <m/...>]... [--seed <hex>] [--segment-po2 <n>] [--csv <file>]"
    );
    std::process::exit(1)
}

fn parse_args() -> Args {
    let mut a = Args {
        families: vec![],
        variants: vec![],
        paths: vec![],
        seed: hex::decode(DEFAULT_SEED).unwrap(),
        segment_po2: None,
        csv: None,
    };
    let args: Vec<String> = std::env::args().skip(1).collect();
    let mut it = args.iter();
    while let Some(flag) = it.next() {
        let value = it.next().unwrap_or_else(|| usage());
        match flag.as_str() {
            "--scheme" if value == "all" => a.families.extend(Family::ALL),
            "--scheme" => a.families.push(Family::from_name(value).unwrap_or_else(|| usage())),
            "--variant" if value == "all" => a.variants.extend(Variant::ALL),
            "--variant" => a.variants.push(Variant::from_name(value).unwrap_or_else(|| usage())),
            "--path" => a.paths.push(parse_path(value).unwrap_or_else(|e| {
                eprintln!("{e}");
                usage()
            })),
            "--seed" => a.seed = hex::decode(value).unwrap_or_else(|_| usage()),
            "--segment-po2" => a.segment_po2 = Some(value.parse().unwrap_or_else(|_| usage())),
            "--csv" => a.csv = Some(value.clone()),
            _ => usage(),
        }
    }
    if a.families.is_empty() {
        a.families.extend(Family::ALL);
    }
    if a.variants.is_empty() {
        a.variants.extend(Variant::ALL);
    }
    a
}

fn kb(bytes: usize) -> f64 {
    bytes as f64 / 1024.0
}

fn print_header(family: Family, variant: Variant) {
    println!("\n=== {} / {} ===\n", family.name(), variant.name());
    println!(
        "{:<20} {:<12} | {:>10} {:>10} {:>9} {:>11} {:>11} {:>5} | {:>10} {:>10} {:>9} {:>11}",
        "Path", "Relation",
        "D prove(s)", "D ver(ms)", "D KB", "D ucycles", "D tcycles", "D seg",
        "S prove(s)", "S ver(ms)", "S KB", "S ucycles",
    );
    println!("{}", "-".repeat(150));
}

fn print_row(r: &Row) {
    println!(
        "{:<20} {:<12} | {:>10.3} {:>10.3} {:>9.1} {:>11} {:>11} {:>5} | {:>10.3} {:>10.3} {:>9.1} {:>11}",
        r.path, r.relation.name(),
        r.deriv.prove_s, r.deriv.verify_ms, kb(r.deriv.size_bytes),
        r.deriv.user_cycles, r.deriv.total_cycles, r.deriv.segments,
        r.sign.prove_s, r.sign.verify_ms, kb(r.sign.size_bytes), r.sign.user_cycles,
    );
    std::io::stdout().flush().unwrap();
}

fn csv_line(r: &Row) -> String {
    let d = &r.deriv;
    let s = &r.sign;
    format!(
        "{},{},{},{},{:.3},{:.3},{},{},{},{},{:.3},{:.3},{},{},{},{}\n",
        r.family.name(), r.variant.name(), r.relation.name(), r.path,
        d.prove_s, d.verify_ms, d.size_bytes, d.user_cycles, d.total_cycles, d.segments,
        s.prove_s, s.verify_ms, s.size_bytes, s.user_cycles, s.total_cycles, s.segments,
    )
}

fn main() {
    let args = parse_args();
    let mut csv = args.csv.as_ref().map(|p| {
        let mut f = File::create(p).expect("cannot create the csv file");
        f.write_all(
            b"scheme,variant,relation,path,\
deriv_prove_s,deriv_verify_ms,deriv_size_bytes,deriv_user_cycles,deriv_total_cycles,deriv_segments,\
sign_prove_s,sign_verify_ms,sign_size_bytes,sign_user_cycles,sign_total_cycles,sign_segments\n",
        )
        .unwrap();
        f
    });

    // The seed is never printed: only whether it is the default test seed.
    if args.seed == hex::decode(DEFAULT_SEED).unwrap() {
        println!("Seed: default test seed");
    } else {
        println!("Seed: custom (not printed)");
    }
    match args.segment_po2 {
        Some(p) => println!("Segment limit: 2^{p} cycles"),
        None => println!("Segment limit: RISC Zero default"),
    }

    for &family in &args.families {
        for &variant in &args.variants {
            let paths = if args.paths.is_empty() { family.default_paths() } else { args.paths.clone() };
            print_header(family, variant);
            for path in &paths {
                if family == Family::Slip10Ed25519 && path.iter().any(|&i| i < HARDENED) {
                    println!("{:<20} skipped: SLIP-10/Ed25519 has no non-hardened step",
                        zkposp_core::build::format_path(path));
                    continue;
                }
                let row = run_row(family, variant, path, &args.seed, MESSAGE, args.segment_po2);
                print_row(&row);
                if let Some(f) = csv.as_mut() {
                    f.write_all(csv_line(&row).as_bytes()).unwrap();
                    f.flush().unwrap();
                }
            }
        }
    }
    println!("\nDone.");
}
