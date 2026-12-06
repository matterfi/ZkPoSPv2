//! Performance of the shared signing relation (h_w = Keccak256(w), with M
//! bound to the Fiat–Shamir transcript) for the leaf witness key of every
//! scheme on the BIP44 path m/44'/0'/0'/0/0 (m/44'/0'/0'/0'/0' for SLIP-10).
//! Seeds: SEED1 for BIP32-secp256k1 and SLIP-10, 0x09^32 for BIP32-Ed25519,
//! and 32-byte seeds for QBIP32 (the first 32 bytes of SEED1 for secp256k1,
//! 0x01^32 for Ed25519). The circuit is the same for all schemes; only w
//! changes.

mod common;

use std::time::Instant;

use common::{BIP44, ITERATIONS, node_at, print_cores, seed1, seed1_32, seed_qe, stats, write_report};
use zkposp_binius64_reference::{
	HARDENED, Bip32Ed25519, Bip32Secp256k1, Qbip32Ed25519, Qbip32Secp256k1, Scheme, Slip10Ed25519,
	sha256_parts,
};
use zkposp_binius64_relations::zkposp::sign;

fn leaf_w<S: Scheme>(seed: &[u8], path: &[u32]) -> [u8; 32] {
	S::witness_key(&node_at::<S>(seed, path))
}

#[test]
fn zkposp_sign_performance() {
	print_cores();

	let s = seed1();
	let slip = [HARDENED | 44, HARDENED, HARDENED, HARDENED, HARDENED];
	let keys: Vec<(&str, [u8; 32])> = vec![
		("QBIP32 secp256k1", leaf_w::<Qbip32Secp256k1>(&seed1_32(), &BIP44)),
		("QBIP32 Ed25519", leaf_w::<Qbip32Ed25519>(&seed_qe(), &BIP44)),
		("BIP32 secp256k1", leaf_w::<Bip32Secp256k1>(&s, &BIP44)),
		("BIP32-Ed25519", leaf_w::<Bip32Ed25519>(&[9u8; 32], &BIP44)),
		("SLIP-10 Ed25519", leaf_w::<Slip10Ed25519>(&s, &slip)),
	];
	let m = sha256_parts(&[b"zkposp perf message"]);

	let setup = sign::setup().expect("setup failed");
	let (and, imul, bmul) = setup.n_constraints();
	let setup_line = format!(
		"setup={:.3}s (circuit build + key setup, once)\n",
		setup.setup_time.as_secs_f64()
	);

	let mut report = String::new();
	let header = format!(
		"\n=== R_sign (shared), h_w = Keccak256(w) -- {ITERATIONS} runs per scheme ===\n\
		 constraints: AND {and}, IMUL {imul}, BMUL {bmul}\n{setup_line}\n\
		 {:<18} {:>10} {:>10} {:>10} {:>12} {:>12}\n{}\n",
		"Scheme",
		"Prove avg",
		"Prove min",
		"Prove max",
		"Verify avg",
		"Size avg",
		"-".repeat(78),
	);
	print!("{header}");
	report.push_str(&header);

	for (name, w) in &keys {
		let mut prove_s = Vec::with_capacity(ITERATIONS);
		let mut verify_ms = Vec::with_capacity(ITERATIONS);
		let mut sizes = Vec::with_capacity(ITERATIONS);
		for run in 1..=ITERATIONS {
			let t0 = Instant::now();
			let (st, proof) = sign::prove(&setup, w, &m).expect("prove failed");
			let dt_prove = t0.elapsed().as_secs_f64();
			let t0 = Instant::now();
			let ok = sign::verify(&setup, &st, &proof);
			let dt_verify = t0.elapsed().as_secs_f64() * 1000.0;
			assert!(ok, "{name} run {run}: signing proof failed to verify");
			let size = proof.size();
			let line = format!(
				"{name} run {run}/{ITERATIONS}: prove={dt_prove:.3}s verify={dt_verify:.3}ms size={size}B\n"
			);
			print!("{line}");
			report.push_str(&line);
			prove_s.push(dt_prove);
			verify_ms.push(dt_verify);
			sizes.push(size as f64);
		}
		let p = stats(prove_s);
		let v = stats(verify_ms);
		let b = stats(sizes);
		let row = format!(
			"{:<18} {:>9.3}s {:>9.3}s {:>9.3}s {:>10.3}ms {:>11.0}B\n",
			name, p.avg, p.best, p.worst, v.avg, b.avg
		);
		print!("{row}");
		report.push_str(&row);
	}

	write_report(&report, "target/perf_zkposp_sign.txt");
}
