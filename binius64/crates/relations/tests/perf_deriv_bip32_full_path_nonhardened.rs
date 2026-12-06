//! BIP32-secp256k1 full-path relation on paths with no hardened node (p = 0).
//!
//! Cases and inputs: SPEC.md, Section 8. Seed: the 64-byte SEED1.

mod common;

use common::{Case, Run, Style, bench_case, finish_report, print_cores, secs, seed1};
use zkposp_binius64_relations::secp256k1::bip32::full_path as rel;

const OUT_PATH: &str = "target/perf_deriv_bip32_full_path_nonhardened.txt";

#[test]
fn bip44_cases() {
	print_cores();
	let seed = seed1();
	let cases: &[Case] = &[
		Case { depth: 1, label: "m/0", path: &[0] },
		Case { depth: 2, label: "m/0/0", path: &[0, 0] },
		Case { depth: 3, label: "m/0/0/0", path: &[0, 0, 0] },
		Case { depth: 4, label: "m/0/0/0/0", path: &[0, 0, 0, 0] },
		Case { depth: 5, label: "m/0/0/0/0/0", path: &[0, 0, 0, 0, 0] },
	];
	let mut rows = Vec::new();
	for case in cases {
		let (s, setup_s) = secs(|| rel::setup_for_path(seed.len(), case.path).expect("setup failed"));
		rows.push(bench_case(case, &format!("=== BIP32 full path {} ===", case.label), Style::Plain, setup_s, || {
			let ((st, pf), prove_s) = secs(|| rel::prove(&s, &seed, case.path).expect("prove failed"));
			let (ok, v) = secs(|| rel::verify(&s, &st, &pf));
			assert!(ok, "verify failed");
			Run { prove_s, verify_ms: v * 1000.0, size: pf.size(), pt: (st.p, st.t) }
		}));
	}
	finish_report(&rows, "BIP32-secp256k1 full path, p = 0, depths 1-5", false, OUT_PATH);
}
