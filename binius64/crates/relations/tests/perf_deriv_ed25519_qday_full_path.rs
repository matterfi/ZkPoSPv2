//! QBIP32-Ed25519 post-Q-day full-path relation at every BIP44 depth.
//!
//! Cases and inputs: SPEC.md, Section 8. Seed: 0x01^32.

mod common;

use common::{Case, Run, Style, bench_case, finish_report, print_cores, secs};
use zkposp_binius64_reference::HARDENED as H;
use zkposp_binius64_relations::ed25519::qbip32::qday::full as rel;

const OUT_PATH: &str = "target/perf_deriv_ed25519_qday_full_path.txt";

#[test]
fn bip44_cases() {
	print_cores();
	let seed = [1u8; 32];
	let cases: &[Case] = &[
		Case { depth: 1, label: "m/44'", path: &[H | 44] },
		Case { depth: 2, label: "m/44'/0'", path: &[H | 44, H] },
		Case { depth: 3, label: "m/44'/0'/0'", path: &[H | 44, H, H] },
		Case { depth: 4, label: "m/44'/0'/0'/0", path: &[H | 44, H, H, 0] },
		Case { depth: 5, label: "m/44'/0'/0'/0/0", path: &[H | 44, H, H, 0, 0] },
	];
	let mut rows = Vec::new();
	for case in cases {
		let (s, setup_s) = secs(|| rel::setup_for_path(seed.len(), case.path).expect("setup failed"));
		rows.push(bench_case(case, &format!("=== Ed25519 post-Q-day full path, depth {} ===", case.label), Style::PT, setup_s, || {
			let ((st, pf), prove_s) = secs(|| rel::prove(&s, &seed, case.path).expect("prove failed"));
			let (ok, v) = secs(|| rel::verify(&s, &st, &pf));
			assert!(ok, "verify failed");
			Run { prove_s, verify_ms: v * 1000.0, size: pf.size(), pt: (st.p, st.t) }
		}));
	}
	finish_report(&rows, "QBIP32-Ed25519 post-Q-day full path BIP44 scaling", true, OUT_PATH);
}
