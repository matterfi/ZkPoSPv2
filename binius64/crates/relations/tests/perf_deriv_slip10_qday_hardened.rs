//! SLIP-10-Ed25519 post-Q-day hardened-only relation at every BIP44 depth.
//!
//! Cases and inputs: SPEC.md, Section 8. Seed: the 64-byte SEED1.

mod common;

use common::{Case, Run, Style, bench_case, finish_report, print_cores, secs, seed1};
use zkposp_binius64_reference::HARDENED as H;
use zkposp_binius64_relations::ed25519::slip10::qday::hard as rel;

const OUT_PATH: &str = "target/perf_deriv_slip10_qday_hardened.txt";

#[test]
fn bip44_cases() {
	print_cores();
	let seed = seed1();
	let cases: &[Case] = &[
		Case { depth: 1, label: "m/44'", path: &[H | 44] },
		Case { depth: 2, label: "m/44'/501'", path: &[H | 44, H | 501] },
		Case { depth: 3, label: "m/44'/501'/0'", path: &[H | 44, H | 501, H] },
		Case { depth: 4, label: "m/44'/501'/0'/0'", path: &[H | 44, H | 501, H, H] },
		Case { depth: 5, label: "m/44'/501'/0'/0'/0'", path: &[H | 44, H | 501, H, H, H] },
	];
	let mut rows = Vec::new();
	for case in cases {
		let (s, setup_s) = secs(|| rel::setup().expect("setup failed"));
		rows.push(bench_case(case, &format!("=== SLIP-0010 post-Q-day hardened-only endpoint {} ===", case.label), Style::Plain, setup_s, || {
			let ((st, pf), prove_s) = secs(|| rel::prove(&s, &seed, case.path).expect("prove failed"));
			let (ok, v) = secs(|| rel::verify(&s, &st, &pf));
			assert!(ok, "verify failed");
			Run { prove_s, verify_ms: v * 1000.0, size: pf.size(), pt: (st.p, st.t) }
		}));
	}
	finish_report(&rows, "SLIP-0010 Ed25519 post-Q-day hardened-only, endpoints of depths 1-5", false, OUT_PATH);
}
