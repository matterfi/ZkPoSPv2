//! BIP32-Ed25519 post-Q-day hardened-only relation at the hardened BIP44 prefixes.
//!
//! Cases and inputs: SPEC.md, Section 8. Seed: the first [b; 32] with a valid root.

mod common;

use common::{Case, Run, Style, bench_case, finish_report, print_cores, secs};
use zkposp_binius64_reference::HARDENED as H;
use zkposp_binius64_relations::ed25519::bip32::{qday::hard as rel, perf_seed};

const OUT_PATH: &str = "target/perf_deriv_bip32_ed25519_qday_hardened.txt";

#[test]
fn bip44_cases() {
	print_cores();
	let seed = perf_seed();
	let cases: &[Case] = &[
		Case { depth: 1, label: "m/44'", path: &[H | 44] },
		Case { depth: 2, label: "m/44'/1815'", path: &[H | 44, H | 1815] },
		Case { depth: 3, label: "m/44'/1815'/0'", path: &[H | 44, H | 1815, H] },
	];
	let mut rows = Vec::new();
	for case in cases {
		let (s, setup_s) = secs(|| rel::setup().expect("setup failed"));
		rows.push(bench_case(case, &format!("=== BIP32-Ed25519 post-Q-day hardened-only endpoint {} ===", case.label), Style::Plain, setup_s, || {
			let ((st, pf), prove_s) = secs(|| rel::prove(&s, &seed, case.path).expect("prove failed"));
			let (ok, v) = secs(|| rel::verify(&s, &st, &pf));
			assert!(ok, "verify failed");
			Run { prove_s, verify_ms: v * 1000.0, size: pf.size(), pt: (st.p, st.t) }
		}));
	}
	finish_report(&rows, "BIP32-Ed25519 post-Q-day hardened-only, BIP44 hardened endpoints", false, OUT_PATH);
}
