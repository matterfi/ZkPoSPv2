//! QBIP32-Ed25519 post-Q-day pruned relation at the BIP44 depths 4 and 5.
//!
//! Cases and inputs: SPEC.md, Section 8. Seed: 0x01^32 (QBIP32 seeds have 32 bytes). The
//! first 32 bytes of SEED1 give no valid QBIP32-Ed25519 root
//! without retries (SPEC.md, Section 8.1); the anchor relations start from the
//! anchor parent, so their cost does not depend on the seed.

mod common;

use common::{Case, Run, Style, bench_case, finish_report, print_cores, secs, seed_qe};
use zkposp_binius64_reference::HARDENED as H;
use zkposp_binius64_relations::ed25519::qbip32::qday::pruned as rel;

const OUT_PATH: &str = "target/perf_deriv_ed25519_qday_pruned.txt";

#[test]
fn bip44_cases() {
	print_cores();
	let seed = seed_qe();
	let cases: &[Case] = &[
		Case { depth: 4, label: "m/44'/0'/0'/0", path: &[H | 44, H, H, 0] },
		Case { depth: 5, label: "m/44'/0'/0'/0/0", path: &[H | 44, H, H, 0, 0] },
	];
	let mut rows = Vec::new();
	for case in cases {
		let (s, setup_s) = secs(|| rel::setup(case.path.len() - 3).expect("setup failed"));
		rows.push(bench_case(case, &format!("=== Ed25519 post-Q-day pruned endpoint {} ===", case.label), Style::Levels, setup_s, || {
			let ((st, pf), prove_s) = secs(|| rel::prove(&s, &seed, case.path).expect("prove failed"));
			let (ok, v) = secs(|| rel::verify(&s, &st, &pf));
			assert!(ok, "verify failed");
			Run { prove_s, verify_ms: v * 1000.0, size: pf.size(), pt: (st.p, st.t) }
		}));
	}
	finish_report(&rows, "QBIP32-Ed25519 post-Q-day pruned BIP44 endpoints", false, OUT_PATH);
}
