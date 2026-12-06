//! BIP32-secp256k1 post-Q-day pruned relation, BIP44-style depths 4 and 5.
//!
//! Cases and inputs: SPEC.md, Section 8. Private input: the anchor parent k = 0x01^32,
//! c = 0x02^32, and the indices 0'/0 and 0'/0/0.

mod common;

use common::{Case, Run, Style, bench_case, finish_report, print_cores, secs};
use zkposp_binius64_reference::HARDENED as H;
use zkposp_binius64_relations::secp256k1::bip32::{qday::pruned as rel, perf_anchor_parent};

const OUT_PATH: &str = "target/perf_deriv_bip32_qday_pruned.txt";

#[test]
fn bip44_cases() {
	print_cores();
	let cases: &[Case] = &[
		Case { depth: 4, label: "m/.../0'/0", path: &[H, 0] },
		Case { depth: 5, label: "m/.../0'/0/0", path: &[H, 0, 0] },
	];
	let mut rows = Vec::new();
	for case in cases {
		let (s, setup_s) = secs(|| rel::setup(case.path.len() - 1).expect("setup failed"));
		rows.push(bench_case(case, &format!("=== BIP32 Q-day pruned endpoint {} ===", case.label), Style::Plain, setup_s, || {
			let ((st, pf), prove_s) = secs(|| rel::prove_from_parent(&s, perf_anchor_parent(), case.path).expect("prove failed"));
			let (ok, v) = secs(|| rel::verify(&s, &st, &pf));
			assert!(ok, "verify failed");
			Run { prove_s, verify_ms: v * 1000.0, size: pf.size(), pt: (st.p, st.t) }
		}));
	}
	finish_report(&rows, "BIP32 R_deriv^{qday-pruned} BIP44-style valid endpoints", false, OUT_PATH);
}
