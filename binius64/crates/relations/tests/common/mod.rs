//! Helpers shared by the tests (SPEC.md, Sections 7 and 8).

#![allow(dead_code)]

use std::io::Write;

use zkposp_binius64_reference::{HARDENED, Scheme};

/// Number of runs of every performance measurement (SPEC.md, D2).
pub const ITERATIONS: usize = 3;

/// SEED1 of the perf tests (64 bytes).
pub const SEED1: &str = "51ab6db10093e800919180fc996cd032cecabe6ad339b176a552942760d4b70bc4bc2be288651c3964396a2efa882b7a48907e936c7871a350b957554b4d6a55";

pub fn seed1() -> Vec<u8> {
	hex::decode(SEED1).unwrap()
}

/// First 32 bytes of SEED1, the seed of most derivation perf tests.
pub fn seed1_32() -> [u8; 32] {
	seed1()[..32].try_into().unwrap()
}

/// QBIP32-Ed25519 seed of 32 bytes: 0x01^32.
pub fn seed_qe() -> [u8; 32] {
	[1u8; 32]
}

pub const BIP44: [u32; 5] = [HARDENED | 44, HARDENED, HARDENED, 0, 0];
pub const BIP44_SLIP10: [u32; 5] = [HARDENED | 44, HARDENED | 501, HARDENED, HARDENED, HARDENED];
pub const BIP44_CARDANO: [u32; 5] = [HARDENED | 44, HARDENED | 1815, HARDENED, 0, 0];

/// Node at `path` from `seed`.
pub fn node_at<S: Scheme>(seed: &[u8], path: &[u32]) -> S::Node {
	let mut node = S::root(seed).unwrap();
	for &i in path {
		node = if i >= HARDENED { S::hardened_child(&node, i) } else { S::normal_child(&node, i) }
			.unwrap();
	}
	node
}

pub struct Stats {
	pub best: f64,
	pub worst: f64,
	pub avg: f64,
}

pub fn stats(mut xs: Vec<f64>) -> Stats {
	xs.sort_by(|a, b| a.partial_cmp(b).unwrap());
	Stats { best: xs[0], worst: xs[xs.len() - 1], avg: xs.iter().sum::<f64>() / xs.len() as f64 }
}

pub fn write_report(report: &str, out_path: &str) {
	if let Some(parent) = std::path::Path::new(out_path).parent() {
		let _ = std::fs::create_dir_all(parent);
	}
	match std::fs::File::create(out_path) {
		Ok(mut f) => {
			if f.write_all(report.as_bytes()).is_ok() {
				println!("(results also written to {out_path})");
			}
		}
		Err(e) => eprintln!("warning: failed to create {out_path}: {e}"),
	}
}

pub fn print_cores() {
	let cores = std::thread::available_parallelism().map(|n| n.get()).unwrap_or(0);
	println!("std::thread::available_parallelism() reports: {cores} cores/threads");
}

// ---------------------------------------------------------------------------
// Derivation perf tests: the output format (SPEC.md, Section 8.3).
// ---------------------------------------------------------------------------

/// One measured path.
pub struct Case {
	pub depth: usize,
	pub label: &'static str,
	pub path: &'static [u32],
}

/// One run: prove time (s), verify time (ms), proof size (bytes), (p, t).
pub struct Run {
	pub prove_s: f64,
	pub verify_ms: f64,
	pub size: usize,
	pub pt: (u32, u32),
}

pub struct Row {
	pub depth: usize,
	pub path: &'static str,
	pub pt: (u32, u32),
	pub setup_s: f64,
	pub prove: Stats,
	pub verify: Stats,
	pub size: Stats,
	pub runs: Vec<String>,
}

/// Extra field of the run lines, set by each perf test file.
#[derive(Clone, Copy, PartialEq, Eq)]
pub enum Style {
	/// No extra field.
	Plain,
	/// `p=.. t=..` (full-path tests).
	PT,
	/// `proved_levels=..` (Ed25519 pruned tests): p + t.
	Levels,
}

/// Run `ITERATIONS` measurements of one path. `heading` is printed first,
/// then the setup line, then one line per run.
pub fn bench_case(
	case: &Case,
	heading: &str,
	style: Style,
	setup_s: f64,
	mut run: impl FnMut() -> Run,
) -> Row {
	println!("\n{heading}");
	let setup_line = format!("setup={setup_s:.3}s (circuit build + key setup, once)");
	println!("{setup_line}");
	let mut runs = vec![setup_line];
	let (mut ps, mut vs, mut ss) = (Vec::new(), Vec::new(), Vec::new());
	let mut pt = None;
	for i in 1..=ITERATIONS {
		let r = run();
		if let Some(old) = pt {
			assert_eq!(old, r.pt);
		}
		pt = Some(r.pt);
		let depth = case.depth;
		let label = case.label;
		let extra = match style {
			Style::Plain => String::new(),
			Style::PT => format!(" p={} t={}", r.pt.0, r.pt.1),
			Style::Levels => format!(" proved_levels={}", r.pt.0 + r.pt.1),
		};
		let line = format!(
			"depth={depth} run={i}/{ITERATIONS} path={label}{extra} prove={:.3}s verify={:.3}ms size={}B",
			r.prove_s, r.verify_ms, r.size
		);
		println!("{line}");
		runs.push(line);
		ps.push(r.prove_s);
		vs.push(r.verify_ms);
		ss.push(r.size as f64);
	}
	Row {
		depth: case.depth,
		path: case.label,
		pt: pt.unwrap(),
		setup_s,
		prove: stats(ps),
		verify: stats(vs),
		size: stats(ss),
		runs,
	}
}

/// Print and write the report: the run lines, the averages table and the
/// best/worst ranges. `title` is the relation name, for
/// example `R_deriv^pruned BIP44 valid endpoints`.
pub fn finish_report(rows: &[Row], title: &str, with_pt: bool, out_path: &str) {
	let mut report = String::new();
	for r in rows {
		for line in &r.runs {
			report.push_str(line);
			report.push('\n');
		}
	}
	report.push_str(&format!("\n=== {title}: averages over {ITERATIONS} runs ===\n\n"));
	if with_pt {
		report.push_str(&format!(
			"{:<5} {:<20} {:>3} {:>3} {:>12} {:>12} {:>14} {:>10} {:>10}\n",
			"Depth", "Path", "p", "t", "Prove (s)", "Verify (ms)", "Proof (bytes)", "Proof (MB)", "Setup (s)"
		));
		report.push_str(&format!("{}\n", "-".repeat(103)));
		for r in rows {
			report.push_str(&format!(
				"{:<5} {:<20} {:>3} {:>3} {:>12.3} {:>12.3} {:>14.0} {:>10.3} {:>10.3}\n",
				r.depth, r.path, r.pt.0, r.pt.1, r.prove.avg, r.verify.avg, r.size.avg,
				r.size.avg / 1_000_000.0, r.setup_s
			));
		}
	} else {
		report.push_str(&format!(
			"{:<5} {:<20} {:>12} {:>12} {:>14} {:>10} {:>10}\n",
			"Depth", "Path", "Prove (s)", "Verify (ms)", "Proof (bytes)", "Proof (MB)", "Setup (s)"
		));
		report.push_str(&format!("{}\n", "-".repeat(91)));
		for r in rows {
			report.push_str(&format!(
				"{:<5} {:<20} {:>12.3} {:>12.3} {:>14.0} {:>10.3} {:>10.3}\n",
				r.depth, r.path, r.prove.avg, r.verify.avg, r.size.avg, r.size.avg / 1e6, r.setup_s
			));
		}
	}
	report.push_str("\nBest/worst ranges:\n");
	for r in rows {
		report.push_str(&format!(
			"depth {}: prove {:.3}-{:.3}s, verify {:.3}-{:.3}ms, proof {:.0}-{:.0}B\n",
			r.depth, r.prove.best, r.prove.worst, r.verify.best, r.verify.worst, r.size.best,
			r.size.worst
		));
	}
	print!("{}", &report[report.find("\n===").unwrap_or(0)..]);
	write_report(&report, out_path);
}

/// Time `f` in seconds.
pub fn secs<T>(f: impl FnOnce() -> T) -> (T, f64) {
	let t0 = std::time::Instant::now();
	let v = f();
	(v, t0.elapsed().as_secs_f64())
}
