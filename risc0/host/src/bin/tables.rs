//! LaTeX tables from the CSV of `bench`, in the form of the tables of
//! the benchmark section of the paper: one table per scheme and variant (one row per
//! BIP44 path), and a summary table at the deepest path of each group with
//! the cost of the proofs.
//!
//! Usage:
//!   tables --csv <results.csv> --out <tables.tex> [--price-per-second <usd>]
//!
//! The default price, 9.65e-5 USD per second, is $250 per month for a
//! dedicated server. The tables use only \hline (no extra LaTeX package).

use std::fs;

struct Rec {
    scheme: String,
    variant: String,
    relation: String,
    path: String,
    d_prove: f64,
    d_verify: f64,
    d_size: f64,
    s_prove: f64,
    s_verify: f64,
    s_size: f64,
}

fn usage() -> ! {
    eprintln!("usage: tables --csv <results.csv> --out <tables.tex> [--price-per-second <usd>]");
    std::process::exit(1)
}

fn scheme_label(s: &str) -> &str {
    match s {
        "qbip32-secp256k1" => "QBIP32 for secp256k1 (KMAC256)",
        "qbip32-ed25519" => "QBIP32 for Ed25519 (KMAC256)",
        "bip32-secp256k1" => "BIP32-secp256k1 (HMAC-SHA512)",
        "bip32-ed25519" => "BIP32-Ed25519 (HMAC-SHA512)",
        "slip10-ed25519" => "SLIP-10/Ed25519 (HMAC-SHA512)",
        other => other,
    }
}

fn short_label(scheme: &str, variant: &str) -> String {
    let s = match scheme {
        "qbip32-secp256k1" => "QBIP32 secp256k1",
        "qbip32-ed25519" => "QBIP32 Ed25519",
        "bip32-secp256k1" => "BIP32-secp256k1",
        "bip32-ed25519" => "BIP32-Ed25519",
        "slip10-ed25519" => "SLIP-10/Ed25519",
        other => other,
    };
    let v = match variant {
        "split" if scheme == "slip10-ed25519" => "",
        "split" => " (pruned)",
        "qday" => " post-Q-day",
        "full" => " full-path",
        "qday_full" => " post-Q-day full-path",
        other => other,
    };
    format!("{s}{v}")
}

fn relation_tex(r: &str) -> &str {
    match r {
        "hard" => "$R^{\\mathrm{hard}}_{\\mathrm{deriv}}$",
        "pruned" => "$R^{\\mathrm{pruned}}_{\\mathrm{deriv}}$",
        "full" => "$R^{\\mathrm{full\\text{-}path}}_{\\mathrm{deriv}}$",
        "qday_hard" => "$R^{\\mathrm{qday\\text{-}hard}}_{\\mathrm{deriv}}$",
        "qday_pruned" => "$R^{\\mathrm{qday\\text{-}pruned}}_{\\mathrm{deriv}}$",
        "qday_full" => "$R^{\\mathrm{qday\\text{-}full}}_{\\mathrm{deriv}}$",
        other => other,
    }
}

fn path_tex(p: &str) -> String {
    format!("${p}$")
}

fn depth(p: &str) -> usize {
    p.matches('/').count()
}

fn parse(csv: &str) -> Vec<Rec> {
    let mut out = Vec::new();
    for (n, line) in csv.lines().enumerate().skip(1) {
        if line.trim().is_empty() {
            continue;
        }
        let f: Vec<&str> = line.split(',').collect();
        if f.len() != 16 {
            eprintln!("line {}: expected 16 fields, found {}", n + 1, f.len());
            std::process::exit(1);
        }
        let num = |i: usize| -> f64 {
            f[i].parse().unwrap_or_else(|_| {
                eprintln!("line {}: bad number {}", n + 1, f[i]);
                std::process::exit(1)
            })
        };
        out.push(Rec {
            scheme: f[0].to_string(),
            variant: f[1].to_string(),
            relation: f[2].to_string(),
            path: f[3].to_string(),
            d_prove: num(4),
            d_verify: num(5),
            d_size: num(6) / 1024.0,
            s_prove: num(10),
            s_verify: num(11),
            s_size: num(12) / 1024.0,
        });
    }
    out
}

fn group_table(recs: &[&Rec]) -> String {
    let first = recs[0];
    let mut rels: Vec<&str> = Vec::new();
    for r in recs {
        if !rels.contains(&r.relation.as_str()) {
            rels.push(&r.relation);
        }
    }
    let rels_tex: Vec<&str> = rels.iter().map(|r| relation_tex(r)).collect();
    let variant = match first.variant.as_str() {
        "split" => "split proofs",
        "qday" => "post-Q-day variant",
        "full" => "full-path proofs",
        "qday_full" => "post-Q-day full-path proofs",
        v => v,
    };
    let mut t = String::new();
    t.push_str("\\begin{table}[t]\n\\centering\n\\begin{tabular}{l|rr|rr|rr}\n\\hline\n");
    t.push_str("Path & \\multicolumn{2}{c|}{Deriv} & \\multicolumn{2}{c|}{Sign} & \\multicolumn{2}{c}{Size (KB)} \\\\\n");
    t.push_str(" & prove (s) & verify (ms) & prove (s) & verify (ms) & deriv & sign \\\\\n\\hline\n");
    for r in recs {
        t.push_str(&format!(
            "{} & {:.2} & {:.2} & {:.2} & {:.2} & {:.1} & {:.1} \\\\\n",
            path_tex(&r.path), r.d_prove, r.d_verify, r.s_prove, r.s_verify, r.d_size, r.s_size
        ));
    }
    t.push_str("\\hline\n\\end{tabular}\n");
    t.push_str(&format!(
        "\\caption{{{}, {}. Derivation relations: {}; signing relation: $R_{{\\mathrm{{sign}}}}$.}}\n",
        scheme_label(&first.scheme),
        variant,
        rels_tex.join(", ")
    ));
    t.push_str(&format!("\\label{{tab:{}-{}}}\n\\end{{table}}\n\n", first.scheme, first.variant));
    t
}

fn summary_table(groups: &[Vec<&Rec>], price: f64) -> String {
    let mut t = String::new();
    t.push_str("\\begin{table}[t]\n\\centering\n\\begin{tabular}{l|l|rr|rr}\n\\hline\n");
    t.push_str("Scheme & Path & Deriv prove (s) & Sign prove (s) & Deriv cost (\\textcent) & Sign cost (\\textcent/tx) \\\\\n\\hline\n");
    for g in groups {
        let r = g.iter().max_by_key(|r| depth(&r.path)).unwrap();
        t.push_str(&format!(
            "{} & {} & {:.1} & {:.1} & {:.2} & {:.2} \\\\\n",
            short_label(&r.scheme, &r.variant),
            path_tex(&r.path),
            r.d_prove,
            r.s_prove,
            r.d_prove * price * 100.0,
            r.s_prove * price * 100.0,
        ));
    }
    t.push_str("\\hline\n\\end{tabular}\n");
    t.push_str(&format!(
        "\\caption{{Summary at the deepest measured path of each scheme and variant. \
         Costs use {price:.3e} USD per second; the derivation cost is paid once per key pair, \
         the signing cost once per transaction.}}\n"
    ));
    t.push_str("\\label{tab:summary}\n\\end{table}\n");
    t
}

fn main() {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let (mut csv, mut out, mut price) = (None, None, 9.65e-5);
    let mut it = args.iter();
    while let Some(flag) = it.next() {
        let v = it.next().unwrap_or_else(|| usage());
        match flag.as_str() {
            "--csv" => csv = Some(v.clone()),
            "--out" => out = Some(v.clone()),
            "--price-per-second" => price = v.parse().unwrap_or_else(|_| usage()),
            _ => usage(),
        }
    }
    let (csv, out) = (csv.unwrap_or_else(|| usage()), out.unwrap_or_else(|| usage()));
    let text = fs::read_to_string(&csv).unwrap_or_else(|e| {
        eprintln!("cannot read {csv}: {e}");
        std::process::exit(1)
    });
    let recs = parse(&text);
    if recs.is_empty() {
        eprintln!("{csv} has no rows");
        std::process::exit(1);
    }

    // groups in the order of the CSV
    let mut keys: Vec<(String, String)> = Vec::new();
    for r in &recs {
        let k = (r.scheme.clone(), r.variant.clone());
        if !keys.contains(&k) {
            keys.push(k);
        }
    }
    let groups: Vec<Vec<&Rec>> = keys
        .iter()
        .map(|(s, v)| recs.iter().filter(|r| &r.scheme == s && &r.variant == v).collect())
        .collect();

    let mut tex = String::from("% Generated by `tables` from ");
    tex.push_str(&csv);
    tex.push_str(".\n\n");
    for g in &groups {
        tex.push_str(&group_table(g));
    }
    tex.push_str(&summary_table(&groups, price));
    fs::write(&out, tex).unwrap_or_else(|e| {
        eprintln!("cannot write {out}: {e}");
        std::process::exit(1)
    });
    println!("{} tables written to {out}", groups.len() + 1);
}
