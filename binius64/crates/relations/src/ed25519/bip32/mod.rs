//! BIP32-Ed25519 (KL17) with the witness key w: the six derivation relations
//! (SPEC.md, Section 5). The circuit family is [`crate::chain`]; this module
//! gives the BIP32-Ed25519 steps.
//!
//! Anchor parent witness: (kL, kR, c), 32 bytes each, little-endian (the
//! parent witness key is not used by the hardened anchor step). Witness key: w.
//! Index encoding: `<i>_4` little-endian. Published post-Q-day scalars: kL.

pub mod full_path;
pub mod hard;
pub mod pruned;
pub mod qday;

use binius_frontend::{CircuitBuilder, Wire};
use zkposp_binius64_gadgets::{
	bip32_ed25519::{EdNodeWires, PK_LEN, hardened_child, normal_child, parent, pubkey, root},
	ed25519::{Ed25519, index_bytes_le},
};
use zkposp_binius64_reference::{Bip32Ed25519, EdNode};

use crate::chain::SchemeCircuit;
pub use crate::chain::{ChainWitness, Shape, Start, StartWitness, Statement};

/// BIP32-Ed25519 in the circuit family.
pub struct Bip32Ed;

impl SchemeCircuit for Bip32Ed {
	type Ref = Bip32Ed25519;
	type Ctx = Ed25519;
	type Node = EdNodeWires;
	const PK_LEN: usize = PK_LEN;
	const PARENT_PARTS: usize = 3;

	fn ctx(b: &CircuitBuilder) -> Ed25519 {
		Ed25519::new(b)
	}

	fn root(b: &CircuitBuilder, _ctx: &Ed25519, seed: &[Wire], len: usize) -> EdNodeWires {
		root(b, seed, len)
	}

	fn parent(b: &CircuitBuilder, _ctx: &Ed25519, parts: &[Vec<Wire>]) -> EdNodeWires {
		parent(b, &parts[0], &parts[1], &parts[2])
	}

	fn parent_values(n: &EdNode) -> Vec<[u8; 32]> {
		vec![n.kl, n.kr, n.cc]
	}

	fn index(b: &CircuitBuilder, name: &str, x: Wire, hardened: bool) -> Wire {
		index_bytes_le(b, name, x, hardened)
	}

	fn hardened(b: &CircuitBuilder, _ctx: &Ed25519, _name: &str, p: &EdNodeWires, x: Wire) -> EdNodeWires {
		hardened_child(b, p, x)
	}

	fn normal(b: &CircuitBuilder, _ctx: &Ed25519, _name: &str, p: &EdNodeWires, k_par: &[Wire], x: Wire) -> EdNodeWires {
		normal_child(b, p, k_par, x)
	}

	fn pubkey(b: &CircuitBuilder, ctx: &Ed25519, node: &EdNodeWires) -> Vec<Wire> {
		pubkey(b, ctx, node)
	}

	fn scalar_bytes(_b: &CircuitBuilder, node: &EdNodeWires) -> Vec<Wire> {
		node.kl.limbs.clone()
	}

	fn witness_key(_b: &CircuitBuilder, node: &EdNodeWires) -> Vec<Wire> {
		node.w.clone()
	}
}

/// Post-Q-day verifier check outside the proof.
pub fn check_keys(st: &Statement) -> bool {
	crate::chain::check_keys::<Bip32Ed>(st)
}

/// Node at `path` from `seed`, with the reference.
pub fn node_at(seed: &[u8], path: &[u32]) -> anyhow::Result<EdNode> {
	crate::chain::node_at::<Bip32Ed>(seed, path)
}

/// Seed of the BIP32-Ed25519 perf tests: the first [b; 32] whose
/// root is valid.
pub fn perf_seed() -> [u8; 32] {
	use zkposp_binius64_reference::Scheme;
	(0u8..=255).map(|v| [v; 32]).find(|s| Bip32Ed25519::root(s).is_some()).unwrap()
}

pub use crate::chain::anchor_position;
