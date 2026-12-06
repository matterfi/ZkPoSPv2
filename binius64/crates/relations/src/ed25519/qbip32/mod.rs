//! QBIP32 on Ed25519: the six derivation relations (SPEC.md, Section 5).
//! The circuit family is [`crate::chain`]; this module gives the QBIP32-Ed25519
//! steps.
//!
//! Anchor parent witness: (NS, NW, NC), 32-byte little-endian each. Witness
//! key: NW, big-endian. Index encoding: `<x>_4` big-endian. Published
//! post-Q-day scalars: NS, little-endian.

pub mod full_path;
pub mod hard;
pub mod pruned;
pub mod qday;

use binius_frontend::{CircuitBuilder, Wire};
use zkposp_binius64_gadgets::{
	ed25519::Ed25519,
	qbip32_ed25519::{PK_LEN, QEdNodeWires, hardened_child, normal_child, parent, pubkey, root, witness_key},
	secp256k1::index_bytes,
};
use zkposp_binius64_reference::{QNode, Qbip32Ed25519};

use crate::chain::SchemeCircuit;
pub use crate::chain::{ChainWitness, Shape, Start, StartWitness, Statement};

/// QBIP32-Ed25519 in the circuit family.
pub struct Qbip32Ed;

impl SchemeCircuit for Qbip32Ed {
	type Ref = Qbip32Ed25519;
	type Ctx = Ed25519;
	type Node = QEdNodeWires;
	const PK_LEN: usize = PK_LEN;
	const PARENT_PARTS: usize = 3;

	fn ctx(b: &CircuitBuilder) -> Ed25519 {
		Ed25519::new(b)
	}

	/// QBIP32 seeds have 32 bytes or more.
	fn seed_len_ok(len: usize) -> bool {
		len >= zkposp_binius64_gadgets::qbip32_ed25519::MIN_SEED_LEN
	}

	fn root(b: &CircuitBuilder, _ctx: &Ed25519, seed: &[Wire], len: usize) -> QEdNodeWires {
		root(b, seed, len)
	}

	fn parent(b: &CircuitBuilder, _ctx: &Ed25519, parts: &[Vec<Wire>]) -> QEdNodeWires {
		parent(b, &parts[0], &parts[1], &parts[2])
	}

	fn parent_values(n: &QNode) -> Vec<[u8; 32]> {
		vec![n.ns.to_le_bytes(), n.nw.to_le_bytes(), n.nc.to_le_bytes()]
	}

	fn index(b: &CircuitBuilder, name: &str, x: Wire, hardened: bool) -> Wire {
		index_bytes(b, name, x, hardened)
	}

	fn hardened(b: &CircuitBuilder, _ctx: &Ed25519, name: &str, p: &QEdNodeWires, x: Wire) -> QEdNodeWires {
		hardened_child(b, name, p, x)
	}

	fn normal(b: &CircuitBuilder, _ctx: &Ed25519, name: &str, p: &QEdNodeWires, k_par: &[Wire], x: Wire) -> QEdNodeWires {
		normal_child(b, name, p, k_par, x)
	}

	fn pubkey(b: &CircuitBuilder, ctx: &Ed25519, node: &QEdNodeWires) -> Vec<Wire> {
		pubkey(b, ctx, node)
	}

	fn scalar_bytes(_b: &CircuitBuilder, node: &QEdNodeWires) -> Vec<Wire> {
		node.ns.limbs.clone()
	}

	fn witness_key(b: &CircuitBuilder, node: &QEdNodeWires) -> Vec<Wire> {
		witness_key(b, node)
	}
}

/// Post-Q-day verifier check outside the proof.
pub fn check_keys(st: &Statement) -> bool {
	crate::chain::check_keys::<Qbip32Ed>(st)
}

/// Node at `path` from `seed`, with the reference.
pub fn node_at(seed: &[u8], path: &[u32]) -> anyhow::Result<QNode> {
	crate::chain::node_at::<Qbip32Ed>(seed, path)
}

pub use crate::chain::anchor_position;
