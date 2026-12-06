//! QBIP32 on secp256k1: the six derivation relations (SPEC.md, Section 5).
//! The circuit family is [`crate::chain`]; this module gives the QBIP32 steps.
//!
//! Anchor parent witness: (NS, NW, NC), 32-byte big-endian each.
//! Witness key: NW. Index encoding: `<x>_4` big-endian.

pub mod full_path;
pub mod hard;
pub mod pruned;
pub mod qday;

use binius_circuits::secp256k1::Secp256k1;
use binius_frontend::{CircuitBuilder, Wire};
use zkposp_binius64_gadgets::{
	qbip32_secp256k1::{QNodeWires, hardened_child, normal_child, root},
	secp256k1::{PK_LEN, compressed_pubkey, index_bytes},
};
use zkposp_binius64_reference::{QNode, Qbip32Secp256k1};

use crate::chain::SchemeCircuit;
pub use crate::chain::{ChainWitness, Shape, Start, StartWitness, Statement};

/// QBIP32-secp256k1 in the circuit family.
pub struct Qbip32Secp;

impl SchemeCircuit for Qbip32Secp {
	type Ref = Qbip32Secp256k1;
	type Ctx = Secp256k1;
	type Node = QNodeWires;
	const PK_LEN: usize = PK_LEN;
	const PARENT_PARTS: usize = 3;

	fn ctx(b: &CircuitBuilder) -> Secp256k1 {
		Secp256k1::new(b)
	}

	/// QBIP32 seeds have 32 bytes or more.
	fn seed_len_ok(len: usize) -> bool {
		len >= zkposp_binius64_gadgets::qbip32_secp256k1::MIN_SEED_LEN
	}

	fn root(b: &CircuitBuilder, _ctx: &Secp256k1, seed: &[Wire], len: usize) -> QNodeWires {
		root(b, seed, len)
	}

	fn parent(b: &CircuitBuilder, _ctx: &Secp256k1, parts: &[Vec<Wire>]) -> QNodeWires {
		QNodeWires::from_bytes(b, "parent", parts[0].clone(), parts[1].clone(), parts[2].clone())
	}

	fn parent_values(n: &QNode) -> Vec<[u8; 32]> {
		vec![n.ns.to_be_bytes(), n.nw.to_be_bytes(), n.nc.to_be_bytes()]
	}

	fn index(b: &CircuitBuilder, name: &str, x: Wire, hardened: bool) -> Wire {
		index_bytes(b, name, x, hardened)
	}

	fn hardened(b: &CircuitBuilder, ctx: &Secp256k1, name: &str, p: &QNodeWires, x: Wire) -> QNodeWires {
		hardened_child(b, ctx, name, p, x)
	}

	fn normal(b: &CircuitBuilder, ctx: &Secp256k1, name: &str, p: &QNodeWires, k_par: &[Wire], x: Wire) -> QNodeWires {
		normal_child(b, ctx, name, p, k_par, x)
	}

	fn pubkey(b: &CircuitBuilder, ctx: &Secp256k1, node: &QNodeWires) -> Vec<Wire> {
		compressed_pubkey(b, ctx, &node.ns)
	}

	fn scalar_bytes(_b: &CircuitBuilder, node: &QNodeWires) -> Vec<Wire> {
		node.ns_be.clone()
	}

	fn witness_key(_b: &CircuitBuilder, node: &QNodeWires) -> Vec<Wire> {
		node.nw.clone()
	}
}

/// Post-Q-day verifier check outside the proof.
pub fn check_keys(st: &Statement) -> bool {
	crate::chain::check_keys::<Qbip32Secp>(st)
}

/// Node at `path` from `seed`, with the reference.
pub fn node_at(seed: &[u8], path: &[u32]) -> anyhow::Result<QNode> {
	crate::chain::node_at::<Qbip32Secp>(seed, path)
}

pub use crate::chain::anchor_position;
