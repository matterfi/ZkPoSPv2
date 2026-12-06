//! BIP32 on secp256k1 with the witness key w: the six derivation relations
//! (SPEC.md, Section 5). The circuit family is [`crate::chain`]; this module
//! gives the BIP32 steps.
//!
//! Anchor parent witness: (k, c), 32-byte big-endian each (the parent witness
//! key is not used by the hardened anchor step). Witness key: w. Index
//! encoding: `ser32(i)` big-endian.

pub mod full_path;
pub mod hard;
pub mod pruned;
pub mod qday;

use binius_circuits::secp256k1::Secp256k1;
use binius_frontend::{CircuitBuilder, Wire};
use zkposp_binius64_gadgets::{
	bip32_secp256k1::{Bip32NodeWires, hardened_child, normal_child, parent, root},
	secp256k1::{PK_LEN, compressed_pubkey, index_bytes},
};
use zkposp_binius64_reference::{Bip32Secp256k1, SecpNode};

use crate::chain::SchemeCircuit;
pub use crate::chain::{ChainWitness, Shape, Start, StartWitness, Statement};

/// BIP32-secp256k1 in the circuit family.
pub struct Bip32Secp;

impl SchemeCircuit for Bip32Secp {
	type Ref = Bip32Secp256k1;
	type Ctx = Secp256k1;
	type Node = Bip32NodeWires;
	const PK_LEN: usize = PK_LEN;
	const PARENT_PARTS: usize = 2;

	fn ctx(b: &CircuitBuilder) -> Secp256k1 {
		Secp256k1::new(b)
	}

	fn root(b: &CircuitBuilder, _ctx: &Secp256k1, seed: &[Wire], len: usize) -> Bip32NodeWires {
		root(b, seed, len)
	}

	fn parent(b: &CircuitBuilder, _ctx: &Secp256k1, parts: &[Vec<Wire>]) -> Bip32NodeWires {
		parent(b, parts[0].clone(), parts[1].clone())
	}

	fn parent_values(n: &SecpNode) -> Vec<[u8; 32]> {
		vec![n.k, n.cc]
	}

	fn index(b: &CircuitBuilder, name: &str, x: Wire, hardened: bool) -> Wire {
		index_bytes(b, name, x, hardened)
	}

	fn hardened(b: &CircuitBuilder, ctx: &Secp256k1, name: &str, p: &Bip32NodeWires, x: Wire) -> Bip32NodeWires {
		hardened_child(b, ctx, name, p, x)
	}

	fn normal(b: &CircuitBuilder, ctx: &Secp256k1, name: &str, p: &Bip32NodeWires, k_par: &[Wire], x: Wire) -> Bip32NodeWires {
		normal_child(b, ctx, name, p, k_par, x)
	}

	fn pubkey(b: &CircuitBuilder, ctx: &Secp256k1, node: &Bip32NodeWires) -> Vec<Wire> {
		compressed_pubkey(b, ctx, &node.k)
	}

	fn scalar_bytes(_b: &CircuitBuilder, node: &Bip32NodeWires) -> Vec<Wire> {
		node.k_be.clone()
	}

	fn witness_key(_b: &CircuitBuilder, node: &Bip32NodeWires) -> Vec<Wire> {
		node.w.clone()
	}
}

/// Post-Q-day verifier check outside the proof.
pub fn check_keys(st: &Statement) -> bool {
	crate::chain::check_keys::<Bip32Secp>(st)
}

/// Node at `path` from `seed`, with the reference.
pub fn node_at(seed: &[u8], path: &[u32]) -> anyhow::Result<SecpNode> {
	crate::chain::node_at::<Bip32Secp>(seed, path)
}

/// Anchor parent of the BIP32 pruned perf tests: k = 0x01^32,
/// c = 0x02^32 (the parent witness key is not used).
pub fn perf_anchor_parent() -> SecpNode {
	SecpNode { k: [1u8; 32], cc: [2u8; 32], w: [0u8; 32] }
}

pub use crate::chain::anchor_position;
