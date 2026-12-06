//! SLIP-0010 Ed25519: the four derivation relations (SPEC.md, Section 5).
//! The scheme is hardened only, so it has no pruned relation. The circuit
//! family is [`crate::chain`]; this module gives the SLIP-10 steps.
//!
//! Anchor parent witness: (kL, c), 32 bytes each. Witness key: the chain code
//! c. Index encoding: `ser32(i)` big-endian. Published post-Q-day scalars:
//! the signing scalars a = clamp(SHA512(kL)[:32]) (RFC 8032), not kL.

pub mod full_path;
pub mod hard;
pub mod qday;

use binius_frontend::{CircuitBuilder, Wire};
use zkposp_binius64_gadgets::{
	ed25519::Ed25519,
	secp256k1::index_bytes,
	slip10_ed25519::{PK_LEN, SlipNodeWires, hardened_child, parent, pubkey, root, signing_scalar},
};
use zkposp_binius64_reference::{Slip10Ed25519, SlipNode};

use crate::chain::SchemeCircuit;
pub use crate::chain::{ChainWitness, Shape, Start, StartWitness, Statement};

/// SLIP-10-Ed25519 in the circuit family.
pub struct Slip10Ed;

impl SchemeCircuit for Slip10Ed {
	type Ref = Slip10Ed25519;
	type Ctx = Ed25519;
	type Node = SlipNodeWires;
	const PK_LEN: usize = PK_LEN;
	const PARENT_PARTS: usize = 2;
	const HAS_NORMAL: bool = false;

	fn ctx(b: &CircuitBuilder) -> Ed25519 {
		Ed25519::new(b)
	}

	/// SLIP-10 seeds have 16 to 64 bytes.
	fn seed_len_ok(len: usize) -> bool {
		(16..=64).contains(&len)
	}

	fn root(b: &CircuitBuilder, _ctx: &Ed25519, seed: &[Wire], len: usize) -> SlipNodeWires {
		root(b, seed, len)
	}

	fn parent(b: &CircuitBuilder, _ctx: &Ed25519, parts: &[Vec<Wire>]) -> SlipNodeWires {
		parent(b, &parts[0], &parts[1])
	}

	fn parent_values(n: &SlipNode) -> Vec<[u8; 32]> {
		vec![n.kl, n.c]
	}

	fn index(b: &CircuitBuilder, name: &str, x: Wire, hardened: bool) -> Wire {
		index_bytes(b, name, x, hardened)
	}

	fn hardened(b: &CircuitBuilder, _ctx: &Ed25519, _name: &str, p: &SlipNodeWires, x: Wire) -> SlipNodeWires {
		hardened_child(b, p, x)
	}

	fn normal(_b: &CircuitBuilder, _ctx: &Ed25519, _name: &str, _p: &SlipNodeWires, _k: &[Wire], _x: Wire) -> SlipNodeWires {
		unreachable!("SLIP-10/Ed25519 has no non-hardened derivation")
	}

	fn pubkey(b: &CircuitBuilder, ctx: &Ed25519, node: &SlipNodeWires) -> Vec<Wire> {
		pubkey(b, ctx, node)
	}

	/// The signing scalar a = clamp(SHA512(kL)[:32]); SHA-512 and the
	/// clamping are in the circuit.
	fn scalar_bytes(b: &CircuitBuilder, node: &SlipNodeWires) -> Vec<Wire> {
		signing_scalar(b, node).limbs
	}

	fn witness_key(_b: &CircuitBuilder, node: &SlipNodeWires) -> Vec<Wire> {
		node.c.clone()
	}
}

/// Post-Q-day verifier check outside the proof (here only that K_leaf is
/// a·B for the published signing scalar a).
pub fn check_keys(st: &Statement) -> bool {
	crate::chain::check_keys::<Slip10Ed>(st)
}

/// Node at `path` from `seed`, with the reference.
pub fn node_at(seed: &[u8], path: &[u32]) -> anyhow::Result<SlipNode> {
	crate::chain::node_at::<Slip10Ed>(seed, path)
}

pub use crate::chain::anchor_position;
