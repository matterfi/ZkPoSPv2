//! The circuit family shared by the derivation relations of every scheme
//! (SPEC.md, Section 5).
//!
//! A circuit of the family has a fixed shape: a start (the seed, or the
//! parent of the anchor), `hardened` hardened steps, then `normal`
//! non-hardened steps, in the classical or the post-Q-day form.
//!
//! | relation    | start  | hardened | normal | qday |
//! |-------------|--------|----------|--------|------|
//! | hard        | parent | 1        | 0      | no   |
//! | pruned      | parent | 1        | k >= 1 | no   |
//! | full_path   | seed   | p        | t      | no   |
//! | qday_hard   | parent | 1        | 0      | yes  |
//! | qday_pruned | parent | 1        | k >= 1 | yes  |
//! | qday_full   | seed   | p        | t      | yes  |
//!
//! Public values in the circuit:
//! - classical: K_leaf and h_w = Keccak256(w_leaf);
//! - post-Q-day: the scalar of the node after the hardened steps and of every
//!   node after a non-hardened step, the parent public key of every
//!   non-hardened step, and h_w. The verifier checks the public keys against
//!   the scalars outside the proof ([`check_keys`]).
//!
//! The witness is the seed or the parent node, and the indices. The circuit
//! range-checks every index, so a hardened index in a non-hardened position
//! (or the reverse) is rejected.
//!
//! A scheme plugs in with [`SchemeCircuit`].

use std::marker::PhantomData;

use anyhow::{Result, anyhow, bail};
use binius_core::word::Word;
use binius_frontend::{CircuitBuilder, Wire, WitnessFiller};
use zkposp_binius64_gadgets::{assert_bytes_eq, fill_bytes, inout_bytes, keccak_binding, witness_bytes};
use zkposp_binius64_reference::{HARDENED, Scheme, keccak256, relations::qday_check_keys};

use crate::common::{Proof, Relation, Setup};

/// The circuit side of a derivation scheme.
pub trait SchemeCircuit: 'static {
	/// The native reference of the scheme.
	type Ref: Scheme;
	/// Curve constants built once per circuit.
	type Ctx;
	/// A node inside a circuit.
	type Node: Clone;
	/// Length of a public key in bytes.
	const PK_LEN: usize;
	/// Number of 32-byte values of the anchor parent in the witness.
	const PARENT_PARTS: usize;
	/// Whether the scheme has non-hardened derivation (SLIP-10/Ed25519 has none).
	const HAS_NORMAL: bool = true;

	/// Whether a seed of `len` bytes is in the seed domain of the scheme.
	fn seed_len_ok(_len: usize) -> bool {
		true
	}

	fn ctx(b: &CircuitBuilder) -> Self::Ctx;
	/// Root node from a seed of `len` bytes.
	fn root(b: &CircuitBuilder, ctx: &Self::Ctx, seed: &[Wire], len: usize) -> Self::Node;
	/// Anchor parent from its witness parts (32 bytes each); checks the
	/// scalar range.
	fn parent(b: &CircuitBuilder, ctx: &Self::Ctx, parts: &[Vec<Wire>]) -> Self::Node;
	/// The witness parts of a reference node.
	fn parent_values(node: &<Self::Ref as Scheme>::Node) -> Vec<[u8; 32]>;
	/// Range check of an index and its encoding as a byte word.
	fn index(b: &CircuitBuilder, name: &str, x: Wire, hardened: bool) -> Wire;
	fn hardened(b: &CircuitBuilder, ctx: &Self::Ctx, name: &str, p: &Self::Node, x: Wire) -> Self::Node;
	/// Non-hardened child with the parent public key `k_par` given.
	fn normal(b: &CircuitBuilder, ctx: &Self::Ctx, name: &str, p: &Self::Node, k_par: &[Wire], x: Wire) -> Self::Node;
	/// Public key of a node (one scalar multiplication).
	fn pubkey(b: &CircuitBuilder, ctx: &Self::Ctx, node: &Self::Node) -> Vec<Wire>;
	/// The scalar of a node as published by the post-Q-day relations (32 bytes).
	fn scalar_bytes(b: &CircuitBuilder, node: &Self::Node) -> Vec<Wire>;
	/// The witness key of a node (32 bytes).
	fn witness_key(b: &CircuitBuilder, node: &Self::Node) -> Vec<Wire>;
}

/// Where the derivation starts.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Start {
	/// From a seed of `len` bytes (full-path relations).
	Seed { len: usize },
	/// From the parent node of the anchor (hard and pruned relations).
	Parent,
}

/// Shape of a circuit of the family.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Shape {
	pub start: Start,
	pub hardened: usize,
	pub normal: usize,
	pub qday: bool,
}

/// Start of the private input.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum StartWitness<N> {
	Seed(Vec<u8>),
	Parent(N),
}

/// Private input.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ChainWitness<N> {
	pub start: StartWitness<N>,
	/// The hardened indices, then the non-hardened ones.
	pub indices: Vec<u32>,
}

/// Public statement of every relation of the family.
///
/// - `p`, `t`: number of hardened and non-hardened steps proved (for hard and
///   pruned, p = 1: the anchor step).
/// - `k_leaf`: leaf public key. Bound by the circuit in the classical
///   relations; in the post-Q-day relations it is checked by [`check_keys`].
/// - `ns`, `pub_keys`: post-Q-day only (empty otherwise). `ns[0]` is the
///   scalar of the node after the hardened steps, `ns[j]` the scalar after
///   non-hardened step j, `pub_keys[j]` the parent public key of non-hardened
///   step j.
/// - `h_w` = Keccak256(w_leaf).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Statement {
	pub p: u32,
	pub t: u32,
	pub ns: Vec<[u8; 32]>,
	pub pub_keys: Vec<Vec<u8>>,
	pub k_leaf: Vec<u8>,
	pub h_w: [u8; 32],
}

/// The circuit.
pub struct Chain<S: SchemeCircuit> {
	shape: Shape,
	seed: Vec<Wire>,
	parent: Vec<Vec<Wire>>,
	indices: Vec<Wire>,
	ns_pub: Vec<Vec<Wire>>,
	pk_pub: Vec<Vec<Wire>>,
	k_leaf: Vec<Wire>,
	h_w: Vec<Wire>,
	_s: PhantomData<S>,
}

impl<S: SchemeCircuit> Chain<S> {
	pub const fn shape(&self) -> Shape {
		self.shape
	}
}

type RefNode<S> = <<S as SchemeCircuit>::Ref as Scheme>::Node;

impl<S: SchemeCircuit> Relation for Chain<S> {
	type Shape = Shape;
	type Witness = ChainWitness<RefNode<S>>;
	type Statement = Statement;

	fn check_shape(shape: &Shape) -> Result<()> {
		if !S::HAS_NORMAL && shape.normal != 0 {
			bail!("this scheme has no non-hardened derivation");
		}
		if let Start::Seed { len } = shape.start {
			if !S::seed_len_ok(len) {
				bail!("a seed of {len} bytes is not in the seed domain of this scheme");
			}
		}
		Ok(())
	}

	fn build(shape: &Shape, b: &mut CircuitBuilder) -> Self {
		assert!(S::HAS_NORMAL || shape.normal == 0, "this scheme has no non-hardened derivation");
		let b: &CircuitBuilder = b;
		let ctx = S::ctx(b);
		let mut seed = Vec::new();
		let mut parent = Vec::new();
		let mut node = match shape.start {
			Start::Seed { len } => {
				seed = witness_bytes(b, len);
				S::root(b, &ctx, &seed, len)
			}
			Start::Parent => {
				parent = (0..S::PARENT_PARTS).map(|_| witness_bytes(b, 32)).collect();
				S::parent(b, &ctx, &parent)
			}
		};
		let mut indices = Vec::new();
		for i in 0..shape.hardened {
			let x = b.add_witness();
			let name = format!("hardened[{i}]");
			let x4 = S::index(b, &name, x, true);
			node = S::hardened(b, &ctx, &name, &node, x4);
			indices.push(x);
		}
		let mut ns_pub = Vec::new();
		let mut pk_pub = Vec::new();
		if shape.qday {
			let v = inout_bytes(b, 32);
			assert_bytes_eq(b, "ns[0]", &S::scalar_bytes(b, &node), &v);
			ns_pub.push(v);
		}
		for j in 0..shape.normal {
			let x = b.add_witness();
			let name = format!("normal[{j}]");
			let x4 = S::index(b, &name, x, false);
			let k_par = if shape.qday {
				let v = inout_bytes(b, S::PK_LEN);
				pk_pub.push(v.clone());
				v
			} else {
				S::pubkey(b, &ctx, &node)
			};
			node = S::normal(b, &ctx, &name, &node, &k_par, x4);
			indices.push(x);
			if shape.qday {
				let v = inout_bytes(b, 32);
				assert_bytes_eq(b, &format!("ns[{}]", j + 1), &S::scalar_bytes(b, &node), &v);
				ns_pub.push(v);
			}
		}
		let mut k_leaf = Vec::new();
		if !shape.qday {
			k_leaf = inout_bytes(b, S::PK_LEN);
			let k = S::pubkey(b, &ctx, &node);
			assert_bytes_eq(b, "k_leaf", &k, &k_leaf);
		}
		let h_w = inout_bytes(b, 32);
		keccak_binding(b, "h_w", &S::witness_key(b, &node), 32, &h_w);
		Self { shape: *shape, seed, parent, indices, ns_pub, pk_pub, k_leaf, h_w, _s: PhantomData }
	}

	fn statement(&self, wit: &Self::Witness) -> Result<Statement> {
		let s = &self.shape;
		if wit.indices.len() != s.hardened + s.normal {
			bail!("expected {} indices, got {}", s.hardened + s.normal, wit.indices.len());
		}
		let no_key = || anyhow!("the index gives no valid key");
		let mut node = match (&wit.start, s.start) {
			(StartWitness::Seed(seed), Start::Seed { len }) if seed.len() == len => {
				S::Ref::root(seed).ok_or_else(|| anyhow!("invalid seed"))?
			}
			(StartWitness::Parent(n), Start::Parent) => n.clone(),
			_ => bail!("witness does not match the circuit start"),
		};
		for &x in &wit.indices[..s.hardened] {
			if x < HARDENED {
				bail!("index {x:#x} is not hardened");
			}
			node = S::Ref::hardened_child(&node, x).ok_or_else(no_key)?;
		}
		let mut ns = Vec::new();
		let mut pub_keys = Vec::new();
		if s.qday {
			ns.push(S::Ref::scalar(&node));
		}
		for &x in &wit.indices[s.hardened..] {
			if x >= HARDENED {
				bail!("index {x:#x} is hardened");
			}
			let pk = S::Ref::public_key(&node).ok_or_else(no_key)?;
			node = S::Ref::normal_child_with_pk(&node, &pk, x).ok_or_else(no_key)?;
			if s.qday {
				pub_keys.push(pk);
				ns.push(S::Ref::scalar(&node));
			}
		}
		Ok(Statement {
			p: s.hardened as u32,
			t: s.normal as u32,
			ns,
			pub_keys,
			k_leaf: S::Ref::public_key(&node).ok_or_else(no_key)?,
			h_w: keccak256(&S::Ref::witness_key(&node)),
		})
	}

	fn assign_witness(&self, wit: &Self::Witness, f: &mut WitnessFiller<'_>) -> Result<()> {
		if wit.indices.len() != self.indices.len() {
			bail!("wrong number of indices");
		}
		match (&wit.start, self.shape.start) {
			(StartWitness::Seed(seed), Start::Seed { .. }) => {
				if seed.len().div_ceil(8) != self.seed.len() {
					bail!("wrong seed length");
				}
				fill_bytes(f, &self.seed, seed);
			}
			(StartWitness::Parent(n), Start::Parent) => {
				for (w, v) in self.parent.iter().zip(S::parent_values(n)) {
					fill_bytes(f, w, &v);
				}
			}
			_ => bail!("witness does not match the circuit start"),
		}
		for (&wire, &x) in self.indices.iter().zip(&wit.indices) {
			f[wire] = Word(x as u64);
		}
		Ok(())
	}

	fn assign_statement(&self, st: &Statement, f: &mut WitnessFiller<'_>) -> Result<()> {
		let s = &self.shape;
		if st.p as usize != s.hardened || st.t as usize != s.normal {
			bail!("statement shape (p, t) does not match the circuit");
		}
		if st.ns.len() != self.ns_pub.len() || st.pub_keys.len() != self.pk_pub.len() {
			bail!("statement has the wrong number of scalars or public keys");
		}
		if st.pub_keys.iter().any(|k| k.len() != S::PK_LEN) || st.k_leaf.len() != S::PK_LEN {
			bail!("public key of the wrong length");
		}
		for (w, v) in self.ns_pub.iter().zip(&st.ns) {
			fill_bytes(f, w, v);
		}
		for (w, v) in self.pk_pub.iter().zip(&st.pub_keys) {
			fill_bytes(f, w, v);
		}
		if !s.qday {
			fill_bytes(f, &self.k_leaf, &st.k_leaf);
		}
		fill_bytes(f, &self.h_w, &st.h_w);
		Ok(())
	}
}

/// Post-Q-day verifier check outside the proof: `pub_keys[j] = ns[j]·G` and
/// `k_leaf = ns.last()·G`.
pub fn check_keys<S: SchemeCircuit>(st: &Statement) -> bool {
	qday_check_keys::<S::Ref>(&st.ns, &st.pub_keys, &st.k_leaf)
}

/// Complete post-Q-day verification (paper, post-Q-day section): the key
/// checks outside the proof, then the proof. The caller must also check that
/// `statement.k_leaf` is the intended key.
pub fn verify_qday<S: SchemeCircuit>(s: &Setup<Chain<S>>, statement: &Statement, proof: &Proof) -> bool {
	s.relation().shape().qday && check_keys::<S>(statement) && s.verify(statement, proof)
}

// ---------------------------------------------------------------------------
// Inputs of the perf tests: a seed and a full path.
// ---------------------------------------------------------------------------

/// Node at `path` from `seed`, with the reference.
pub fn node_at<S: SchemeCircuit>(seed: &[u8], path: &[u32]) -> Result<RefNode<S>> {
	let mut node = S::Ref::root(seed).ok_or_else(|| anyhow!("invalid seed"))?;
	for &x in path {
		node = if x >= HARDENED { S::Ref::hardened_child(&node, x) } else { S::Ref::normal_child(&node, x) }
			.ok_or_else(|| anyhow!("the index gives no valid key"))?;
	}
	Ok(node)
}

/// Position of the anchor (the last hardened index) of `path`.
pub fn anchor_position(path: &[u32]) -> Result<usize> {
	path.iter().rposition(|&x| x >= HARDENED).ok_or_else(|| anyhow!("path has no hardened index"))
}

/// Number of leading hardened indices of `path` (p); the rest is t.
pub fn hardened_prefix(path: &[u32]) -> usize {
	path.iter().take_while(|&&x| x >= HARDENED).count()
}

/// Shape and witness of the anchor relations (hard, pruned) for the parent
/// `parent` of the anchor and the indices `anchor ‖ suffix`.
pub fn anchor_witness_from_parent<N>(parent: N, indices: &[u32], qday: bool) -> (Shape, ChainWitness<N>) {
	let shape = Shape { start: Start::Parent, hardened: 1, normal: indices.len().saturating_sub(1), qday };
	(shape, ChainWitness { start: StartWitness::Parent(parent), indices: indices.to_vec() })
}

/// Shape and witness of the anchor relations for `path` from `seed`.
pub fn anchor_witness<S: SchemeCircuit>(seed: &[u8], path: &[u32], qday: bool) -> Result<(Shape, ChainWitness<RefNode<S>>)> {
	let a = anchor_position(path)?;
	let parent = node_at::<S>(seed, &path[..a])?;
	Ok(anchor_witness_from_parent(parent, &path[a..], qday))
}

/// Shape and witness of the full-path relations for `path`.
pub fn full_witness<N>(seed: &[u8], path: &[u32], qday: bool) -> (Shape, ChainWitness<N>) {
	let p = hardened_prefix(path);
	let shape = Shape { start: Start::Seed { len: seed.len() }, hardened: p, normal: path.len() - p, qday };
	(shape, ChainWitness { start: StartWitness::Seed(seed.to_vec()), indices: path.to_vec() })
}

/// Prove with a setup whose shape must be the one of the witness.
pub fn prove_shape<S: SchemeCircuit>(
	s: &Setup<Chain<S>>,
	shape: Shape,
	wit: &ChainWitness<RefNode<S>>,
) -> Result<(Statement, Proof)> {
	if s.relation().shape() != shape {
		bail!("setup shape {:?} does not match the path shape {shape:?}", s.relation().shape());
	}
	s.prove(wit)
}
