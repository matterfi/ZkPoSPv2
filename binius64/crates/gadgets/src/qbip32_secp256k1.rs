//! QBIP32 derivation steps on secp256k1 (SPEC.md, Sections 4 and 5).
//!
//!   root:      (T_S || T_W || T_C) = HASH768(seed, "QBIP-32: secp256k1")
//!              NS = T_S with 0 < NS < n, NW = T_W, NC = T_C
//!   hardened:  (T_S || T_W || T_C) = HASH768(NC, NS || NW || <x>_4)
//!              0 < T_S < n, T_W != 0, NS' = NS + T_S mod n != 0,
//!              NW' = NW + T_W mod 2^256, NC' = T_C
//!   normal:    (T_S || T_W || T_C) = HASH768(NC, K || <x>_4), K = NS·G compressed
//!              0 < T_S < n, T_W != 0, NS' = NS + T_S mod n != 0,
//!              NW' = SHA256(NW || <x>_4), NC' = T_C
//!
//! All values are 32-byte big-endian. The seed has 32 bytes or more.
//! The QBIP-32 specification retries when a root or a tweak is rejected
//! (S := N, T := HASH768(NC, T)). The circuits prove only the first
//! attempt: a retry happens with probability about 2^-127 per node, and such
//! a node has no proof.

use binius_circuits::{bignum::BigUint, secp256k1::Secp256k1};
use binius_frontend::{CircuitBuilder, Wire};

use crate::{
	HASH768_WORDS, be_bytes_to_biguint, biguint_to_be_bytes, const_bytes, hash768,
	secp256k1::{PK_LEN, add_mod_2_256, assert_valid_scalar, sha256_bytes},
	xor_bytes_at,
};

/// Domain-separation string of the root.
pub const ROOT_TAG: &[u8] = b"QBIP-32: secp256k1";

/// A QBIP32 node inside a circuit.
#[derive(Clone)]
pub struct QNodeWires {
	/// NS as byte words (32 bytes, big-endian).
	pub ns_be: Vec<Wire>,
	/// NS as a `BigUint` (equal to `ns_be`).
	pub ns: BigUint,
	/// NW as byte words (32 bytes, big-endian).
	pub nw: Vec<Wire>,
	/// NC as byte words (32 bytes, big-endian).
	pub nc: Vec<Wire>,
}

impl QNodeWires {
	/// A node from byte words; asserts 0 < NS < n.
	pub fn from_bytes(b: &CircuitBuilder, name: &str, ns_be: Vec<Wire>, nw: Vec<Wire>, nc: Vec<Wire>) -> Self {
		let ns = be_bytes_to_biguint(b, &ns_be);
		assert_valid_scalar(b, &format!("{name}.NS"), &ns);
		Self { ns_be, ns, nw, nc }
	}
}

/// Minimum length of a QBIP32 seed in bytes (256 bits).
pub const MIN_SEED_LEN: usize = 32;

/// Root node from a seed of `seed_len >= 32` bytes.
pub fn root(b: &CircuitBuilder, seed: &[Wire], seed_len: usize) -> QNodeWires {
	assert!(seed_len >= MIN_SEED_LEN, "QBIP32 seeds have 32 bytes or more");
	let tag = const_bytes(b, ROOT_TAG);
	let t = hash768(b, seed, seed_len, &tag, ROOT_TAG.len());
	QNodeWires::from_bytes(b, "root", t[0..4].to_vec(), t[4..8].to_vec(), t[8..12].to_vec())
}

/// NS' = NS + T_S mod n, with the tweak acceptance checks of the
/// specification: 0 < T_S < n, T_W != 0, and NS' != 0.
fn child_scalar(b: &CircuitBuilder, curve: &Secp256k1, name: &str, ns: &BigUint, t: &[Wire; HASH768_WORDS]) -> (Vec<Wire>, BigUint) {
	let ts = be_bytes_to_biguint(b, &t[0..4]);
	assert_valid_scalar(b, &format!("{name}.T_S"), &ts);
	crate::assert_nonzero_words(b, &format!("{name}.T_W"), &t[4..8]);
	let ns_child = curve.f_scalar().add(b, ns, &ts);
	b.assert_false(format!("{name}.NS != 0"), ns_child.is_zero(b));
	(biguint_to_be_bytes(b, &ns_child), ns_child)
}

/// Hardened child. `x4` is `<x>_4` as a byte word (see
/// [`crate::secp256k1::index_bytes`]).
pub fn hardened_child(b: &CircuitBuilder, curve: &Secp256k1, name: &str, p: &QNodeWires, x4: Wire) -> QNodeWires {
	// data = NS || NW || <x>_4 (68 bytes)
	let mut data = const_bytes(b, &[0u8; 72]);
	xor_bytes_at(b, &mut data, 0, &p.ns_be, 32);
	xor_bytes_at(b, &mut data, 32, &p.nw, 32);
	xor_bytes_at(b, &mut data, 64, &[x4], 4);
	let t = hash768(b, &p.nc, 32, &data, 68);
	let (ns_be, ns) = child_scalar(b, curve, name, &p.ns, &t);
	let nw_par = be_bytes_to_biguint(b, &p.nw);
	let tw = be_bytes_to_biguint(b, &t[4..8]);
	let nw = biguint_to_be_bytes(b, &add_mod_2_256(b, &nw_par, &tw));
	QNodeWires { ns_be, ns, nw, nc: t[8..12].to_vec() }
}

/// Non-hardened child, with the parent public key `k_par` (5 byte words,
/// 33 bytes) given. The caller links `k_par` to NS_par: computed in the
/// circuit (classical relations) or public (post-Q-day relations).
pub fn normal_child(b: &CircuitBuilder, curve: &Secp256k1, name: &str, p: &QNodeWires, k_par: &[Wire], x4: Wire) -> QNodeWires {
	// data = K || <x>_4 (37 bytes)
	let mut data = const_bytes(b, &[0u8; 40]);
	xor_bytes_at(b, &mut data, 0, k_par, PK_LEN);
	xor_bytes_at(b, &mut data, PK_LEN, &[x4], 4);
	let t = hash768(b, &p.nc, 32, &data, PK_LEN + 4);
	let (ns_be, ns) = child_scalar(b, curve, name, &p.ns, &t);
	// NW' = SHA256(NW || <x>_4)
	let mut msg = const_bytes(b, &[0u8; 40]);
	xor_bytes_at(b, &mut msg, 0, &p.nw, 32);
	xor_bytes_at(b, &mut msg, 32, &[x4], 4);
	let nw = sha256_bytes(b, &msg, 36);
	QNodeWires { ns_be, ns, nw, nc: t[8..12].to_vec() }
}
