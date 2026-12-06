//! QBIP32 derivation steps on Ed25519 (SPEC.md, Sections 4 and 5).
//!
//!   root:      (T_S || T_W || T_C) = HASH768(seed, "QBIP-32: ed25519")
//!              NS = T_S with bits 0, 1, 2, 253, 255 cleared and bit 254 set
//!              NW = T_W, NC = T_C
//!   hardened:  (T_S || T_W || T_C) = HASH768(NC, NS || NW || <x>_4)
//!              T_S[0..28] != 0, T_W != 0
//!              NS' = NS + 8·T_S[0..28] (integer, no overflow), NS' mod l != 0
//!              NW' = NW + T_W mod 2^256, NC' = T_C
//!   normal:    (T_S || T_W || T_C) = HASH768(NC, K || <x>_4), K = NS·B compressed
//!              NS' as above, NW' = SHA256(NW || <x>_4), NC' = T_C
//!
//! NS, NW, NC are little-endian in the HASH768 inputs (so their byte words are
//! their limbs). NW is big-endian in the SHA-256 input and in the witness key,
//! as in the reference. `<x>_4` is big-endian.
//!
//! Domain of NS: a multiple of 8 with NS mod l != 0. The root is clamped and
//! the update adds a multiple of 8, so only the anchor parent needs the
//! multiple-of-8 check. The seed has 32 bytes or more.
//!
//! The QBIP-32 specification re-hashes a rejected tweak
//! (T := HASH768(NC, T)), and checks NS' mod l != 0 only at non-hardened
//! steps. The circuits prove only the first attempt and check NS' mod l != 0
//! at every step. Both differences happen with negligible probability, and
//! such a node has no proof.

use binius_circuits::bignum::{self, BigUint, biguint_eq};
use binius_frontend::{CircuitBuilder, Wire};

use crate::{
	be_bytes_to_biguint, biguint_to_be_bytes, const_bytes,
	ed25519::{Ed25519, mul8_low28},
	hash768,
	secp256k1::{add_mod_2_256, sha256_bytes},
	xor_bytes_at,
};

/// Domain-separation string of the root.
pub const ROOT_TAG: &[u8] = b"QBIP-32: ed25519";

/// Length of a compressed Ed25519 public key.
pub const PK_LEN: usize = 32;

/// The group order l, as 4 little-endian 64-bit limbs.
pub const L_LIMBS_LE: [u64; 4] = [0x5812_631A_5CF5_D3ED, 0x14DE_F9DE_A2F7_9CD6, 0, 0x1000_0000_0000_0000];

/// A QBIP32-Ed25519 node inside a circuit. All values are 4-limb `BigUint`s
/// (equal to the byte words of their little-endian encoding).
#[derive(Clone)]
pub struct QEdNodeWires {
	pub ns: BigUint,
	pub nw: BigUint,
	pub nc: Vec<Wire>,
}

fn big(words: &[Wire]) -> BigUint {
	BigUint { limbs: words.to_vec() }
}

/// Assert NS mod l != 0. Since NS < 2^256 < 16·l, this is NS != j·l for
/// j = 0..15.
pub fn assert_not_multiple_of_l(b: &CircuitBuilder, name: &str, ns: &BigUint) {
	for j in 0..16u128 {
		let mut carry = 0u128;
		let mut limbs = [0u64; 4];
		for i in 0..4 {
			let v = (L_LIMBS_LE[i] as u128) * j + carry;
			limbs[i] = v as u64;
			carry = v >> 64;
		}
		assert_eq!(carry, 0);
		let c = BigUint { limbs: limbs.iter().map(|&v| b.add_constant_64(v)).collect() };
		b.assert_false(format!("{name} != {j}·l"), biguint_eq(b, ns, &c));
	}
}

/// Minimum length of a QBIP32 seed in bytes (256 bits).
pub const MIN_SEED_LEN: usize = 32;

/// Root node from a seed of `len >= 32` bytes.
pub fn root(b: &CircuitBuilder, seed: &[Wire], len: usize) -> QEdNodeWires {
	assert!(len >= MIN_SEED_LEN, "QBIP32 seeds have 32 bytes or more");
	let tag = const_bytes(b, ROOT_TAG);
	let t = hash768(b, seed, len, &tag, ROOT_TAG.len());
	// Clear bits 0, 1, 2 (limb 0) and bits 253, 255 (bits 61, 63 of limb 3);
	// set bit 254 (bit 62 of limb 3).
	let l0 = b.band(t[0], b.add_constant_64(!7u64));
	let l3 = b.bxor(b.band(t[3], b.add_constant_64(0x1FFF_FFFF_FFFF_FFFF)), b.add_constant_64(1 << 62));
	QEdNodeWires { ns: big(&[l0, t[1], t[2], l3]), nw: big(&t[4..8]), nc: t[8..12].to_vec() }
}

/// Anchor parent from NS, NW, NC (byte words, little-endian); asserts that
/// NS is a multiple of 8 and NS mod l != 0.
pub fn parent(b: &CircuitBuilder, ns: &[Wire], nw: &[Wire], nc: &[Wire]) -> QEdNodeWires {
	let ns = big(ns);
	b.assert_zero("parent.NS multiple of 8", b.band(ns.limbs[0], b.add_constant_64(7)));
	assert_not_multiple_of_l(b, "parent.NS", &ns);
	QEdNodeWires { ns, nw: big(nw), nc: nc.to_vec() }
}

/// NS + 8·T_S[0..28] as an integer: the final carry must be zero. Also the
/// tweak acceptance checks of the specification: T_S[0..28] != 0 and
/// T_W != 0 (`t` holds T_S in words 0..4 and T_W in words 4..8).
fn child_scalar(b: &CircuitBuilder, name: &str, ns: &BigUint, t: &[Wire]) -> BigUint {
	let ts28 = [t[0], t[1], t[2], b.band(t[3], b.add_constant_64(0xFFFF_FFFF))];
	crate::assert_nonzero_words(b, &format!("{name}.T_S[0..28]"), &ts28);
	crate::assert_nonzero_words(b, &format!("{name}.T_W"), &t[4..8]);
	let ns = bignum::add(b, ns, &mul8_low28(b, &t[0..4]));
	assert_not_multiple_of_l(b, &format!("{name}.NS"), &ns);
	ns
}

/// Hardened child. `x4` is `<x>_4` (big-endian) as a byte word.
pub fn hardened_child(b: &CircuitBuilder, name: &str, p: &QEdNodeWires, x4: Wire) -> QEdNodeWires {
	let mut data = const_bytes(b, &[0u8; 72]);
	xor_bytes_at(b, &mut data, 0, &p.ns.limbs, 32);
	xor_bytes_at(b, &mut data, 32, &p.nw.limbs, 32);
	xor_bytes_at(b, &mut data, 64, &[x4], 4);
	let t = hash768(b, &p.nc, 32, &data, 68);
	let ns = child_scalar(b, name, &p.ns, &t);
	let nw = add_mod_2_256(b, &p.nw, &big(&t[4..8]));
	QEdNodeWires { ns, nw, nc: t[8..12].to_vec() }
}

/// Non-hardened child with the parent public key `k_par` (4 byte words)
/// given.
pub fn normal_child(b: &CircuitBuilder, name: &str, p: &QEdNodeWires, k_par: &[Wire], x4: Wire) -> QEdNodeWires {
	let mut data = const_bytes(b, &[0u8; 40]);
	xor_bytes_at(b, &mut data, 0, k_par, PK_LEN);
	xor_bytes_at(b, &mut data, PK_LEN, &[x4], 4);
	let t = hash768(b, &p.nc, 32, &data, PK_LEN + 4);
	let ns = child_scalar(b, name, &p.ns, &t);
	// NW' = SHA256(NW_be || <x>_4), read back as a big-endian integer.
	let mut msg = const_bytes(b, &[0u8; 40]);
	xor_bytes_at(b, &mut msg, 0, &biguint_to_be_bytes(b, &p.nw), 32);
	xor_bytes_at(b, &mut msg, 32, &[x4], 4);
	let nw = be_bytes_to_biguint(b, &sha256_bytes(b, &msg, 36));
	QEdNodeWires { ns, nw, nc: t[8..12].to_vec() }
}

/// Compressed public key NS·B.
pub fn pubkey(b: &CircuitBuilder, ed: &Ed25519, node: &QEdNodeWires) -> Vec<Wire> {
	let pt = ed.mul_base(b, &node.ns);
	ed.compress(b, &pt)
}

/// Witness key: NW, big-endian.
pub fn witness_key(b: &CircuitBuilder, node: &QEdNodeWires) -> Vec<Wire> {
	biguint_to_be_bytes(b, &node.nw)
}

#[cfg(test)]
mod tests {
	use super::*;
	use crate::{assert_bytes_eq, fill_bytes, inout_bytes, witness_bytes};

	/// Circuit: parent NS (checked as an anchor parent), tweak T_S, public
	/// child NS = NS + 8·T_S[0..28], with T_W = 0x05^32. Returns whether the
	/// witness is accepted.
	fn child_case(ns: [u8; 32], ts: [u8; 32], child: [u8; 32]) -> bool {
		child_case_tw(ns, ts, [5u8; 32], child)
	}

	fn child_case_tw(ns: [u8; 32], ts: [u8; 32], tw: [u8; 32], child: [u8; 32]) -> bool {
		let b = CircuitBuilder::new();
		let nsw = witness_bytes(&b, 32);
		let tsw = witness_bytes(&b, 32);
		let tww = witness_bytes(&b, 32);
		let zero = const_bytes(&b, &[0u8; 32]);
		let p = parent(&b, &nsw, &zero, &zero);
		let t = [tsw.clone(), tww.clone()].concat();
		let c = child_scalar(&b, "child", &p.ns, &t);
		let e = inout_bytes(&b, 32);
		assert_bytes_eq(&b, "child.NS", &c.limbs, &e);
		let circuit = b.build();
		let mut f = circuit.new_witness_filler();
		fill_bytes(&mut f, &nsw, &ns);
		fill_bytes(&mut f, &tsw, &ts);
		fill_bytes(&mut f, &tww, &tw);
		fill_bytes(&mut f, &e, &child);
		if circuit.populate_wire_witness(&mut f).is_err() {
			return false;
		}
		circuit.constraint_system().verify(&f.into_value_vec()).is_ok()
	}

	/// (a + 8·t[0..28]) mod 2^256, little-endian.
	fn wrap_add(a: &[u8; 32], t: &[u8; 32]) -> [u8; 32] {
		let mut t8 = [0u8; 32];
		let mut carry = 0u16;
		for i in 0..32 {
			let v = (((if i < 28 { t[i] } else { 0 }) as u16) << 3) | carry;
			t8[i] = v as u8;
			carry = v >> 8;
		}
		let mut r = [0u8; 32];
		let mut carry = 0u16;
		for i in 0..32 {
			let v = a[i] as u16 + t8[i] as u16 + carry;
			r[i] = v as u8;
			carry = v >> 8;
		}
		r
	}

	#[test]
	fn honest_child_accepted() {
		let ns = [8u8; 32];
		let ts = [3u8; 32];
		assert!(child_case(ns, ts, wrap_add(&ns, &ts)));
	}

	/// Tweak checks of the specification: T_S[0..28] != 0 and T_W != 0.
	#[test]
	fn zero_tweak_parts_rejected() {
		let ns = [8u8; 32];
		// T_S with only bytes 28..32 set: T_S[0..28] = 0.
		let mut ts = [0u8; 32];
		ts[28..].copy_from_slice(&[1, 2, 3, 4]);
		assert!(!child_case(ns, ts, wrap_add(&ns, &ts)), "T_S[0..28] = 0 accepted");
		ts[0] = 1;
		assert!(child_case(ns, ts, wrap_add(&ns, &ts)));
		assert!(!child_case_tw(ns, ts, [0u8; 32], wrap_add(&ns, &ts)), "T_W = 0 accepted");
		let mut tw = [0u8; 32];
		tw[31] = 0x80;
		assert!(child_case_tw(ns, ts, tw, wrap_add(&ns, &ts)));
	}

	#[test]
	fn parent_not_multiple_of_8_rejected() {
		let ts = [3u8; 32];
		for bit in 0..3 {
			let mut ns = [8u8; 32];
			ns[0] |= 1 << bit;
			assert!(!child_case(ns, ts, wrap_add(&ns, &ts)), "low bit {bit} accepted");
		}
	}

	#[test]
	fn overflowing_child_rejected() {
		// 2^256 - 8 is a multiple of 8 and not a multiple of l.
		let mut ns = [0xffu8; 32];
		ns[0] = 0xf8;
		let mut ts = [0u8; 32];
		ts[0] = 1;
		// The wrapped value would be 0 mod 2^256: the circuit must reject it
		// because of the carry, not of its value.
		assert!(!child_case(ns, ts, wrap_add(&ns, &ts)), "wrapped child accepted");
		// Boundary without overflow: (2^256 - 16) + 8 = 2^256 - 8.
		let mut below = ns;
		below[0] = 0xf0;
		assert!(child_case(below, ts, ns), "boundary rejected");
		// A larger wrapped value that is not a multiple of l.
		let mut ts = [0u8; 32];
		ts[0] = 9;
		assert!(!child_case(ns, ts, wrap_add(&ns, &ts)), "wrapped child accepted");
	}
}
