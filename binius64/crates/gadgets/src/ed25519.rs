//! Ed25519 gadgets: arithmetic over
//! p = 2^255 - 19, fixed-base scalar multiplication by the base point B, and
//! point compression.
//!
//! Curve: -x^2 + y^2 = 1 + d x^2 y^2, d = -121665/121666 (twisted Edwards,
//! a = -1). The group of B has prime order l.
//!
//! Fixed-base scalar multiplication k·B, for any 256-bit integer k:
//! k = sum_i k_i 16^i with 4-bit windows k_i (64 windows). The table
//! T[i][j] = j·16^i·B is computed natively and holds constants. The circuit
//! selects T[i][k_i] with a multiplexer and adds it to an accumulator in
//! extended coordinates (X:Y:Z:T) with the complete mixed addition of
//! Hisil–Wong–Carter–Dawson (7 field multiplications). Since B has order l,
//! k·B = (k mod l)·B, so the scalar is never reduced.
//!
//! Table points are stored in the form (y - x, y + x, 2d·x·y).
//!
//! Encodings are little-endian, so a 32-byte encoding as byte words is the
//! 4-limb `BigUint` itself.
//!
//! The Binius64 field gadget needs a modulus 2^(64m) - c, so the arithmetic is
//! done modulo 2p = 2^256 - 38; every value is then correct modulo p. The
//! affine coordinates are the only values that must be canonical: x = X/Z is
//! given by a hint with 0 <= x < p, and the circuit checks x·Z = X modulo p
//! (the difference modulo 2p is 0 or p).

use std::sync::OnceLock;

use binius_circuits::{
	bignum::{BigUint, ModDivideHint, PseudoMersennePrimeField, biguint_eq, biguint_lt},
	multiplexer::multi_wire_multiplex,
};
use binius_frontend::{CircuitBuilder, Wire};
use num_bigint::BigUint as Nat;

/// Number of 4-bit windows of a 256-bit scalar.
const WINDOWS: usize = 64;
/// Entries per window.
const ENTRIES: usize = 16;

// ---------------------------------------------------------------------------
// Native arithmetic (table generation and tests)
// ---------------------------------------------------------------------------

fn p() -> Nat {
	(Nat::from(1u8) << 255usize) - Nat::from(19u8)
}

fn inv(a: &Nat) -> Nat {
	a.modpow(&(p() - Nat::from(2u8)), &p())
}

fn sub_mod(a: &Nat, b: &Nat) -> Nat {
	let p = p();
	(a + &p - (b % &p)) % &p
}

fn d() -> Nat {
	let p = p();
	sub_mod(&Nat::ZERO, &(Nat::from(121_665u32) * inv(&Nat::from(121_666u32)) % &p))
}

/// The base point B in affine coordinates.
pub fn base_point() -> (Nat, Nat) {
	let x = Nat::parse_bytes(
		b"15112221349535400772501151409588531511454012693041857206046113283949847762202",
		10,
	)
	.unwrap();
	let y = Nat::parse_bytes(
		b"46316835694926478169428394003475163141307993866256225615783033603165251855960",
		10,
	)
	.unwrap();
	(x, y)
}

/// Affine addition (complete for a = -1 and non-square d).
pub fn add_affine(a: &(Nat, Nat), b: &(Nat, Nat)) -> (Nat, Nat) {
	let p = p();
	let (x1, y1) = a;
	let (x2, y2) = b;
	let t = d() * x1 * x2 % &p * y1 % &p * y2 % &p;
	let x3 = (x1 * y2 + y1 * x2) % &p * inv(&((Nat::from(1u8) + &t) % &p)) % &p;
	let y3 = (y1 * y2 + x1 * x2) % &p * inv(&sub_mod(&Nat::from(1u8), &t)) % &p;
	(x3, y3)
}

fn identity() -> (Nat, Nat) {
	(Nat::ZERO, Nat::from(1u8))
}

/// Compressed encoding of an affine point: y little-endian, bit 255 = x mod 2.
pub fn compress_native(pt: &(Nat, Nat)) -> [u8; 32] {
	let mut out = [0u8; 32];
	let y = pt.1.to_bytes_le();
	out[..y.len()].copy_from_slice(&y);
	if pt.0.bit(0) {
		out[31] |= 0x80;
	}
	out
}

/// Native k·B for a little-endian 256-bit k (double and add).
pub fn mul_base_native(k_le: &[u8; 32]) -> (Nat, Nat) {
	let k = Nat::from_bytes_le(k_le);
	let mut acc = identity();
	let mut pow = base_point();
	for i in 0..256 {
		if k.bit(i) {
			acc = add_affine(&acc, &pow);
		}
		pow = add_affine(&pow, &pow);
	}
	acc
}

fn limbs(n: &Nat) -> [u64; 4] {
	let mut v = n.to_u64_digits();
	v.resize(4, 0);
	[v[0], v[1], v[2], v[3]]
}

/// Table in precomputed form, as limbs: `[window][entry] = (y-x, y+x, 2d·x·y)`.
fn table() -> &'static Vec<Vec<[[u64; 4]; 3]>> {
	static TABLE: OnceLock<Vec<Vec<[[u64; 4]; 3]>>> = OnceLock::new();
	TABLE.get_or_init(|| {
		let p = p();
		let d2 = d() * Nat::from(2u8) % &p;
		let mut out = Vec::with_capacity(WINDOWS);
		let mut base = base_point(); // 16^i · B
		for _ in 0..WINDOWS {
			let mut row = Vec::with_capacity(ENTRIES);
			let mut pt = identity();
			for _ in 0..ENTRIES {
				let (x, y) = &pt;
				row.push([
					limbs(&sub_mod(y, x)),
					limbs(&((x + y) % &p)),
					limbs(&(&d2 * x % &p * y % &p)),
				]);
				pt = add_affine(&pt, &base);
			}
			out.push(row);
			// base <- 16 · base
			for _ in 0..4 {
				base = add_affine(&base, &base);
			}
		}
		out
	})
}

// ---------------------------------------------------------------------------
// Circuit
// ---------------------------------------------------------------------------

/// Arithmetic modulo 2p = 2^256 - 38 and the constant p.
pub struct Ed25519 {
	pub fp: PseudoMersennePrimeField,
	p: BigUint,
}

/// A point in extended coordinates (X:Y:Z:T), x = X/Z, y = Y/Z, xy = T/Z.
#[derive(Clone)]
pub struct Extended {
	pub x: BigUint,
	pub y: BigUint,
	pub z: BigUint,
	pub t: BigUint,
}

/// An affine point.
#[derive(Clone)]
pub struct Affine {
	pub x: BigUint,
	pub y: BigUint,
}

fn constant(b: &CircuitBuilder, l: &[u64; 4]) -> BigUint {
	BigUint { limbs: l.iter().map(|&v| b.add_constant_64(v)).collect() }
}

impl Ed25519 {
	pub fn new(b: &CircuitBuilder) -> Self {
		Self { fp: PseudoMersennePrimeField::new(b, 256, &[38]), p: constant(b, &limbs(&p())) }
	}

	/// The canonical value of num/z modulo p (0 <= result < p).
	fn canonical_div(&self, b: &CircuitBuilder, name: &str, num: &BigUint, z: &BigUint) -> BigUint {
		let (_q, s) = ModDivideHint::call(b, &num.limbs, &z.limbs, &self.p.limbs);
		let s = BigUint { limbs: s };
		b.assert_true(format!("{name} < p"), biguint_lt(b, &s, &self.p));
		let diff = self.fp.sub(b, &self.fp.mul(b, &s, z), num);
		let ok = b.bor(diff.is_zero(b), biguint_eq(b, &diff, &self.p));
		b.assert_true(format!("{name}·Z = num mod p"), ok);
		s
	}

	/// Mixed addition of an extended point and a table point (y-x, y+x, 2dxy).
	fn add_mixed(&self, b: &CircuitBuilder, p: &Extended, q: &[BigUint; 3]) -> Extended {
		let f = &self.fp;
		let a = f.mul(b, &f.sub(b, &p.y, &p.x), &q[0]);
		let bb = f.mul(b, &f.add(b, &p.y, &p.x), &q[1]);
		let c = f.mul(b, &p.t, &q[2]);
		let d = f.add(b, &p.z, &p.z);
		let e = f.sub(b, &bb, &a);
		let ff = f.sub(b, &d, &c);
		let g = f.add(b, &d, &c);
		let h = f.add(b, &bb, &a);
		Extended { x: f.mul(b, &e, &ff), y: f.mul(b, &g, &h), z: f.mul(b, &ff, &g), t: f.mul(b, &e, &h) }
	}

	/// k·B for a 256-bit scalar k (4 little-endian limbs, any value).
	pub fn mul_base(&self, b: &CircuitBuilder, k: &BigUint) -> Affine {
		assert_eq!(k.limbs.len(), 4);
		let tab = table();
		let zero = constant(b, &[0; 4]);
		let one = constant(b, &[1, 0, 0, 0]);
		let mut acc = Extended { x: zero.clone(), y: one.clone(), z: one, t: zero };
		for (i, row) in tab.iter().enumerate() {
			let sel = b.shr(k.limbs[i / 16], (4 * (i % 16)) as u32);
			let groups: Vec<Vec<Wire>> = row
				.iter()
				.map(|e| e.iter().flat_map(|l| l.iter().map(|&v| b.add_constant_64(v))).collect())
				.collect();
			let refs: Vec<&[Wire]> = groups.iter().map(Vec::as_slice).collect();
			let q = multi_wire_multiplex(b, &refs, sel);
			let q = [
				BigUint { limbs: q[0..4].to_vec() },
				BigUint { limbs: q[4..8].to_vec() },
				BigUint { limbs: q[8..12].to_vec() },
			];
			acc = self.add_mixed(b, &acc, &q);
		}
		Affine {
			x: self.canonical_div(b, "x", &acc.x, &acc.z),
			y: self.canonical_div(b, "y", &acc.y, &acc.z),
		}
	}

	/// Compressed encoding as 4 byte words (32 bytes).
	pub fn compress(&self, b: &CircuitBuilder, pt: &Affine) -> Vec<Wire> {
		let sign = b.shl(pt.x.limbs[0], 63);
		let mut out = pt.y.limbs.clone();
		out[3] = b.bxor(out[3], sign);
		out
	}

	/// MSB-boolean: the point is the identity (0, 1).
	pub fn is_identity(&self, b: &CircuitBuilder, pt: &Affine) -> Wire {
		let zero = constant(b, &[0; 4]);
		let one = constant(b, &[1, 0, 0, 0]);
		b.band(biguint_eq(b, &pt.x, &zero), biguint_eq(b, &pt.y, &one))
	}
}

// ---------------------------------------------------------------------------
// Scalar helpers of the Ed25519 derivation schemes
// ---------------------------------------------------------------------------

/// 8·Z_L as a 4-limb `BigUint`, where Z_L is the first 28 bytes of the
/// 32-byte little-endian string `z` (4 byte words). The result has at most
/// 227 bits.
pub fn mul8_low28(b: &CircuitBuilder, z: &[Wire]) -> BigUint {
	assert_eq!(z.len(), 4);
	let l3 = b.band(z[3], b.add_constant_64(0xFFFF_FFFF));
	let l = [z[0], z[1], z[2], l3];
	let limbs = (0..4)
		.map(|i| {
			let hi = b.shl(l[i], 3);
			if i == 0 { hi } else { b.bxor(hi, b.shr(l[i - 1], 61)) }
		})
		.collect();
	BigUint { limbs }
}

/// Range check of a derivation index held in the low 32 bits of `x`, and its
/// 4-byte little-endian encoding as a byte word (BIP32-Ed25519).
pub fn index_bytes_le(b: &CircuitBuilder, name: &str, x: Wire, hardened: bool) -> Wire {
	let high = b.band(x, b.add_constant_64(0xFFFF_FFFF_8000_0000));
	if hardened {
		b.assert_eq(format!("{name} hardened"), high, b.add_constant_64(0x8000_0000));
	} else {
		b.assert_zero(format!("{name} non-hardened"), high);
	}
	x
}

#[cfg(test)]
mod tests {
	use curve25519_dalek::{constants::ED25519_BASEPOINT_POINT, scalar::Scalar};

	use binius_core::word::Word;

	use super::*;
	use crate::{assert_bytes_eq, fill_bytes, inout_bytes, witness_bytes};

	fn dalek(k: &[u8; 32]) -> [u8; 32] {
		(ED25519_BASEPOINT_POINT * Scalar::from_bytes_mod_order(*k)).compress().to_bytes()
	}

	#[test]
	fn native_matches_dalek() {
		for k in [[1u8; 32], [0xFF; 32], [7u8; 32]] {
			assert_eq!(compress_native(&mul_base_native(&k)), dalek(&k));
		}
	}

	fn circuit_case(k: [u8; 32]) -> bool {
		circuit_case_with(k, dalek(&k))
	}

	fn circuit_case_with(k: [u8; 32], expected: [u8; 32]) -> bool {
		let b = CircuitBuilder::new();
		let ed = Ed25519::new(&b);
		let kw = witness_bytes(&b, 32);
		let kn = BigUint { limbs: kw.clone() };
		let pt = ed.mul_base(&b, &kn);
		let enc = ed.compress(&b, &pt);
		let e = inout_bytes(&b, 32);
		assert_bytes_eq(&b, "pk", &enc, &e);
		let id = b.add_inout();
		let is_id = ed.is_identity(&b, &pt);
		b.assert_eq("id", b.shr(is_id, 63), id);
		let circuit = b.build();
		let mut f = circuit.new_witness_filler();
		fill_bytes(&mut f, &kw, &k);
		fill_bytes(&mut f, &e, &expected);
		f[id] = Word((Scalar::from_bytes_mod_order(k) == Scalar::ZERO) as u64);
		circuit.populate_wire_witness(&mut f).is_ok()
			&& circuit.constraint_system().verify(&f.into_value_vec()).is_ok()
	}

	#[test]
	fn mul_base_matches_dalek() {
		let mut k = [0u8; 32];
		for (i, v) in k.iter_mut().enumerate() {
			*v = (i as u8).wrapping_mul(29).wrapping_add(3);
		}
		assert!(circuit_case(k), "random scalar");
		assert!(circuit_case([0xFF; 32]), "all ones");
		assert!(circuit_case([0u8; 32]), "zero");
		// The group order l (little-endian) gives the identity.
		let l: [u8; 32] =
			hex::decode("edd3f55c1a631258d69cf7a2def9de1400000000000000000000000000000010")
				.unwrap()
				.try_into()
				.unwrap();
		assert!(circuit_case(l), "l");
	}

	#[test]
	fn wrong_public_key_rejected() {
		let k = [5u8; 32];
		let mut bad = dalek(&k);
		bad[0] ^= 1;
		assert!(!circuit_case_with(k, bad), "wrong y accepted");
		let mut bad = dalek(&k);
		bad[31] ^= 0x80;
		assert!(!circuit_case_with(k, bad), "wrong sign of x accepted");
	}

	#[test]
	fn mul8_low28_matches_reference() {
		use zkposp_binius64_reference::bip32_ed25519::add_mul8_le;
		let z: [u8; 32] = core::array::from_fn(|i| (i as u8).wrapping_mul(97).wrapping_add(200));
		let a = [0u8; 32];
		let b = CircuitBuilder::new();
		let zw = witness_bytes(&b, 32);
		let m = mul8_low28(&b, &zw);
		let e = inout_bytes(&b, 32);
		assert_bytes_eq(&b, "m", &m.limbs, &e);
		let circuit = b.build();
		let mut f = circuit.new_witness_filler();
		fill_bytes(&mut f, &zw, &z);
		fill_bytes(&mut f, &e, &add_mul8_le(&a, &z[..28]).unwrap());
		circuit.populate_wire_witness(&mut f).unwrap();
		circuit.constraint_system().verify(&f.into_value_vec()).unwrap();
	}

	#[test]
	fn constraint_count() {
		let b = CircuitBuilder::new();
		let ed = Ed25519::new(&b);
		let kw = witness_bytes(&b, 32);
		let pt = ed.mul_base(&b, &BigUint { limbs: kw });
		let _ = ed.compress(&b, &pt);
		let circuit = b.build();
		let cs = circuit.constraint_system();
		println!(
			"Ed25519 fixed-base mul: AND {}, IMUL {}",
			cs.and_constraints.len(),
			cs.imul_constraints.len()
		);
	}
}
