//! secp256k1 gadgets: scalar checks, compressed public keys, derivation
//! indices, SHA-256 on byte words, and wrapping 256-bit addition.
//!
//! Scalars are 32-byte big-endian strings (SPEC.md, Section 4). In a circuit
//! they are held twice: as byte words (for hashing) and as a 4-limb `BigUint`
//! (for arithmetic), linked by [`crate::be_bytes_to_biguint`].

use binius_circuits::{
	bignum::{BigUint, biguint_lt},
	bytes::swap_bytes_32,
	ecdsa::scalar_mul::scalar_mul,
	secp256k1::{Secp256k1, Secp256k1Affine},
	sha256::sha256_fixed,
};
use binius_frontend::{CircuitBuilder, Wire};

use crate::{biguint_to_be_bytes, const_bytes, xor_bytes_at};

/// The group order n, as 4 little-endian 64-bit limbs.
pub const N_LIMBS_LE: [u64; 4] =
	[0xBFD2_5E8C_D036_4141, 0xBAAE_DCE6_AF48_A03B, 0xFFFF_FFFF_FFFF_FFFE, 0xFFFF_FFFF_FFFF_FFFF];

/// Length of a compressed SEC1 public key.
pub const PK_LEN: usize = 33;

/// Mask of the bits that must be zero in an index word, except bit 31.
const INDEX_HIGH_MASK: u64 = 0xFFFF_FFFF_8000_0000;

/// The group order n as a constant `BigUint`.
pub fn order(b: &CircuitBuilder) -> BigUint {
	BigUint { limbs: N_LIMBS_LE.iter().map(|&v| b.add_constant_64(v)).collect() }
}

/// Assert `x < n`.
pub fn assert_lt_order(b: &CircuitBuilder, name: &str, x: &BigUint) {
	let lt = biguint_lt(b, x, &order(b));
	b.assert_true(format!("{name} < n"), lt);
}

/// Assert `0 < x < n`.
pub fn assert_valid_scalar(b: &CircuitBuilder, name: &str, x: &BigUint) {
	assert_lt_order(b, name, x);
	b.assert_false(format!("{name} != 0"), x.is_zero(b));
}

/// Range check of a derivation index held in the low 32 bits of `x`, and its
/// 4-byte big-endian encoding `<x>_4` as a byte word (bytes 0..4).
///
/// Hardened: `2^31 <= x < 2^32`. Non-hardened: `x < 2^31`.
pub fn index_bytes(b: &CircuitBuilder, name: &str, x: Wire, hardened: bool) -> Wire {
	let high = b.band(x, b.add_constant_64(INDEX_HIGH_MASK));
	if hardened {
		b.assert_eq(format!("{name} hardened"), high, b.add_constant_64(0x8000_0000));
	} else {
		b.assert_zero(format!("{name} non-hardened"), high);
	}
	// The high half of x is zero, so the high half of the swap is zero too.
	swap_bytes_32(b, x)
}

/// Compressed SEC1 public key of the scalar `k` (0 < k < n), as 5 byte words
/// (33 bytes; the high 7 bytes of the last word are zero).
pub fn compressed_pubkey(b: &CircuitBuilder, curve: &Secp256k1, k: &BigUint) -> Vec<Wire> {
	let point = scalar_mul(b, curve, k, Secp256k1Affine::generator(b));
	let y_odd = b.shl(point.y.limbs[0], 63);
	let prefix = b.select(y_odd, b.add_constant_64(0x03), b.add_constant_64(0x02));
	let mut out = const_bytes(b, &[0u8; 40]);
	out[0] = prefix;
	let x_be = biguint_to_be_bytes(b, &point.x);
	xor_bytes_at(b, &mut out, 1, &x_be, 32);
	out
}

/// SHA-256 of a byte string given as byte words; the digest is returned as
/// 4 byte words.
pub fn sha256_bytes(b: &CircuitBuilder, msg: &[Wire], len: usize) -> Vec<Wire> {
	assert_eq!(msg.len(), len.div_ceil(8));
	// Byte words -> big-endian 32-bit words in the low half.
	let low = b.add_constant_64(0xFFFF_FFFF);
	let mut be32 = Vec::with_capacity(len.div_ceil(4));
	for &w in msg {
		let sw = swap_bytes_32(b, w);
		be32.push(b.band(sw, low));
		be32.push(b.shr(sw, 32));
	}
	be32.truncate(len.div_ceil(4));
	// Mask the bytes past `len` in the last 32-bit word.
	if len % 4 != 0 {
		let keep = 4 - len % 4; // number of low bytes to clear
		let mask = 0xFFFF_FFFFu64 & !((1u64 << (8 * keep)) - 1);
		let last = be32.len() - 1;
		be32[last] = b.band(be32[last], b.add_constant_64(mask));
	}
	let d = sha256_fixed(b, &be32, len);
	// Big-endian 32-bit words -> byte words.
	(0..4).map(|j| swap_bytes_32(b, b.bxor(d[2 * j], b.shl(d[2 * j + 1], 32)))).collect()
}

/// (x + y) mod 2^256 for 4-limb `BigUint`s.
pub fn add_mod_2_256(b: &CircuitBuilder, x: &BigUint, y: &BigUint) -> BigUint {
	let mut carry = b.add_constant_64(0);
	let mut limbs = Vec::with_capacity(4);
	for i in 0..4 {
		let (s, c) = b.iadd_cin_cout(x.limbs[i], y.limbs[i], carry);
		limbs.push(s);
		carry = c;
	}
	BigUint { limbs }
}

#[cfg(test)]
mod tests {
	use binius_core::word::Word;
	use zkposp_binius64_reference::{bip32_secp256k1::pubkey, sha256_parts};

	use super::*;
	use crate::{assert_bytes_eq, be_bytes_to_biguint, fill_bytes, inout_bytes, witness_bytes};

	fn run(b: CircuitBuilder, fill: impl FnOnce(&mut binius_frontend::WitnessFiller<'_>)) -> bool {
		let circuit = b.build();
		let mut w = circuit.new_witness_filler();
		fill(&mut w);
		circuit.populate_wire_witness(&mut w).is_ok()
			&& circuit.constraint_system().verify(&w.into_value_vec()).is_ok()
	}

	#[test]
	fn compressed_pubkey_matches_k256() {
		let k: [u8; 32] = sha256_parts(&[b"k"]);
		let b = CircuitBuilder::new();
		let curve = Secp256k1::new(&b);
		let kw = witness_bytes(&b, 32);
		let kn = be_bytes_to_biguint(&b, &kw);
		assert_valid_scalar(&b, "k", &kn);
		let pk = compressed_pubkey(&b, &curve, &kn);
		let expected = inout_bytes(&b, 33);
		assert_bytes_eq(&b, "pk", &pk, &expected);
		assert!(run(b, |w| {
			fill_bytes(w, &kw, &k);
			fill_bytes(w, &expected, &pubkey(&k).unwrap());
		}));
	}

	#[test]
	fn sha256_bytes_matches_reference() {
		for len in [36usize, 32, 37, 1, 64, 70] {
			let msg: Vec<u8> = (0..len as u8).map(|i| i.wrapping_mul(37).wrapping_add(5)).collect();
			let b = CircuitBuilder::new();
			let mw = witness_bytes(&b, len);
			let d = sha256_bytes(&b, &mw, len);
			let e = inout_bytes(&b, 32);
			assert_bytes_eq(&b, "d", &d, &e);
			assert!(
				run(b, |w| {
					fill_bytes(w, &mw, &msg);
					// Garbage past `len` must not change the digest.
					if len % 8 != 0 {
						let last = *mw.last().unwrap();
						w[last] = Word(w[last].0 | (u64::MAX << (8 * (len % 8))));
					}
					fill_bytes(w, &e, &sha256_parts(&[&msg]));
				}),
				"len {len}"
			);
		}
	}

	#[test]
	fn index_range_checks() {
		for (x, hardened, ok) in [
			(0x8000_002Cu64, true, true),
			(0x7FFF_FFFF, true, false),
			(0x1_8000_0000, true, false),
			(0, false, true),
			(0x7FFF_FFFF, false, true),
			(0x8000_0000, false, false),
		] {
			let b = CircuitBuilder::new();
			let xw = b.add_witness();
			let enc = index_bytes(&b, "x", xw, hardened);
			let e = b.add_inout();
			b.assert_eq("enc", enc, e);
			let be = (x as u32).to_be_bytes();
			let expect = u32::from_le_bytes(be) as u64;
			assert_eq!(run(b, |w| {
				w[xw] = Word(x);
				w[e] = Word(expect);
			}), ok, "x={x:#x} hardened={hardened}");
		}
	}

	#[test]
	fn scalar_checks() {
		let n_be: [u8; 32] = {
			let mut v = [0u8; 32];
			for (i, l) in N_LIMBS_LE.iter().enumerate() {
				v[32 - 8 * (i + 1)..32 - 8 * i].copy_from_slice(&l.to_be_bytes());
			}
			v
		};
		let mut n_minus_1 = n_be;
		n_minus_1[31] -= 1;
		for (v, ok) in [([0u8; 32], false), (n_be, false), (n_minus_1, true), ([0xFF; 32], false)] {
			let b = CircuitBuilder::new();
			let xw = witness_bytes(&b, 32);
			let x = be_bytes_to_biguint(&b, &xw);
			assert_valid_scalar(&b, "x", &x);
			assert_eq!(run(b, |w| fill_bytes(w, &xw, &v)), ok);
		}
	}
}
