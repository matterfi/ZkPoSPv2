//! BIP32-Ed25519 (KL17) derivation steps, with the witness key w of the paper
//! (SPEC.md, Sections 4 and 5).
//!
//!   root:      (kL, kR) = SHA512(seed); bit 253 of kL is 0 (otherwise the seed
//!              is not valid); kL: bits 0, 1, 2, 255 cleared, bit 254 set
//!              c = SHA256(0x01 || seed), w = Keccak256(tag0 || seed)
//!   hardened:  Z = HMAC-SHA512(c, 0x00 || kL || kR || <i>_4)
//!              c' = HMAC-SHA512(c, 0x01 || kL || kR || <i>_4)[32:]
//!              w' = Keccak256(tagh || kL || kR || c || <i>_4)
//!   normal:    Z = HMAC-SHA512(c, 0x02 || A || <i>_4)
//!              c' = HMAC-SHA512(c, 0x03 || A || <i>_4)[32:]
//!              w' = Keccak256(w || <i>_4)
//!   both:      kL' = kL + 8·Z[0:28] (integer: the final carry must be zero),
//!              kR' = kR + Z[32:64] mod 2^256
//!
//! A = kL·B. All values and `<i>_4` are little-endian, so the byte words of
//! kL and kR are their limbs. The anchor parent kL must be a multiple of 8;
//! the root is clamped and every update adds a multiple of 8, so only the
//! anchor parent needs the check.

use binius_circuits::{
	bignum::{self, BigUint},
	sha512::sha512_fixed,
};
use binius_frontend::{CircuitBuilder, Wire};

use crate::{
	bip32_secp256k1::{bytes_to_be64, hmac_sha512, keccak_concat},
	const_bytes,
	ed25519::{Ed25519, mul8_low28},
	secp256k1::{add_mod_2_256, sha256_bytes},
	xor_bytes_at,
};

pub const TAG_ROOT: &[u8] = b"ZKPoSP-ed25519 root";
pub const TAG_HARDENED: &[u8] = b"ZKPoSP-ed25519 hardened";

/// Length of a compressed Ed25519 public key.
pub const PK_LEN: usize = 32;

/// A BIP32-Ed25519 node inside a circuit.
#[derive(Clone)]
pub struct EdNodeWires {
	/// kL as a `BigUint` (equal to its byte words).
	pub kl: BigUint,
	/// kR as a `BigUint` (equal to its byte words).
	pub kr: BigUint,
	/// c as big-endian 64-bit words (HMAC key).
	pub c_be64: Vec<Wire>,
	/// c as byte words.
	pub c: Vec<Wire>,
	/// Witness key w as byte words.
	pub w: Vec<Wire>,
}

fn big(words: &[Wire]) -> BigUint {
	BigUint { limbs: words.to_vec() }
}

/// Root node from a seed of `len` bytes.
pub fn root(b: &CircuitBuilder, seed: &[Wire], len: usize) -> EdNodeWires {
	let mut msg = const_bytes(b, &vec![0u8; len.div_ceil(8) * 8]);
	xor_bytes_at(b, &mut msg, 0, seed, len);
	let h = bytes_to_be64(b, &sha512_fixed(b, &bytes_to_be64(b, &msg), len));
	b.assert_zero("root: bit 253 of kL", b.band(h[3], b.add_constant_64(1 << 61)));
	let l0 = b.band(h[0], b.add_constant_64(!7u64));
	let l3 = b.bxor(b.band(h[3], b.add_constant_64(0x3FFF_FFFF_FFFF_FFFF)), b.add_constant_64(1 << 62));
	// c = SHA256(0x01 || seed)
	let mut cm = const_bytes(b, &vec![0u8; (len + 1).div_ceil(8) * 8]);
	cm[0] = b.bxor(cm[0], b.add_constant_64(0x01));
	xor_bytes_at(b, &mut cm, 1, seed, len);
	let c = sha256_bytes(b, &cm, len + 1);
	let tag = const_bytes(b, TAG_ROOT);
	let w = keccak_concat(b, &[(&tag, TAG_ROOT.len()), (seed, len)]);
	EdNodeWires { kl: big(&[l0, h[1], h[2], l3]), kr: big(&h[4..8]), c_be64: bytes_to_be64(b, &c), c, w }
}

/// Anchor parent from kL, kR, c (byte words); asserts that kL is a multiple of
/// 8. The parent witness key is not used by a hardened step, so it is set to
/// zero.
pub fn parent(b: &CircuitBuilder, kl: &[Wire], kr: &[Wire], c: &[Wire]) -> EdNodeWires {
	b.assert_zero("parent.kL multiple of 8", b.band(kl[0], b.add_constant_64(7)));
	EdNodeWires {
		kl: big(kl),
		kr: big(kr),
		c_be64: bytes_to_be64(b, c),
		c: c.to_vec(),
		w: const_bytes(b, &[0u8; 32]),
	}
}

/// The two HMAC outputs for the data `prefix || body` and `(prefix + 1) || body`
/// (`body` of `body_len` bytes, as byte words placed at offset 1).
fn two_hmacs(b: &CircuitBuilder, p: &EdNodeWires, prefix: u8, body: &[(&[Wire], usize)]) -> ([Wire; 8], [Wire; 8]) {
	let len = 1 + body.iter().map(|x| x.1).sum::<usize>();
	let mut data = const_bytes(b, &vec![0u8; len.div_ceil(8) * 8]);
	let mut off = 1;
	for (w, l) in body {
		xor_bytes_at(b, &mut data, off, w, *l);
		off += l;
	}
	let mut d0 = data.clone();
	d0[0] = b.bxor(d0[0], b.add_constant_64(prefix as u64));
	let mut d1 = data;
	d1[0] = b.bxor(d1[0], b.add_constant_64(prefix as u64 + 1));
	let z = hmac_sha512(b, &p.c_be64, &bytes_to_be64(b, &d0), len);
	let cf = hmac_sha512(b, &p.c_be64, &bytes_to_be64(b, &d1), len);
	(z, cf)
}

/// kL + 8·Z[0:28] as an integer: the final carry must be zero.
fn child_kl(b: &CircuitBuilder, kl: &BigUint, zl: &[Wire]) -> BigUint {
	bignum::add(b, kl, &mul8_low28(b, zl))
}

fn child(b: &CircuitBuilder, p: &EdNodeWires, z: &[Wire; 8], cf: &[Wire; 8], w: Vec<Wire>) -> EdNodeWires {
	let z = bytes_to_be64(b, z); // byte words of Z
	let cf_be64 = cf[4..8].to_vec();
	let c = bytes_to_be64(b, &cf_be64);
	EdNodeWires {
		kl: child_kl(b, &p.kl, &z[0..4]),
		kr: add_mod_2_256(b, &p.kr, &big(&z[4..8])),
		c_be64: cf_be64,
		c,
		w,
	}
}

/// Hardened child. `x4` is `<i>_4` (little-endian) as a byte word.
pub fn hardened_child(b: &CircuitBuilder, p: &EdNodeWires, x4: Wire) -> EdNodeWires {
	let x = std::slice::from_ref(&x4);
	let (z, cf) = two_hmacs(b, p, 0x00, &[(&p.kl.limbs, 32), (&p.kr.limbs, 32), (x, 4)]);
	let tag = const_bytes(b, TAG_HARDENED);
	let w = keccak_concat(
		b,
		&[(&tag, TAG_HARDENED.len()), (&p.kl.limbs, 32), (&p.kr.limbs, 32), (&p.c, 32), (x, 4)],
	);
	child(b, p, &z, &cf, w)
}

/// Non-hardened child with the parent public key `k_par` (4 byte words)
/// given.
pub fn normal_child(b: &CircuitBuilder, p: &EdNodeWires, k_par: &[Wire], x4: Wire) -> EdNodeWires {
	let x = std::slice::from_ref(&x4);
	let (z, cf) = two_hmacs(b, p, 0x02, &[(k_par, PK_LEN), (x, 4)]);
	let w = keccak_concat(b, &[(&p.w, 32), (x, 4)]);
	child(b, p, &z, &cf, w)
}

/// Compressed public key kL·B.
pub fn pubkey(b: &CircuitBuilder, ed: &Ed25519, node: &EdNodeWires) -> Vec<Wire> {
	let pt = ed.mul_base(b, &node.kl);
	ed.compress(b, &pt)
}

#[cfg(test)]
mod tests {
	use super::*;
	use crate::{assert_bytes_eq, fill_bytes, inout_bytes, witness_bytes};

	/// Circuit: parent kL (checked as an anchor parent), Z[0:28] (as the low 4
	/// words of Z), public child kL = kL + 8·Z[0:28]. Returns whether the
	/// witness is accepted.
	fn child_case(kl: [u8; 32], z: [u8; 32], child: [u8; 32]) -> bool {
		let b = CircuitBuilder::new();
		let klw = witness_bytes(&b, 32);
		let zw = witness_bytes(&b, 32);
		let zero = const_bytes(&b, &[0u8; 32]);
		let p = parent(&b, &klw, &zero, &zero);
		let c = child_kl(&b, &p.kl, &zw);
		let e = inout_bytes(&b, 32);
		assert_bytes_eq(&b, "child.kL", &c.limbs, &e);
		let circuit = b.build();
		let mut f = circuit.new_witness_filler();
		fill_bytes(&mut f, &klw, &kl);
		fill_bytes(&mut f, &zw, &z);
		fill_bytes(&mut f, &e, &child);
		if circuit.populate_wire_witness(&mut f).is_err() {
			return false;
		}
		circuit.constraint_system().verify(&f.into_value_vec()).is_ok()
	}

	/// (a + 8·z[0..28]) mod 2^256, little-endian.
	fn wrap_add(a: &[u8; 32], z: &[u8; 32]) -> [u8; 32] {
		let mut z8 = [0u8; 32];
		let mut carry = 0u16;
		for i in 0..32 {
			let v = (((if i < 28 { z[i] } else { 0 }) as u16) << 3) | carry;
			z8[i] = v as u8;
			carry = v >> 8;
		}
		let mut r = [0u8; 32];
		let mut carry = 0u16;
		for i in 0..32 {
			let v = a[i] as u16 + z8[i] as u16 + carry;
			r[i] = v as u8;
			carry = v >> 8;
		}
		r
	}

	#[test]
	fn honest_child_accepted() {
		let kl = [8u8; 32];
		let z = [3u8; 32];
		assert!(child_case(kl, z, wrap_add(&kl, &z)));
	}

	#[test]
	fn parent_not_multiple_of_8_rejected() {
		let z = [3u8; 32];
		for bit in 0..3 {
			let mut kl = [8u8; 32];
			kl[0] |= 1 << bit;
			assert!(!child_case(kl, z, wrap_add(&kl, &z)), "low bit {bit} accepted");
		}
	}

	#[test]
	fn overflowing_child_rejected() {
		// 2^256 - 8 is a multiple of 8.
		let mut kl = [0xffu8; 32];
		kl[0] = 0xf8;
		let mut z = [0u8; 32];
		z[0] = 1;
		// The wrapped value (0 mod 2^256) is rejected because of the carry.
		assert!(!child_case(kl, z, wrap_add(&kl, &z)), "wrapped child accepted");
		// Boundary without overflow: (2^256 - 16) + 8 = 2^256 - 8.
		let mut below = kl;
		below[0] = 0xf0;
		assert!(child_case(below, z, kl), "boundary rejected");
	}
}
