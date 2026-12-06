//! BIP32 derivation steps on secp256k1, with the witness key w of the paper
//! (SPEC.md, Sections 4 and 5).
//!
//!   root:      I = HMAC-SHA512("Bitcoin seed", seed), k = I_L with 0 < k < n, c = I_R
//!              w = Keccak256(tag0 || seed)
//!   hardened:  I = HMAC-SHA512(c, 0x00 || ser256(k) || ser32(i))
//!              w' = Keccak256(tagh || ser256(k) || c || ser32(i))
//!   normal:    I = HMAC-SHA512(c, serP(K) || ser32(i))
//!              w' = Keccak256(w || ser32(i))
//!   both:      I_L < n, k' = k + I_L mod n != 0, c' = I_R
//!
//! There are no retries: I_L >= n or k' = 0 makes the witness invalid.
//!
//! HMAC-SHA512 works on big-endian 64-bit words; the node keeps the chain
//! code in that form for the HMAC key and as byte words for Keccak.

use binius_circuits::{
	bignum::BigUint,
	bytes::swap_bytes,
	keccak::fixed_length::keccak256,
	secp256k1::Secp256k1,
	sha512::sha512_fixed,
};
use binius_frontend::{CircuitBuilder, Wire};

use crate::{
	be_bytes_to_biguint, biguint_to_be_bytes, const_bytes,
	secp256k1::{PK_LEN, assert_lt_order, assert_valid_scalar},
	xor_bytes_at,
};

pub const TAG_ROOT: &[u8] = b"ZKPoSP-secp256k1 root";
pub const TAG_HARDENED: &[u8] = b"ZKPoSP-secp256k1 hardened";

/// A BIP32 node inside a circuit.
#[derive(Clone)]
pub struct Bip32NodeWires {
	/// k as byte words (32 bytes, big-endian).
	pub k_be: Vec<Wire>,
	/// k as a `BigUint` (equal to `k_be`).
	pub k: BigUint,
	/// c as big-endian 64-bit words (HMAC key).
	pub c_be64: Vec<Wire>,
	/// c as byte words.
	pub c: Vec<Wire>,
	/// Witness key w as byte words.
	pub w: Vec<Wire>,
}

/// Byte words -> big-endian 64-bit words (the SHA-512 layout).
pub fn bytes_to_be64(b: &CircuitBuilder, words: &[Wire]) -> Vec<Wire> {
	words.iter().map(|&w| swap_bytes(b, w)).collect()
}

/// HMAC-SHA512 with the key and message as big-endian 64-bit words. The
/// message has `len` bytes; the key has at most 128 bytes.
pub fn hmac_sha512(b: &CircuitBuilder, key: &[Wire], msg: &[Wire], len: usize) -> [Wire; 8] {
	assert!(key.len() <= 16);
	assert_eq!(msg.len(), len.div_ceil(8));
	let zero = b.add_constant_64(0);
	let mut k = key.to_vec();
	k.resize(16, zero);
	let ipad = b.add_constant_64(0x3636_3636_3636_3636);
	let opad = b.add_constant_64(0x5C5C_5C5C_5C5C_5C5C);
	let mut inner: Vec<Wire> = k.iter().map(|&x| b.bxor(x, ipad)).collect();
	inner.extend_from_slice(msg);
	let ih = sha512_fixed(b, &inner, 128 + len);
	let mut outer: Vec<Wire> = k.iter().map(|&x| b.bxor(x, opad)).collect();
	outer.extend_from_slice(&ih);
	sha512_fixed(b, &outer, 128 + 64)
}

/// Keccak-256 of the concatenation of byte strings (byte words, length).
pub fn keccak_concat(b: &CircuitBuilder, parts: &[(&[Wire], usize)]) -> Vec<Wire> {
	let total: usize = parts.iter().map(|p| p.1).sum();
	let mut buf = const_bytes(b, &vec![0u8; total.div_ceil(8) * 8]);
	let mut off = 0;
	for (w, len) in parts {
		xor_bytes_at(b, &mut buf, off, w, *len);
		off += len;
	}
	keccak256(b, &buf, total).to_vec()
}

/// I_L of an HMAC output as a scalar; asserts I_L < n.
fn il_scalar(b: &CircuitBuilder, name: &str, i: &[Wire; 8]) -> BigUint {
	let il = BigUint { limbs: vec![i[3], i[2], i[1], i[0]] };
	assert_lt_order(b, &format!("{name}.I_L"), &il);
	il
}

fn chain_code(b: &CircuitBuilder, i: &[Wire; 8]) -> (Vec<Wire>, Vec<Wire>) {
	let be64 = i[4..8].to_vec();
	let bytes = bytes_to_be64(b, &be64); // the byte swap is its own inverse
	(be64, bytes)
}

/// Root node from a seed of `len` bytes.
pub fn root(b: &CircuitBuilder, seed: &[Wire], len: usize) -> Bip32NodeWires {
	let key = [
		b.add_constant_64(u64::from_be_bytes(*b"Bitcoin ")),
		b.add_constant_64(u64::from_be_bytes([b's', b'e', b'e', b'd', 0, 0, 0, 0])),
	];
	// Mask the bytes of the last seed word past `len`.
	let mut msg = const_bytes(b, &vec![0u8; len.div_ceil(8) * 8]);
	xor_bytes_at(b, &mut msg, 0, seed, len);
	let i = hmac_sha512(b, &key, &bytes_to_be64(b, &msg), len);
	let k = BigUint { limbs: vec![i[3], i[2], i[1], i[0]] };
	assert_valid_scalar(b, "root.k", &k);
	let (c_be64, c) = chain_code(b, &i);
	let tag = const_bytes(b, TAG_ROOT);
	let w = keccak_concat(b, &[(&tag, TAG_ROOT.len()), (seed, len)]);
	Bip32NodeWires { k_be: biguint_to_be_bytes(b, &k), k, c_be64, c, w }
}

/// Anchor parent from k and c (byte words, 32 bytes each); asserts
/// 0 < k < n. The parent witness key is not used by a hardened step, so it is
/// set to zero.
pub fn parent(b: &CircuitBuilder, k_be: Vec<Wire>, c: Vec<Wire>) -> Bip32NodeWires {
	let k = be_bytes_to_biguint(b, &k_be);
	assert_valid_scalar(b, "parent.k", &k);
	let c_be64 = bytes_to_be64(b, &c);
	Bip32NodeWires { k_be, k, c_be64, c, w: const_bytes(b, &[0u8; 32]) }
}

/// k' = k + I_L mod n != 0 and c' = I_R.
fn child(b: &CircuitBuilder, curve: &Secp256k1, name: &str, p: &Bip32NodeWires, i: &[Wire; 8], w: Vec<Wire>) -> Bip32NodeWires {
	let il = il_scalar(b, name, i);
	let k = curve.f_scalar().add(b, &p.k, &il);
	b.assert_false(format!("{name}.k != 0"), k.is_zero(b));
	let (c_be64, c) = chain_code(b, i);
	Bip32NodeWires { k_be: biguint_to_be_bytes(b, &k), k, c_be64, c, w }
}

/// Hardened child. `x4` is `ser32(i)` as a byte word.
pub fn hardened_child(b: &CircuitBuilder, curve: &Secp256k1, name: &str, p: &Bip32NodeWires, x4: Wire) -> Bip32NodeWires {
	// data = 0x00 || ser256(k) || ser32(i) (37 bytes)
	let mut data = const_bytes(b, &[0u8; 40]);
	xor_bytes_at(b, &mut data, 1, &p.k_be, 32);
	xor_bytes_at(b, &mut data, 33, &[x4], 4);
	let i = hmac_sha512(b, &p.c_be64, &bytes_to_be64(b, &data), 37);
	let tag = const_bytes(b, TAG_HARDENED);
	let w = keccak_concat(b, &[(&tag, TAG_HARDENED.len()), (&p.k_be, 32), (&p.c, 32), (std::slice::from_ref(&x4), 4)]);
	child(b, curve, name, p, &i, w)
}

/// Non-hardened child with the parent public key `k_par` (5 byte words, 33
/// bytes) given.
pub fn normal_child(b: &CircuitBuilder, curve: &Secp256k1, name: &str, p: &Bip32NodeWires, k_par: &[Wire], x4: Wire) -> Bip32NodeWires {
	// data = serP(K) || ser32(i) (37 bytes)
	let mut data = const_bytes(b, &[0u8; 40]);
	xor_bytes_at(b, &mut data, 0, k_par, PK_LEN);
	xor_bytes_at(b, &mut data, PK_LEN, &[x4], 4);
	let i = hmac_sha512(b, &p.c_be64, &bytes_to_be64(b, &data), 37);
	let w = keccak_concat(b, &[(&p.w, 32), (std::slice::from_ref(&x4), 4)]);
	child(b, curve, name, p, &i, w)
}

#[cfg(test)]
mod tests {
	use zkposp_binius64_reference::hmac_sha512 as ref_hmac;

	use super::*;
	use crate::{assert_bytes_eq, fill_bytes, inout_bytes, witness_bytes};

	#[test]
	fn hmac_matches_reference() {
		for (klen, mlen) in [(32usize, 37usize), (12, 64), (32, 32), (16, 5)] {
			let key: Vec<u8> = (0..klen as u8).map(|i| i ^ 0x5a).collect();
			let msg: Vec<u8> = (0..mlen as u8).map(|i| i.wrapping_mul(13)).collect();
			let b = CircuitBuilder::new();
			let kw = witness_bytes(&b, klen);
			let mw = witness_bytes(&b, mlen);
			let mut kbuf = const_bytes(&b, &vec![0u8; klen.div_ceil(8) * 8]);
			xor_bytes_at(&b, &mut kbuf, 0, &kw, klen);
			let mut mbuf = const_bytes(&b, &vec![0u8; mlen.div_ceil(8) * 8]);
			xor_bytes_at(&b, &mut mbuf, 0, &mw, mlen);
			let i = hmac_sha512(&b, &bytes_to_be64(&b, &kbuf), &bytes_to_be64(&b, &mbuf), mlen);
			let out = bytes_to_be64(&b, &i);
			let e = inout_bytes(&b, 64);
			assert_bytes_eq(&b, "hmac", &out, &e);
			let circuit = b.build();
			let mut f = circuit.new_witness_filler();
			fill_bytes(&mut f, &kw, &key);
			fill_bytes(&mut f, &mw, &msg);
			fill_bytes(&mut f, &e, &ref_hmac(&key, &msg));
			circuit.populate_wire_witness(&mut f).expect("hmac");
			circuit.constraint_system().verify(&f.into_value_vec()).unwrap();
		}
	}
}
