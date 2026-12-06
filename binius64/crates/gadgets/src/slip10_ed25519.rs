//! SLIP-0010 Ed25519 derivation steps (hardened only), with the chain code as
//! the witness key (SPEC.md, Sections 4 and 5).
//!
//!   root:      I = HMAC-SHA512("ed25519 seed", seed), kL = I[:32], c = I[32:]
//!   hardened:  I = HMAC-SHA512(c, 0x00 || kL || ser32(i)), kL' = I[:32], c' = I[32:]
//!
//! `ser32(i)` is big-endian. The public key is the RFC 8032 key of the
//! private key kL, as in SLIP-0010 wallets: a = clamp(SHA512(kL)[:32]),
//! K = a·B. The seed has 16 to 64 bytes. There is no check on kL.

use binius_circuits::{bignum::BigUint, sha512::sha512_fixed};
use binius_frontend::{CircuitBuilder, Wire};

use crate::{
	bip32_secp256k1::{bytes_to_be64, hmac_sha512},
	const_bytes,
	ed25519::Ed25519,
	xor_bytes_at,
};

/// Length of a compressed Ed25519 public key.
pub const PK_LEN: usize = 32;

/// A SLIP-10 node inside a circuit.
#[derive(Clone)]
pub struct SlipNodeWires {
	/// kL as byte words (equal to its little-endian limbs).
	pub kl: Vec<Wire>,
	/// c as big-endian 64-bit words (HMAC key).
	pub c_be64: Vec<Wire>,
	/// c as byte words.
	pub c: Vec<Wire>,
}

fn split(b: &CircuitBuilder, i: &[Wire; 8]) -> SlipNodeWires {
	let c_be64 = i[4..8].to_vec();
	SlipNodeWires { kl: bytes_to_be64(b, &i[0..4]), c: bytes_to_be64(b, &c_be64), c_be64 }
}

/// Root node from a seed of `len` bytes (16 <= len <= 64).
pub fn root(b: &CircuitBuilder, seed: &[Wire], len: usize) -> SlipNodeWires {
	assert!((16..=64).contains(&len), "SLIP-10 seeds have 16 to 64 bytes");
	let key = [
		b.add_constant_64(u64::from_be_bytes(*b"ed25519 ")),
		b.add_constant_64(u64::from_be_bytes([b's', b'e', b'e', b'd', 0, 0, 0, 0])),
	];
	let mut msg = const_bytes(b, &vec![0u8; len.div_ceil(8) * 8]);
	xor_bytes_at(b, &mut msg, 0, seed, len);
	split(b, &hmac_sha512(b, &key, &bytes_to_be64(b, &msg), len))
}

/// Anchor parent from kL and c (byte words).
pub fn parent(b: &CircuitBuilder, kl: &[Wire], c: &[Wire]) -> SlipNodeWires {
	SlipNodeWires { kl: kl.to_vec(), c_be64: bytes_to_be64(b, c), c: c.to_vec() }
}

/// Hardened child. `x4` is `ser32(i)` (big-endian) as a byte word.
pub fn hardened_child(b: &CircuitBuilder, p: &SlipNodeWires, x4: Wire) -> SlipNodeWires {
	let mut data = const_bytes(b, &[0u8; 40]);
	xor_bytes_at(b, &mut data, 1, &p.kl, 32);
	xor_bytes_at(b, &mut data, 33, std::slice::from_ref(&x4), 4);
	split(b, &hmac_sha512(b, &p.c_be64, &bytes_to_be64(b, &data), 37))
}

/// RFC 8032 signing scalar of kL: a = clamp(SHA512(kL)[:32]), as 4
/// little-endian limbs (equal to the byte words of its 32 bytes).
pub fn signing_scalar(b: &CircuitBuilder, node: &SlipNodeWires) -> BigUint {
	let h = bytes_to_be64(b, &sha512_fixed(b, &bytes_to_be64(b, &node.kl), 32));
	let l0 = b.band(h[0], b.add_constant_64(!7u64));
	let l3 = b.bxor(b.band(h[3], b.add_constant_64(0x3FFF_FFFF_FFFF_FFFF)), b.add_constant_64(1 << 62));
	BigUint { limbs: vec![l0, h[1], h[2], l3] }
}

/// Compressed RFC 8032 public key of kL: K = a·B.
pub fn pubkey(b: &CircuitBuilder, ed: &Ed25519, node: &SlipNodeWires) -> Vec<Wire> {
	let pt = ed.mul_base(b, &signing_scalar(b, node));
	ed.compress(b, &pt)
}

#[cfg(test)]
mod tests {
	use zkposp_binius64_reference::slip10::signing_scalar as ref_scalar;

	use super::*;
	use crate::{assert_bytes_eq, fill_bytes, inout_bytes, witness_bytes};

	/// The signing scalar of the circuit is clamp(SHA512(kL)[:32]) and differs
	/// from kL.
	#[test]
	fn signing_scalar_matches_reference() {
		for kl in [[1u8; 32], [0xa5u8; 32]] {
			let b = CircuitBuilder::new();
			let klw = witness_bytes(&b, 32);
			let zero = const_bytes(&b, &[0u8; 32]);
			let node = parent(&b, &klw, &zero);
			let a = signing_scalar(&b, &node);
			let e = inout_bytes(&b, 32);
			assert_bytes_eq(&b, "a", &a.limbs, &e);
			let circuit = b.build();
			let run = |expected: &[u8; 32]| {
				let mut f = circuit.new_witness_filler();
				fill_bytes(&mut f, &klw, &kl);
				fill_bytes(&mut f, &e, expected);
				circuit.populate_wire_witness(&mut f).is_ok()
					&& circuit.constraint_system().verify(&f.into_value_vec()).is_ok()
			};
			let expected = ref_scalar(&kl);
			assert_ne!(expected, kl);
			assert!(run(&expected));
			assert!(!run(&kl), "kL accepted as the signing scalar");
		}
	}
}
