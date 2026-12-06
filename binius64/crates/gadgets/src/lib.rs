//! Circuit gadgets shared by the ZKPoSP relations: byte-word helpers,
//! HASH768 (KMAC256 with 768-bit output) and the Keccak-256 hash binding.
//!
//! Byte-string convention (SPEC.md, Section 4): every byte string inside a
//! circuit is held as little-endian packed 64-bit words ("byte words"), the
//! layout of the Binius64 Keccak gadget. Byte `i` of the string is bits
//! `8*(i%8)..8*(i%8)+8` of word `i/8`.

pub mod bip32_ed25519;
pub mod bip32_secp256k1;
pub mod ed25519;
pub mod qbip32_ed25519;
pub mod qbip32_secp256k1;
pub mod secp256k1;
pub mod slip10_ed25519;

use binius_circuits::{
	bignum::BigUint,
	bytes::swap_bytes,
	keccak::{N_WORDS_PER_BLOCK, RATE_BYTES, fixed_length::keccak256, keccak_f1600, ref_keccak_f1600},
};
use binius_frontend::{CircuitBuilder, Wire, WitnessFiller};
use binius_core::word::Word;

// ---------------------------------------------------------------------------
// Native helpers
// ---------------------------------------------------------------------------

/// Pack bytes into little-endian 64-bit words; the last word is zero padded.
pub fn le_words(bytes: &[u8]) -> Vec<u64> {
	bytes
		.chunks(8)
		.map(|c| {
			let mut w = [0u8; 8];
			w[..c.len()].copy_from_slice(c);
			u64::from_le_bytes(w)
		})
		.collect()
}

/// Unpack little-endian 64-bit words into `len` bytes.
pub fn le_bytes(words: &[u64], len: usize) -> Vec<u8> {
	let mut out: Vec<u8> = words.iter().flat_map(|w| w.to_le_bytes()).collect();
	out.truncate(len);
	out
}

/// Fill `wires` with the byte words of `bytes`.
pub fn fill_bytes(w: &mut WitnessFiller<'_>, wires: &[Wire], bytes: &[u8]) {
	let words = le_words(bytes);
	assert_eq!(words.len(), wires.len(), "byte string does not match wire count");
	for (&wire, &v) in wires.iter().zip(&words) {
		w[wire] = Word(v);
	}
}

// ---------------------------------------------------------------------------
// Circuit helpers
// ---------------------------------------------------------------------------

/// New witness wires for a byte string of `len` bytes.
pub fn witness_bytes(b: &CircuitBuilder, len: usize) -> Vec<Wire> {
	(0..len.div_ceil(8)).map(|_| b.add_witness()).collect()
}

/// New public (inout) wires for a byte string of `len` bytes.
pub fn inout_bytes(b: &CircuitBuilder, len: usize) -> Vec<Wire> {
	(0..len.div_ceil(8)).map(|_| b.add_inout()).collect()
}

/// Constant byte words.
pub fn const_bytes(b: &CircuitBuilder, bytes: &[u8]) -> Vec<Wire> {
	le_words(bytes).into_iter().map(|v| b.add_constant_64(v)).collect()
}

/// XOR the `len`-byte string `src` (byte words) into the byte-word buffer `dst`,
/// starting at byte `offset`. Bytes of the last source word beyond `len` are
/// masked out, so `src` may carry any value there.
pub fn xor_bytes_at(b: &CircuitBuilder, dst: &mut [Wire], offset: usize, src: &[Wire], len: usize) {
	assert_eq!(src.len(), len.div_ceil(8), "source wire count does not match length");
	assert!(offset + len <= dst.len() * 8, "bytes do not fit in the buffer");
	for (m, &word) in src.iter().enumerate() {
		let n_bytes = (len - 8 * m).min(8);
		let word = if n_bytes < 8 {
			b.band(word, b.add_constant_64((1u64 << (8 * n_bytes)) - 1))
		} else {
			word
		};
		let t = offset + 8 * m;
		let (q, r) = (t / 8, t % 8);
		let lo = if r == 0 { word } else { b.shl(word, (8 * r) as u32) };
		dst[q] = b.bxor(dst[q], lo);
		if r > 0 && n_bytes > 8 - r {
			dst[q + 1] = b.bxor(dst[q + 1], b.shr(word, (8 * (8 - r)) as u32));
		}
	}
}

/// Assert that two byte strings, given as byte words, are equal.
pub fn assert_bytes_eq(b: &CircuitBuilder, name: &str, x: &[Wire], y: &[Wire]) {
	assert_eq!(x.len(), y.len());
	for (i, (&u, &v)) in x.iter().zip(y).enumerate() {
		b.assert_eq(format!("{name}[{i}]"), u, v);
	}
}

/// A 32-byte big-endian integer, given as byte words, as a 4-limb `BigUint`.
pub fn be_bytes_to_biguint(b: &CircuitBuilder, x: &[Wire]) -> BigUint {
	assert_eq!(x.len(), 4);
	BigUint {
		limbs: (0..4).map(|i| swap_bytes(b, x[3 - i])).collect(),
	}
}

/// A 4-limb `BigUint` as the byte words of its 32-byte big-endian encoding.
pub fn biguint_to_be_bytes(b: &CircuitBuilder, x: &BigUint) -> Vec<Wire> {
	assert_eq!(x.limbs.len(), 4);
	(0..4).map(|j| swap_bytes(b, x.limbs[3 - j])).collect()
}

/// Keccak-256 hash binding: assert `Keccak256(x) = h`, all as byte words.
pub fn keccak_binding(b: &CircuitBuilder, name: &str, x: &[Wire], len: usize, h: &[Wire]) {
	let d = keccak256(b, x, len);
	assert_bytes_eq(b, name, &d, h);
}

// ---------------------------------------------------------------------------
// KMAC256 with 768-bit output (HASH768)
// ---------------------------------------------------------------------------

/// Number of byte words of the HASH768 output.
pub const HASH768_WORDS: usize = 12;

/// `left_encode` of SP 800-185.
fn left_encode(x: u64) -> Vec<u8> {
	let bytes = x.to_be_bytes();
	let skip = bytes.iter().take_while(|&&v| v == 0).count().min(7);
	let mut out = vec![(8 - skip) as u8];
	out.extend_from_slice(&bytes[skip..]);
	out
}

/// Keccak state after absorbing the first cSHAKE256 block,
/// `bytepad(encode_string("KMAC") || encode_string(""), 136)`.
fn kmac_initial_state() -> [u64; 25] {
	let mut block = vec![0u8; RATE_BYTES];
	let prefix = [&left_encode(RATE_BYTES as u64)[..], &left_encode(32), b"KMAC", &left_encode(0)].concat();
	block[..prefix.len()].copy_from_slice(&prefix);
	let mut state = [0u64; 25];
	for (s, v) in state.iter_mut().zip(le_words(&block)) {
		*s = v;
	}
	ref_keccak_f1600(&mut state);
	state
}

/// Absorb byte-word `blocks` (a multiple of the rate) into `state`.
fn absorb(b: &CircuitBuilder, state: &mut [Wire; 25], blocks: &[Wire]) {
	for block in blocks.chunks(N_WORDS_PER_BLOCK) {
		for (i, &v) in block.iter().enumerate() {
			state[i] = b.bxor(state[i], v);
		}
		keccak_f1600(b, state);
	}
}

/// Assert that the words `w` are not all zero (the integer they encode is not
/// zero, whatever the byte order).
pub fn assert_nonzero_words(b: &CircuitBuilder, name: &str, w: &[Wire]) {
	let x = binius_circuits::bignum::BigUint { limbs: w.to_vec() };
	b.assert_false(format!("{name} != 0"), x.is_zero(b));
}

/// HASH768(key, data) = KMAC256(key, data, 768, ""), as in the paper.
///
/// `key` and `data` are byte words of fixed lengths `key_len` and `data_len`.
/// Returns 96 bytes as 12 byte words: words 0..4 are T_S, 4..8 are T_W and
/// 8..12 are T_C. The first cSHAKE block is a constant and is precomputed.
pub fn hash768(
	b: &CircuitBuilder,
	key: &[Wire],
	key_len: usize,
	data: &[Wire],
	data_len: usize,
) -> [Wire; HASH768_WORDS] {
	// bytepad(encode_string(K), 136).
	let key_prefix = [left_encode(RATE_BYTES as u64), left_encode(8 * key_len as u64)].concat();
	let key_total = key_prefix.len() + key_len;
	let key_blocks = key_total.div_ceil(RATE_BYTES);
	let mut key_bytes = vec![0u8; key_blocks * RATE_BYTES];
	key_bytes[..key_prefix.len()].copy_from_slice(&key_prefix);
	let mut key_words = const_bytes(b, &key_bytes);
	xor_bytes_at(b, &mut key_words, key_prefix.len(), key, key_len);

	// data || right_encode(768), then cSHAKE padding 0x04 ... 0x80.
	let suffix = [0x03u8, 0x00, 0x02, 0x04];
	let data_blocks = (data_len + suffix.len()).div_ceil(RATE_BYTES);
	let mut data_bytes = vec![0u8; data_blocks * RATE_BYTES];
	data_bytes[data_len..data_len + suffix.len()].copy_from_slice(&suffix);
	*data_bytes.last_mut().unwrap() ^= 0x80;
	let mut data_words = const_bytes(b, &data_bytes);
	xor_bytes_at(b, &mut data_words, 0, data, data_len);

	let init = kmac_initial_state();
	let mut state: [Wire; 25] = std::array::from_fn(|i| b.add_constant_64(init[i]));
	absorb(b, &mut state, &key_words);
	absorb(b, &mut state, &data_words);
	std::array::from_fn(|i| state[i])
}

#[cfg(test)]
mod tests {
	use rand::prelude::*;

	use super::*;
	use zkposp_binius64_reference::hash as reference;

	fn check_hash768(key_len: usize, data_len: usize, rng: &mut StdRng) {
		let mut key = vec![0u8; key_len];
		let mut data = vec![0u8; data_len];
		rng.fill_bytes(&mut key);
		rng.fill_bytes(&mut data);
		let expected = reference::hash768(&key, &data);

		let b = CircuitBuilder::new();
		let kw = witness_bytes(&b, key_len);
		let dw = witness_bytes(&b, data_len);
		let out = hash768(&b, &kw, key_len, &dw, data_len);
		let ew = inout_bytes(&b, 96);
		assert_bytes_eq(&b, "out", &out, &ew);
		let circuit = b.build();
		let mut w = circuit.new_witness_filler();
		// Put garbage in the unused high bytes of the last words, which must be masked.
		fill_bytes(&mut w, &kw, &key);
		fill_bytes(&mut w, &dw, &data);
		if key_len % 8 != 0 {
			let last = *kw.last().unwrap();
			w[last] = Word(w[last].0 | (u64::MAX << (8 * (key_len % 8))));
		}
		fill_bytes(&mut w, &ew, &expected);
		circuit.populate_wire_witness(&mut w).unwrap();
		circuit
			.constraint_system()
			.verify(&w.into_value_vec())
			.expect("HASH768 constraints");
	}

	#[test]
	fn hash768_matches_reference() {
		let mut rng = StdRng::seed_from_u64(1);
		// Keys of 131 and 267 bytes: the encoded key fills one and two blocks
		// exactly (tiny-keccak gets these wrong; see crates/reference/src/hash.rs);
		// 136 bytes: the encoded key spills into a second block.
		for (k, d) in [(64, 18), (32, 68), (32, 37), (33, 37), (32, 0), (32, 132), (32, 133), (64, 300), (131, 4), (136, 4), (267, 4)] {
			check_hash768(k, d, &mut rng);
		}
	}

	#[test]
	fn be_roundtrip() {
		let b = CircuitBuilder::new();
		let x = witness_bytes(&b, 32);
		let n = be_bytes_to_biguint(&b, &x);
		let back = biguint_to_be_bytes(&b, &n);
		assert_bytes_eq(&b, "rt", &x, &back);
		let limbs: Vec<Wire> = (0..4).map(|_| b.add_inout()).collect();
		for i in 0..4 {
			b.assert_eq(format!("limb{i}"), n.limbs[i], limbs[i]);
		}
		let circuit = b.build();
		let mut w = circuit.new_witness_filler();
		let bytes: Vec<u8> = (1u8..=32).collect();
		fill_bytes(&mut w, &x, &bytes);
		for i in 0..4 {
			let be: [u8; 8] = bytes[32 - 8 * (i + 1)..32 - 8 * i].try_into().unwrap();
			w[limbs[i]] = Word(u64::from_be_bytes(be));
		}
		circuit.populate_wire_witness(&mut w).unwrap();
		circuit.constraint_system().verify(&w.into_value_vec()).unwrap();
	}
}
