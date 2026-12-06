//! HASH768 via KMAC256 (NIST SP 800-185).

/// Length of a Keccak block of KMAC256 (the rate of Keccak[512]) in bytes.
const RATE: usize = 136;

/// `left_encode(x)` of NIST SP 800-185: the buffer and its used length.
fn left_encode(x: u64) -> ([u8; 9], usize) {
    let n = ((64 - x.leading_zeros() as usize + 7) / 8).max(1);
    let mut b = [0u8; 9];
    b[0] = n as u8;
    b[1..=n].copy_from_slice(&x.to_be_bytes()[8 - n..]);
    (b, n + 1)
}

/// `right_encode(x)` of NIST SP 800-185: the buffer and its used length.
fn right_encode(x: u64) -> ([u8; 9], usize) {
    let n = ((64 - x.leading_zeros() as usize + 7) / 8).max(1);
    let mut b = [0u8; 9];
    b[..n].copy_from_slice(&x.to_be_bytes()[8 - n..]);
    b[n] = n as u8;
    (b, n + 1)
}

/// KMAC256(K = key, X = data, L = 768, S = "") (NIST SP 800-185), computed
/// as cSHAKE256(bytepad(encode_string(K), 136) || X || right_encode(768), 768,
/// "KMAC", "").
///
/// `tiny_keccak::Kmac` is not used: it absorbs an extra all-zero block when
/// bytepad(encode_string(K), 136) needs no padding, e.g. for a 131-byte key
/// (https://github.com/debris/tiny-keccak/issues/63). Its cSHAKE is correct for
/// N = "KMAC", S = "", whose encoding is shorter than a block.
pub fn kmac256_768(key: &[u8], data: &[u8]) -> [u8; 96] {
    use tiny_keccak::{CShake, Hasher};
    let mut h = CShake::v256(b"KMAC", b"");
    // bytepad(encode_string(K), RATE), absorbed in pieces.
    let (r, rl) = left_encode(RATE as u64);
    let (k, kl) = left_encode(8 * key.len() as u64);
    h.update(&r[..rl]);
    h.update(&k[..kl]);
    h.update(key);
    let pad = (RATE - (rl + kl + key.len()) % RATE) % RATE;
    h.update(&[0u8; RATE][..pad]);
    h.update(data);
    let (e, el) = right_encode(768);
    h.update(&e[..el]);
    let mut out = [0u8; 96];
    h.finalize(&mut out);
    out
}

/// HASH768 via KMAC256 as specified in NIST SP 800-185.
///
/// Parameters per spec:
///   K = key
///   X = data
///   L = 768
///   S = "" (empty customization string)
pub fn hash768_kmac(key: &[u8], data: &[u8]) -> [u8; 96] {
    kmac256_768(key, data)
}
