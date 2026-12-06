//! Hash helpers shared by all schemes.

use hmac::{Hmac, Mac};
use sha2::Sha512;

/// SHA-256. In the guest it uses the RISC Zero SHA-256 precompile.
pub fn sha256(input: &[u8]) -> [u8; 32] {
    #[cfg(target_os = "zkvm")]
    {
        use risc0_zkvm::sha::{Impl, Sha256};
        let digest = Impl::hash_bytes(input);
        let mut out = [0u8; 32];
        out.copy_from_slice(digest.as_bytes());
        out
    }
    #[cfg(not(target_os = "zkvm"))]
    {
        use sha2::{Digest, Sha256};
        Sha256::digest(input).into()
    }
}

/// SHA-256 of the concatenation of `parts`.
pub fn sha256_parts(parts: &[&[u8]]) -> [u8; 32] {
    let len = parts.iter().map(|p| p.len()).sum();
    let mut buf = Vec::with_capacity(len);
    for p in parts {
        buf.extend_from_slice(p);
    }
    sha256(&buf)
}

/// HMAC-SHA512(key, data).
pub fn hmac_sha512(key: &[u8], data: &[u8]) -> [u8; 64] {
    let mut mac = Hmac::<Sha512>::new_from_slice(key).expect("HMAC accepts any key length");
    mac.update(data);
    mac.finalize().into_bytes().into()
}

/// SHA-512.
pub fn sha512(input: &[u8]) -> [u8; 64] {
    use sha2::Digest;
    Sha512::digest(input).into()
}
