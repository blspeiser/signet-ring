//! MD5, SHA-1, SHA-256 and SHA3-512.

use std::io::Read;

use sha2::Digest;

use crate::error::Result;

#[derive(Clone, Copy, Debug)]
pub enum Algorithm {
    Md5,
    Sha1,
    Sha256,
    /// The `-sha512` option. The Java version uses SHA3-512 here, which is a different
    /// algorithm from SHA-512, so the results don't match the `sha512sum` tool.
    Sha3_512,
}

impl Algorithm {
    /// Hashes the salt followed by everything in `input`.
    pub fn hash(self, salt: &[u8], input: impl Read) -> Result<Vec<u8>> {
        match self {
            Algorithm::Md5 => hash_with::<md5::Md5>(salt, input),
            Algorithm::Sha1 => hash_with::<sha1::Sha1>(salt, input),
            Algorithm::Sha256 => hash_with::<sha2::Sha256>(salt, input),
            Algorithm::Sha3_512 => hash_with::<sha3::Sha3_512>(salt, input),
        }
    }
}

/// One function for all four algorithms, where Java needed a base class and four
/// subclasses. `D: Digest` means "any type that implements the Digest trait".
fn hash_with<D: Digest>(salt: &[u8], mut input: impl Read) -> Result<Vec<u8>> {
    let mut digest = D::new();
    digest.update(salt);
    let mut buffer = [0; 4096];
    loop {
        let count = input.read(&mut buffer)?;
        if count == 0 {
            return Ok(digest.finalize().to_vec());
        }
        digest.update(&buffer[..count]);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const TEXT: &[u8] = b"The quick brown fox jumped over the lazy dog.";

    fn hex_hash(algorithm: Algorithm, salt: &str) -> String {
        hex::encode(algorithm.hash(salt.as_bytes(), TEXT).unwrap())
    }

    // The expected values are the ones in the Java HashServiceTest, as hex.
    #[test]
    fn matches_the_java_tests() {
        assert_eq!(
            hex_hash(Algorithm::Md5, ""),
            "5c6ffbdd40d9556b73a21e63c3e0e904"
        );
        assert_eq!(
            hex_hash(Algorithm::Sha1, ""),
            "c0854fb9fb03c41cce3802cb0d220529e6eef94e"
        );
        assert_eq!(
            hex_hash(Algorithm::Sha256, "rocksalt"),
            "49a13015649c08ba62622fb5b9b99769d41f76f5e4b260645fa3be289d0111aa"
        );
        assert_eq!(
            hex_hash(Algorithm::Sha256, "sodium chloride"),
            "d0ebc08db7b8ce59f898893efcb61f0ffba530a15cc5ef96310b0e3421c3bcaa"
        );
        assert_eq!(
            hex_hash(Algorithm::Sha3_512, ""),
            "99950edb50fca466dc6347f1005a1a5e91c9e3e7030db8b232e8c353319504874a021621d5f5d87bb3a042c866bed63c8d9f0ed942a5b7c9ab401d2c623c5613"
        );
    }
}
