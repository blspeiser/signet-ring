//! Generating keys.

use getrandom::SysRng;
use rsa::{
    PrivateKey,
    pkcs8::{EncodePrivateKey, EncodePublicKey},
};
use sha2::Sha256;

use crate::error::{Error, Result};

const RSA_KEY_BITS: usize = 2048;
const PBKDF2_ROUNDS: u32 = 65_536;

/// A 256-bit AES key.
pub type SecretKey = [u8; 32];

/// An RSA key pair in the formats Java's `getEncoded()` produces.
pub struct KeyPair {
    /// X.509 SubjectPublicKeyInfo, DER-encoded
    pub public_der: Vec<u8>,
    /// PKCS#8, DER-encoded
    pub private_der: Vec<u8>,
}

/// Random bytes from the operating system's secure generator.
pub fn random_bytes(count: usize) -> Result<Vec<u8>> {
    let mut bytes = vec![0; count];
    getrandom::fill(&mut bytes)?;
    Ok(bytes)
}

pub fn random_key() -> Result<SecretKey> {
    let mut key = SecretKey::default();
    getrandom::fill(&mut key)?;
    Ok(key)
}

/// The same password and salt always give the same key (PBKDF2 with HMAC-SHA-256).
pub fn key_from_password(password: &str, salt: &str) -> SecretKey {
    pbkdf2::pbkdf2_hmac_array::<Sha256, 32>(password.as_bytes(), salt.as_bytes(), PBKDF2_ROUNDS)
}

pub fn generate_key_pair() -> Result<KeyPair> {
    let failed = |e: &dyn std::fmt::Display| Error::invalid(format!("Could not create keys: {e}"));
    let private = PrivateKey::new(&mut SysRng, RSA_KEY_BITS).map_err(|e| failed(&e))?;
    let public_der = private
        .to_public_key()
        .to_public_key_der()
        .map_err(|e| failed(&e))?;
    let private_der = private.to_pkcs8_der().map_err(|e| failed(&e))?;
    Ok(KeyPair {
        public_der: public_der.as_bytes().to_vec(),
        private_der: private_der.as_bytes().to_vec(),
    })
}
