//! Hybrid encryption: AES for the data, and RSA for the AES key.

use super::{
    asymmetric,
    keys::{self, SecretKey},
};
use crate::error::Result;

/// A one-time AES key, together with a copy that only the private key can open.
pub struct SessionKey {
    pub secret: SecretKey,
    pub encrypted: Vec<u8>,
}

impl SessionKey {
    pub fn generate(public_key_der: &[u8]) -> Result<Self> {
        let secret = keys::random_key()?;
        let encrypted = asymmetric::encrypt(public_key_der, &secret)?;
        Ok(Self { secret, encrypted })
    }
}

/// Gets the AES key back. This returns a `Vec` rather than a `SecretKey` because the
/// file may hold a key of another length, made with a different tool.
pub fn recover_key(private_key_der: &[u8], encrypted_key: &[u8]) -> Result<Vec<u8>> {
    let key = asymmetric::decrypt(private_key_der, encrypted_key)?;
    super::symmetric::check_key(&key)?;
    Ok(key)
}
