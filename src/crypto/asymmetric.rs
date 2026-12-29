//! RSA with OAEP padding, for small inputs only.

use getrandom::SysRng;
use rsa::{
    Oaep, PrivateKey, PublicKey,
    pkcs8::{DecodePrivateKey, DecodePublicKey},
    traits::PublicKeyParts,
};
use sha1::Sha1;
use sha2::Sha256;

use crate::error::{Error, Result};

/// OAEP uses a hash in two places, and Java's "OAEPWithSHA-256AndMGF1Padding" uses
/// SHA-256 for the first but SHA-1 for the second (MGF1). Using SHA-256 for both looks
/// right, but could not read files made by the Java version.
fn padding() -> Oaep<Sha256, Sha1> {
    Oaep::new_with_mgf_hash()
}

/// OAEP uses up two SHA-256 hashes and two bytes of every message.
const PADDING_OVERHEAD: usize = 2 * 32 + 2;

pub fn encrypt(public_key_der: &[u8], plaintext: &[u8]) -> Result<Vec<u8>> {
    let key = PublicKey::from_public_key_der(public_key_der)
        .map_err(|_| Error::invalid("Invalid public key data"))?;
    let limit = key.size().saturating_sub(PADDING_OVERHEAD);
    if plaintext.len() > limit {
        return Err(Error::invalid(format!(
            "RSA encryption with this key is limited to {limit} bytes, and the input has {}. \
             For larger files, use hybrid encryption instead.",
            plaintext.len()
        )));
    }
    key.encrypt(&mut SysRng, padding(), plaintext)
        .map_err(|e| Error::invalid(format!("Could not encrypt: {e}")))
}

pub fn decrypt(private_key_der: &[u8], ciphertext: &[u8]) -> Result<Vec<u8>> {
    let key = PrivateKey::from_pkcs8_der(private_key_der)
        .map_err(|_| Error::invalid("Invalid private key data"))?;
    key.decrypt(padding(), ciphertext).map_err(|_| {
        Error::invalid("Invalid input: it is damaged, or the private key doesn't match")
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::crypto::keys::generate_key_pair;

    #[test]
    fn round_trips_up_to_the_size_limit() {
        let pair = generate_key_pair().unwrap();
        let largest = [42; 190];
        let encrypted = encrypt(&pair.public_der, &largest).unwrap();
        assert_eq!(decrypt(&pair.private_der, &encrypted).unwrap(), largest);
        assert!(encrypt(&pair.public_der, &[42; 191]).is_err());
    }
}
