//! AES in CBC mode with PKCS#7 padding, which Java calls "AES/CBC/PKCS5Padding".
//!
//! Files are processed in chunks, so their size doesn't matter.

use std::io::{BufRead, Read, Write};

use aes::{
    Aes128, Aes192, Aes256,
    cipher::{
        BlockCipherDecrypt, BlockCipherEncrypt, BlockModeDecrypt, BlockModeEncrypt, BlockSizeUser,
        KeyInit, KeyIvInit, array::Array, block_padding::Pkcs7, consts::U16,
    },
};

use super::Iv;
use crate::error::{Error, Result};

/// Must be a multiple of the 16-byte block size.
const CHUNK_SIZE: usize = 4096;

/// AES keys are 16, 24 or 32 bytes. This tool makes 32-byte keys, but the Java version
/// accepts all three.
pub fn check_key(key: &[u8]) -> Result<()> {
    match key.len() {
        16 | 24 | 32 => Ok(()),
        _ => Err(bad_key_length(key)),
    }
}

pub fn encrypt(key: &[u8], iv: &Iv, input: impl BufRead, output: impl Write) -> Result<()> {
    match key.len() {
        16 => encrypt_with::<Aes128>(key, iv, input, output),
        24 => encrypt_with::<Aes192>(key, iv, input, output),
        32 => encrypt_with::<Aes256>(key, iv, input, output),
        _ => Err(bad_key_length(key)),
    }
}

pub fn decrypt(key: &[u8], iv: &Iv, input: impl BufRead, output: impl Write) -> Result<()> {
    match key.len() {
        16 => decrypt_with::<Aes128>(key, iv, input, output),
        24 => decrypt_with::<Aes192>(key, iv, input, output),
        32 => decrypt_with::<Aes256>(key, iv, input, output),
        _ => Err(bad_key_length(key)),
    }
}

/// `C` is one of the AES types. The `where` clause lists what the function needs from
/// it: 16-byte blocks, and creation from a key.
fn encrypt_with<C>(
    key: &[u8],
    iv: &Iv,
    mut input: impl BufRead,
    mut output: impl Write,
) -> Result<()>
where
    C: BlockCipherEncrypt + KeyInit + BlockSizeUser<BlockSize = U16>,
{
    let mut cipher =
        cbc::Encryptor::<C>::new_from_slices(key, iv).map_err(|_| bad_key_length(key))?;
    let mut buffer = [0; CHUNK_SIZE];
    loop {
        let count = read_chunk(&mut input, &mut buffer)?;
        if count < CHUNK_SIZE {
            // The last chunk, possibly empty. Padding always adds 1 to 16 bytes, and
            // they fit because the chunk isn't full.
            let encrypted = cipher
                .encrypt_padded::<Pkcs7>(&mut buffer, count)
                .expect("a partial chunk has room for padding");
            output.write_all(encrypted)?;
            break;
        }
        cipher.encrypt_blocks(as_blocks(&mut buffer));
        output.write_all(&buffer)?;
    }
    output.flush()?;
    Ok(())
}

fn decrypt_with<C>(
    key: &[u8],
    iv: &Iv,
    mut input: impl BufRead,
    mut output: impl Write,
) -> Result<()>
where
    C: BlockCipherDecrypt + KeyInit + BlockSizeUser<BlockSize = U16>,
{
    let mut cipher =
        cbc::Decryptor::<C>::new_from_slices(key, iv).map_err(|_| bad_key_length(key))?;
    let mut buffer = [0; CHUNK_SIZE];
    loop {
        let count = read_chunk(&mut input, &mut buffer)?;
        // Only the last chunk has padding to remove, so look ahead for more data.
        // `fill_buf` shows what comes next without consuming it.
        let is_last = input.fill_buf()?.is_empty();
        if is_last {
            // Fails if the length isn't a multiple of 16 or the padding is wrong.
            let decrypted = cipher
                .decrypt_padded::<Pkcs7>(&mut buffer[..count])
                .map_err(|_| Error::BadCiphertext)?;
            output.write_all(decrypted)?;
            break;
        }
        cipher.decrypt_blocks(as_blocks(&mut buffer));
        output.write_all(&buffer)?;
    }
    output.flush()?;
    Ok(())
}

/// Views the buffer as 16-byte blocks, without copying it.
fn as_blocks(buffer: &mut [u8; CHUNK_SIZE]) -> &mut [Array<u8, U16>] {
    Array::slice_as_chunks_mut(buffer).0
}

/// Fills the buffer unless the input ends first, and returns the number of bytes read.
/// (A single `read` may return less than asked for, as in Java.)
fn read_chunk(input: &mut impl Read, buffer: &mut [u8]) -> Result<usize> {
    let mut filled = 0;
    while filled < buffer.len() {
        let count = input.read(&mut buffer[filled..])?;
        if count == 0 {
            break;
        }
        filled += count;
    }
    Ok(filled)
}

fn bad_key_length(key: &[u8]) -> Error {
    Error::invalid(format!(
        "Invalid key: expected 16, 24 or 32 bytes but found {}",
        key.len()
    ))
}

#[cfg(test)]
mod tests {
    use super::*;

    const IV: Iv = [7; 16];

    #[test]
    fn round_trips_at_every_boundary() {
        for key in [&[1; 16][..], &[2; 24], &[3; 32]] {
            for size in [0, 1, 15, 16, 17, 4095, 4096, 4097, 8192, 10_000] {
                let plaintext: Vec<u8> = (0..size).map(|i| i as u8).collect();
                let mut encrypted = Vec::new();
                encrypt(key, &IV, &plaintext[..], &mut encrypted).unwrap();
                assert_eq!(encrypted.len(), (size / 16 + 1) * 16);

                let mut decrypted = Vec::new();
                decrypt(key, &IV, &encrypted[..], &mut decrypted).unwrap();
                assert_eq!(decrypted, plaintext, "size {size}");
            }
        }
    }

    #[test]
    fn truncated_input_is_rejected() {
        let mut encrypted = Vec::new();
        encrypt(&[1; 32], &IV, &b"some text"[..], &mut encrypted).unwrap();
        let result = decrypt(&[1; 32], &IV, &encrypted[..10], Vec::new());
        assert!(matches!(result, Err(Error::BadCiphertext)));
    }

    #[test]
    fn wrong_key_length_is_rejected() {
        let result = encrypt(b"short", &IV, &b"text"[..], Vec::new());
        assert!(matches!(result, Err(Error::InvalidInput(_))));
    }
}
