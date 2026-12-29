//! Runs each command: opens files, calls the `crypto` module, prints results.

use std::{
    fs::{self, File},
    io::{self, BufRead, BufReader, BufWriter, IsTerminal, Read, Write},
    path::{Path, PathBuf},
};

use crate::{
    cli::{
        BytesArgs, Command, CryptoMode, DecryptArgs, EncryptArgs, HashArgs, InputSource, KeysArgs,
    },
    crypto::{Iv, asymmetric, hash::Algorithm, hybrid, keys, symmetric},
    error::{Error, IoContext, Result},
};

pub fn run(command: Command, quiet: bool) -> Result<()> {
    // `match` must cover every command. Add a seventh and this stops compiling
    // until you handle it here.
    let output = match command {
        Command::Keys(args) => generate_keys(args)?,
        Command::Hash(args) => hash(args)?,
        Command::Uuid => Some(uuid::Uuid::new_v4().to_string()),
        Command::Bytes(args) => Some(bytes(args)?),
        Command::Encrypt(args) => encrypt(args)?,
        Command::Decrypt(args) => decrypt(args)?,
    };
    if let Some(text) = output
        && !quiet
    {
        writeln!(io::stdout(), "{text}")?;
    }
    Ok(())
}

fn generate_keys(args: KeysArgs) -> Result<Option<String>> {
    if args.kind.symmetric {
        let path = require(args.key, "the symmetric key output file")?;
        let password = if args.password {
            read_password()?
        } else {
            String::new()
        };
        let key = if password.trim().is_empty() {
            keys::random_key()?
        } else {
            let salt = match args.salt {
                Some(salt) if !salt.trim().is_empty() => salt,
                _ => hex::encode(keys::random_bytes(256)?),
            };
            keys::key_from_password(&password, &salt)
        };
        write_file(&path, &key)?;
    } else {
        let public_path = require(args.public_key, "the asymmetric public key output file")?;
        let private_path = require(args.private_key, "the asymmetric private key output file")?;
        let pair = keys::generate_key_pair()?;
        write_file(&public_path, &pair.public_der)?;
        write_file(&private_path, &pair.private_der)?;
    }
    Ok(None)
}

fn hash(args: HashArgs) -> Result<Option<String>> {
    let algorithm = if args.algorithm.md5 {
        Algorithm::Md5
    } else if args.algorithm.sha1 {
        Algorithm::Sha1
    } else if args.algorithm.sha256 {
        Algorithm::Sha256
    } else {
        Algorithm::Sha3_512
    };

    // Three different reader types behind one variable. `Box<dyn Read>` is the closest
    // thing to declaring a Java variable as `InputStream`.
    let input: Box<dyn Read> = match (args.source.input, args.source.text) {
        (Some(path), _) => Box::new(open(&path)?),
        (None, Some(text)) => Box::new(io::Cursor::new(text)),
        (None, None) => Box::new(io::stdin().lock()),
    };

    let digest = algorithm.hash(args.salt.unwrap_or_default().as_bytes(), input)?;
    match args.output {
        Some(path) => {
            write_file(&path, &digest)?;
            Ok(None)
        }
        None => Ok(Some(hex::encode(digest))),
    }
}

fn bytes(args: BytesArgs) -> Result<String> {
    let length = args.length as usize;
    match args.text {
        Some(text) if !text.is_empty() => Ok(text_as_hex(&text, length)),
        _ => Ok(hex::encode(keys::random_bytes(length)?)),
    }
}

/// Cuts the text to `length` bytes, or pads it on the left with zeros.
fn text_as_hex(text: &str, length: usize) -> String {
    let bytes = text.as_bytes();
    let kept = &bytes[..bytes.len().min(length)]; // a slice: a view, not a copy
    let width = length * 2; // each byte is two hex characters
    format!("{:0>width$}", hex::encode(kept))
}

fn encrypt(args: EncryptArgs) -> Result<Option<String>> {
    let output = &args.io.output;
    // Everything that can be checked is checked before the output file is created,
    // so a mistyped key path doesn't wipe an existing file.
    match Mode::from(&args.mode) {
        Mode::Symmetric => {
            let iv = parse_iv(args.io.initialization_vector)?;
            let key = read_key(args.key, "the symmetric key file")?;
            symmetric::check_key(&key)?;
            let input = open_source(&args.io.source, output)?;
            symmetric::encrypt(&key, &iv, input, create(output)?)?;
        }
        Mode::Asymmetric => {
            let public_key = read_key(args.public_key, "the public key file")?;
            let mut input = open_source(&args.io.source, output)?;
            let mut plaintext = Vec::new();
            input.read_to_end(&mut plaintext)?;
            write_file(output, &asymmetric::encrypt(&public_key, &plaintext)?)?;
        }
        Mode::Hybrid => {
            let iv = parse_iv(args.io.initialization_vector)?;
            let key_path = require(args.key, "the symmetric key file")?;
            let public_key = read_key(args.public_key, "the public key file")?;
            let session_key = hybrid::SessionKey::generate(&public_key)?;
            let input = open_source(&args.io.source, output)?;
            symmetric::encrypt(&session_key.secret, &iv, input, create(output)?)?;
            write_file(&key_path, &session_key.encrypted)?;
        }
    }
    Ok(None)
}

fn decrypt(args: DecryptArgs) -> Result<Option<String>> {
    let output = &args.io.output;
    match Mode::from(&args.mode) {
        Mode::Symmetric => {
            let iv = parse_iv(args.io.initialization_vector)?;
            let key = read_key(args.key, "the symmetric key file")?;
            symmetric::check_key(&key)?;
            let input = open_source(&args.io.source, output)?;
            symmetric::decrypt(&key, &iv, input, create(output)?)?;
        }
        Mode::Asymmetric => {
            let private_key = read_key(args.private_key, "the private key file")?;
            let mut input = open_source(&args.io.source, output)?;
            let mut ciphertext = Vec::new();
            input.read_to_end(&mut ciphertext)?;
            write_file(output, &asymmetric::decrypt(&private_key, &ciphertext)?)?;
        }
        Mode::Hybrid => {
            let iv = parse_iv(args.io.initialization_vector)?;
            let encrypted_key = read_key(args.key, "the symmetric key file")?;
            let private_key = read_key(args.private_key, "the private key file")?;
            let key = hybrid::recover_key(&private_key, &encrypted_key)?;
            let input = open_source(&args.io.source, output)?;
            symmetric::decrypt(&key, &iv, input, create(output)?)?;
        }
    }
    Ok(None)
}

/// Three booleans of which one is true, turned into the thing they really mean.
enum Mode {
    Symmetric,
    Asymmetric,
    Hybrid,
}

impl From<&CryptoMode> for Mode {
    fn from(flags: &CryptoMode) -> Self {
        if flags.symmetric {
            Mode::Symmetric
        } else if flags.asymmetric {
            Mode::Asymmetric
        } else {
            Mode::Hybrid
        }
    }
}

// ---- Helpers ----

/// Turns a missing option into an error. There is no null in Rust: a value that may be
/// absent is an `Option<T>`, and you can't use it without handling `None`.
fn require<T>(value: Option<T>, what: &str) -> Result<T> {
    value.ok_or_else(|| Error::invalid(format!("You must specify {what}")))
}

fn parse_iv(text: Option<String>) -> Result<Iv> {
    let text = require(text, "the initialization vector")?;
    let bytes = hex::decode(text).map_err(|e| {
        Error::invalid(format!(
            "Initialization vector was not a valid byte string: {e}"
        ))
    })?;
    // Vec<u8> can be any length and [u8; 16] can't, so the conversion checks it.
    bytes
        .try_into()
        .map_err(|_| Error::invalid("Initialization vector must represent exactly 16 bytes"))
}

fn read_key(path: Option<PathBuf>, what: &str) -> Result<Vec<u8>> {
    let path = require(path, what)?;
    let key = fs::read(&path).context("Could not read", &path)?;
    if key.is_empty() {
        return Err(Error::invalid(format!(
            "Key file {} is empty",
            path.display()
        )));
    }
    Ok(key)
}

fn open(path: &Path) -> Result<BufReader<File>> {
    Ok(BufReader::new(
        File::open(path).context("Could not open", path)?,
    ))
}

fn create(path: &Path) -> Result<BufWriter<File>> {
    Ok(BufWriter::new(
        File::create(path).context("Could not create", path)?,
    ))
}

fn write_file(path: &Path, data: &[u8]) -> Result<()> {
    fs::write(path, data).context("Could not write", path)
}

/// Opens the input, and refuses to continue if the output is the same file: creating
/// the output would empty it before we had read it.
fn open_source(source: &InputSource, output: &Path) -> Result<Box<dyn BufRead>> {
    let Some(path) = &source.input else {
        return Ok(Box::new(io::stdin().lock()));
    };
    let input = open(path)?;
    if let (Ok(a), Ok(b)) = (path.canonicalize(), output.canonicalize())
        && a == b
    {
        return Err(Error::invalid(
            "The input and output must be different files",
        ));
    }
    Ok(Box::new(input))
}

/// Asks for the password without showing it, or reads one line if input is piped in.
fn read_password() -> Result<String> {
    if io::stdin().is_terminal() {
        return Ok(rpassword::prompt_password("Password: ")?);
    }
    let mut line = String::new();
    if io::stdin().lock().read_line(&mut line)? == 0 {
        return Err(Error::invalid("No password was given on standard input"));
    }
    Ok(line.trim_end_matches(['\r', '\n']).to_string())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn text_is_padded_or_cut_to_length() {
        assert_eq!(
            text_as_hex("Hello World!", 16),
            "0000000048656c6c6f20576f726c6421"
        );
        assert_eq!(text_as_hex("Hello World!", 5), "48656c6c6f");
        assert_eq!(text_as_hex("Hello", 5), "48656c6c6f");
    }

    #[test]
    fn iv_must_be_16_bytes_of_hex() {
        let parse = |s: &str| parse_iv(Some(s.to_string()));
        assert!(parse("c6069ad81f8a6b8b281cb5627288c1e2").is_ok());
        assert!(parse("C6069AD81F8A6B8B281CB5627288C1E2").is_ok());
        assert!(parse("abcd").is_err());
        assert!(parse("abc").is_err());
        assert!(parse("zz").is_err());
        assert!(parse_iv(None).is_err());
    }
}
