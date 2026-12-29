//! The command line: which commands and options exist.
//!
//! `clap` plays the part JCommander played in Java. The structs below describe the
//! options, and `#[derive(...)]` generates the parser and the help text from them.
//! The `///` comments on the fields become the help text.

use std::{ffi::OsString, path::PathBuf};

use clap::{ArgAction, Args, Parser, Subcommand};

#[derive(Parser)]
#[command(name = env!("CARGO_BIN_NAME"), about, version,
    disable_help_flag = true,
    disable_help_subcommand = true
)]
pub struct Cli {
    /// Display system usage
    #[arg(short = '?', long, short_alias = 'h', action = ArgAction::Help, global = true)]
    help: Option<bool>,

    /// Print information about this tool
    #[arg(long)]
    pub about: bool,

    /// Suppress output
    #[arg(short, long, hide = true)]
    pub quiet: bool,

    #[command(subcommand)]
    pub command: Option<Command>,
}

/// Exactly one of these is chosen, and each carries its own options.
#[derive(Subcommand)]
pub enum Command {
    /// Generate cryptographic keys or key pairs
    Keys(KeysArgs),
    /// Generate hashes
    Hash(HashArgs),
    /// Generate universally unique IDs (UUIDs)
    Uuid,
    /// Generate byte strings for cryptographic inputs
    Bytes(BytesArgs),
    /// Encrypt a file
    Encrypt(EncryptArgs),
    /// Decrypt a file
    Decrypt(DecryptArgs),
}

#[derive(Args)]
pub struct KeysArgs {
    #[command(flatten)]
    pub kind: KeyKind,

    /// When generating symmetric keys, optionally create one from a password
    /// (you will be asked for it)
    #[arg(short, long)]
    pub password: bool,

    /// When generating symmetric keys with a password, optionally specify the salt
    #[arg(short, long, allow_hyphen_values = true)]
    pub salt: Option<String>,

    /// The file for the symmetric secret key
    #[arg(short, long)]
    pub key: Option<PathBuf>,

    /// The file for the asymmetric public key [also: -pub]
    #[arg(long)]
    pub public_key: Option<PathBuf>,

    /// The file for the asymmetric private key [also: -priv]
    #[arg(long)]
    pub private_key: Option<PathBuf>,
}

/// A clap "group": the user must pick exactly one of its flags.
/// This replaces the counting (`type++`) in the Java validators.
#[derive(Args)]
#[group(required = true, multiple = false)]
pub struct KeyKind {
    /// Create a symmetric secret key [also: -sym]
    #[arg(long)]
    pub symmetric: bool,

    /// Create a set of asymmetric public and private keys [also: -asym]
    #[arg(long)]
    pub asymmetric: bool,
}

#[derive(Args)]
pub struct HashArgs {
    #[command(flatten)]
    pub algorithm: HashAlgorithm,

    /// Optionally specify the salt
    #[arg(short, long, allow_hyphen_values = true)]
    pub salt: Option<String>,

    #[command(flatten)]
    pub source: HashSource,

    /// Optionally store the output as a binary file
    #[arg(short, long = "output-file")]
    pub output: Option<PathBuf>,
}

#[derive(Args)]
#[group(required = true, multiple = false)]
pub struct HashAlgorithm {
    /// Hash using MD5 [also: -md5]
    #[arg(long)]
    pub md5: bool,

    /// Hash using SHA-1 [also: -sha1]
    #[arg(long)]
    pub sha1: bool,

    /// Hash using SHA-256 [also: -sha256]
    #[arg(long)]
    pub sha256: bool,

    /// Hash using SHA3-512 [also: -sha512]
    #[arg(long)]
    pub sha512: bool,
}

#[derive(Args)]
#[group(required = true, multiple = false)]
pub struct HashSource {
    /// File to be hashed
    #[arg(short, long = "input-file")]
    pub input: Option<PathBuf>,

    /// Text to be hashed instead of using an input file
    #[arg(short, long, allow_hyphen_values = true)]
    pub text: Option<String>,

    /// Read standard input instead of using an input file [also: -in]
    #[arg(long)]
    pub stdin: bool,
}

#[derive(Args)]
pub struct BytesArgs {
    /// Number of bytes to generate in a random byte string
    #[arg(
        short = 'n',
        long,
        default_value_t = 16,
        allow_negative_numbers = true,
        value_parser = clap::value_parser!(u32).range(1..)
    )]
    pub length: u32,

    /// Text to be rendered as a hexadecimal byte string
    #[arg(short, long, allow_hyphen_values = true)]
    pub text: Option<String>,
}

#[derive(Args)]
pub struct EncryptArgs {
    #[command(flatten)]
    pub mode: CryptoMode,

    /// Specify the key for symmetric encryption, or where to create the encrypted
    /// secret key for hybrid encryption
    #[arg(short, long)]
    pub key: Option<PathBuf>,

    /// The file for the asymmetric public key [also: -pub]
    #[arg(long)]
    pub public_key: Option<PathBuf>,

    #[command(flatten)]
    pub io: FileArgs,
}

#[derive(Args)]
pub struct DecryptArgs {
    #[command(flatten)]
    pub mode: CryptoMode,

    /// Specify the key (or encrypted key) for decryption
    #[arg(short, long)]
    pub key: Option<PathBuf>,

    /// The file for the private key [also: -priv]
    #[arg(long)]
    pub private_key: Option<PathBuf>,

    #[command(flatten)]
    pub io: FileArgs,
}

#[derive(Args)]
#[group(required = true, multiple = false)]
pub struct CryptoMode {
    /// Use a single secret key [also: -sym]
    #[arg(long)]
    pub symmetric: bool,

    /// Use a public key to encrypt and a private key to decrypt [also: -asym]
    #[arg(long)]
    pub asymmetric: bool,

    /// Use a random secret key, itself protected by the public key [also: -hyb]
    #[arg(long)]
    pub hybrid: bool,
}

/// The options that `encrypt` and `decrypt` share.
#[derive(Args)]
pub struct FileArgs {
    /// 16-byte initialization vector, as a 32-character hex string;
    /// example: c6069ad81f8a6b8b281cb5627288c1e2 [also: -iv]
    #[arg(long, value_name = "HEX")]
    pub initialization_vector: Option<String>,

    #[command(flatten)]
    pub source: InputSource,

    /// File to store the result
    #[arg(short, long = "output-file")]
    pub output: PathBuf,
}

#[derive(Args)]
#[group(required = true, multiple = false)]
pub struct InputSource {
    /// File to read
    #[arg(short, long = "input-file")]
    pub input: Option<PathBuf>,

    /// Read standard input instead of using an input file [also: -in]
    #[arg(long)]
    pub stdin: bool,
}

/// The Java version's long names with a single dash. clap reads `-sym` as the three
/// short options `-s -y -m`, so we translate these before clap sees them.
const JAVA_OPTIONS: &[(&str, &str)] = &[
    ("-sym", "--symmetric"),
    ("-asym", "--asymmetric"),
    ("-hyb", "--hybrid"),
    ("-pub", "--public-key"),
    ("-priv", "--private-key"),
    ("-iv", "--initialization-vector"),
    ("-in", "--stdin"),
    ("-md5", "--md5"),
    ("-sha1", "--sha1"),
    ("-sha256", "--sha256"),
    ("-sha512", "--sha512"),
];

/// Options followed by a value, which must be left alone: in `-t -sym`, the user
/// wants the text "-sym".
const OPTIONS_WITH_VALUES: &[&str] = &[
    "-t",
    "--text",
    "-s",
    "--salt",
    "-n",
    "--length",
    "-k",
    "--key",
    "-i",
    "--input-file",
    "-o",
    "--output-file",
    "--public-key",
    "--private-key",
    "--initialization-vector",
];

/// Rewrites `-sym` as `--symmetric` and so on, so existing scripts keep working.
///
/// `impl Iterator` means "some type that iterates over these"; the compiler works
/// out which one, so there is no cost at run time.
pub fn expand_java_options(args: impl Iterator<Item = OsString>) -> Vec<OsString> {
    let mut previous_takes_value = false;
    args.map(|arg| {
        if previous_takes_value {
            previous_takes_value = false;
            return arg;
        }
        let arg = JAVA_OPTIONS
            .iter()
            .find(|(java, _)| arg == *java)
            .map_or(arg, |(_, long)| OsString::from(long));
        previous_takes_value = OPTIONS_WITH_VALUES.iter().any(|option| arg == *option);
        arg
    })
    .collect()
}

// Unit tests live next to the code. `#[cfg(test)]` leaves them out of normal builds.
#[cfg(test)]
mod tests {
    use super::*;
    use clap::CommandFactory;

    fn expand(args: &[&str]) -> Vec<OsString> {
        expand_java_options(args.iter().map(OsString::from))
    }

    #[test]
    fn option_definitions_are_consistent() {
        Cli::command().debug_assert();
    }

    #[test]
    fn java_options_are_translated() {
        assert_eq!(
            expand(&["x", "keys", "-asym", "-pub", "a", "-priv", "b"]),
            [
                "x",
                "keys",
                "--asymmetric",
                "--public-key",
                "a",
                "--private-key",
                "b"
            ]
        );
    }

    #[test]
    fn option_values_are_left_alone() {
        assert_eq!(
            expand(&["x", "hash", "-md5", "-t", "-sym"]),
            ["x", "hash", "--md5", "-t", "-sym"]
        );
    }
}
