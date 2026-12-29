//! Everything that can go wrong, as one enum.
//!
//! Rust has no exceptions. A function that can fail returns `Result<T, Error>`, and
//! the caller must deal with it, usually by passing it up with the `?` operator.

use std::{io, path::Path};

/// `thiserror` writes the `Display` text from each `#[error("...")]` line.
#[derive(Debug, thiserror::Error)]
pub enum Error {
    /// The user asked for something that can't work.
    #[error("{0}")]
    InvalidInput(String),

    /// The input is damaged, or the key or IV doesn't match it.
    #[error("Could not decrypt: the input is damaged, or the key is wrong")]
    BadCiphertext,

    #[error("{context}: {source}")]
    Io { context: String, source: io::Error },

    #[error("The operating system could not provide random data: {0}")]
    Random(#[from] getrandom::Error),
}

/// Shorthand, so signatures can say `Result<Vec<u8>>`.
pub type Result<T> = std::result::Result<T, Error>;

impl Error {
    pub fn invalid(message: impl Into<String>) -> Self {
        Error::InvalidInput(message.into())
    }

    /// The Java version's exit codes: 1 for bad input, -1 for everything else.
    /// (Linux shells show -1 as 255.)
    pub fn exit_code(&self) -> i32 {
        match self {
            Error::InvalidInput(_) => 1,
            Error::BadCiphertext | Error::Io { .. } | Error::Random(_) => -1,
        }
    }
}

/// Lets any I/O call say what it was doing: `File::open(p).context("Could not open", p)?`
///
/// This is an extension trait: it adds a method to a type we don't own.
pub trait IoContext<T> {
    fn context(self, action: &str, path: &Path) -> Result<T>;
}

impl<T> IoContext<T> for io::Result<T> {
    fn context(self, action: &str, path: &Path) -> Result<T> {
        self.map_err(|source| Error::Io {
            context: format!("{action} {}", path.display()),
            source,
        })
    }
}

/// For streams, where we don't know the path. Allows a plain `?` on I/O calls.
impl From<io::Error> for Error {
    fn from(source: io::Error) -> Self {
        Error::Io {
            context: "Could not read or write data".into(),
            source,
        }
    }
}
