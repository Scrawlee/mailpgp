//! Encrypts outgoing mail end to end when its recipient is on Proton Mail.
//!
//! Proton publishes the OpenPGP key of every address it hosts. [`Sealer`]
//! takes a finished message (RFC 5322, as any mail library writes it), looks
//! for the recipient's key and returns the same message as PGP/MIME (RFC
//! 3156), which Proton decrypts for its reader like any other mail. For
//! everyone else the message comes back untouched.
//!
//! ```no_run
//! # #[cfg(feature = "client")]
//! # async fn f(message: &[u8]) -> Result<(), Box<dyn std::error::Error>> {
//! let sealer = mailpgp::Sealer::new()?;
//! let mail = sealer.seal(message, "someone@proton.me").await?;
//! println!("{}", mail.status); // sealed
//! // Send mail.message over SMTP.
//! # Ok(()) }
//! ```
//!
//! [`seal_message`] and [`Directory`] do the same work without any network
//! access of their own.

#[cfg(feature = "client")]
mod client;
mod directory;
mod key;
mod message;

#[cfg(feature = "client")]
pub use client::{Sealed, Sealer};
pub use directory::{Config, Directory, MAX_ANSWER, Request, Status, Step};
pub use key::Key;
pub use message::seal_message;

/// Why a message could not be handled.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub enum Error {
    /// Not a bare address such as `someone@proton.me`.
    InvalidAddress,
    /// The message does not start with headers.
    InvalidMessage,
    /// The message is encrypted already.
    AlreadyEncrypted,
    /// No key in there can be encrypted to: none, or expired, revoked, for signing only.
    UnusableKey,
    /// The encryption itself failed.
    Encryption(String),
    /// The HTTP client could not be set up.
    Client(String),
}

impl Error {
    /// A name for code, the same in every language.
    pub fn code(&self) -> &'static str {
        match self {
            Self::InvalidAddress => "invalid-address",
            Self::InvalidMessage => "invalid-message",
            Self::AlreadyEncrypted => "already-encrypted",
            Self::UnusableKey => "unusable-key",
            Self::Encryption(_) => "encryption",
            Self::Client(_) => "client",
        }
    }
}

impl std::fmt::Display for Error {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::InvalidAddress => f.write_str("not a bare mail address"),
            Self::InvalidMessage => f.write_str("the message does not start with mail headers"),
            Self::AlreadyEncrypted => f.write_str("the message is already encrypted"),
            Self::UnusableKey => f.write_str("no usable encryption key"),
            Self::Encryption(e) => write!(f, "encryption failed: {e}"),
            Self::Client(e) => write!(f, "HTTP client: {e}"),
        }
    }
}

impl std::error::Error for Error {}
