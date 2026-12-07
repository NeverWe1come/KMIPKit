//! Moving the bytes of a message to a server and back.
//!
//! A [`Transport`] sends one encoded request and returns the encoded
//! response; it knows nothing about what the bytes mean. The layers below
//! never do I/O, so everything that can block or fail on the network is here.
//!
//! - [`tls`]: TTLV over TLS, the transport every KMIP server must offer
//!   (port 5696).
//!
//! Anything that implements [`Transport`] can be given to
//! [`Client::over`](crate::Client::over): a test double, a tunnel, a
//! transport this library does not have.

pub mod tls;

use std::fmt;
use std::io;

use crate::ttlv;

/// A way of exchanging messages with one server.
pub trait Transport {
    /// Sends `request` and returns the response to it.
    ///
    /// After an error the connection is in an unknown state and must not be
    /// used again.
    fn exchange(&mut self, request: &[u8]) -> Result<Vec<u8>, Error>;
}

/// A failure to exchange a message.
#[derive(Debug)]
pub enum Error {
    /// A setting is not usable: an unreadable or invalid certificate or key
    /// file, a rejected cipher list...
    Configuration(String),
    /// The connection could not be opened, or failed or timed out while in
    /// use.
    Io(io::Error),
    /// The TLS handshake failed: the server's certificate was not accepted,
    /// the server rejected ours, or no protocol version or cipher suite is
    /// shared.
    Handshake(String),
    /// What the server sent does not start like a KMIP message, or is larger
    /// than the limit.
    Framing(ttlv::DecodeError),
}

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Error::Configuration(reason) => write!(f, "invalid transport settings: {reason}"),
            Error::Io(error) => write!(f, "connection failed: {error}"),
            Error::Handshake(reason) => write!(f, "TLS handshake failed: {reason}"),
            Error::Framing(error) => write!(f, "not a KMIP message: {error}"),
        }
    }
}

impl std::error::Error for Error {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Error::Io(error) => Some(error),
            Error::Framing(error) => Some(error),
            Error::Configuration(_) | Error::Handshake(_) => None,
        }
    }
}

impl From<io::Error> for Error {
    fn from(error: io::Error) -> Error {
        Error::Io(error)
    }
}
