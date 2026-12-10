//! Moving the bytes of a message to a server and back.
//!
//! A [`Transport`] sends one encoded request and returns the encoded
//! response; it knows nothing about what the bytes mean. The layers below
//! never do I/O, so everything that can block or fail on the network is here.
//!
//! - [`tls`]: messages straight over TLS, the transport every KMIP server
//!   must offer (port 5696).
//! - [`https`]: each message as the body of an HTTP `POST` over TLS.
//!
//! - [`listener`]: accepting the connections a server opens to send its own
//!   requests (see [`s2c`](crate::s2c)), over TLS or HTTPS.
//!
//! With the feature `tokio`, `transport::aio` has the same two transports for the
//! asynchronous client.
//!
//! All write messages in TTLV unless set to another [`Encoding`] (JSON or
//! XML); whichever they use on the connection, they take and return TTLV.
//!
//! Anything that implements [`Transport`] can be given to
//! [`Client::over`](crate::Client::over): a test double, a tunnel, a
//! transport this library does not have.

#[cfg(feature = "tokio")]
pub mod aio;
mod encoding;
pub mod https;
pub mod listener;
pub mod tls;
mod unread;

pub use encoding::Encoding;
pub use unread::UnreadAnswer;

use std::fmt;
use std::io;

use crate::codec::{self, Naming};
use crate::ttlv;

/// A way of exchanging messages with one server.
///
/// A transport can be moved to another thread (`Send`), so that a
/// [`Client`](crate::Client) can: that is what lets a
/// [`Pool`](crate::client::Pool) share connections between threads.
pub trait Transport: Send {
    /// Sends `request` and returns the response to it.
    ///
    /// After an error the connection is in an unknown state and must not be
    /// used again, except after three errors that leave it as it was:
    /// [`Error::Configuration`], [`Error::Encoding`] (nothing was sent) and
    /// [`Error::DecodeText`] (the answer was read whole). A
    /// [`Client`](crate::Client) drops its transport after any other error,
    /// and keeps it after those three; a transport of its own returns them
    /// only when that holds.
    fn exchange(&mut self, request: &[u8]) -> Result<Vec<u8>, Error>;

    /// Like [`exchange`](Transport::exchange), keeping the response as it
    /// was written on the connection when that was JSON or XML: the client
    /// gives it to the application beside the typed response.
    ///
    /// The default is for transports that only carry TTLV.
    fn exchange_keeping_text(&mut self, request: &[u8]) -> Result<Received, Error> {
        let ttlv = self.exchange(request)?;
        Ok(Received { ttlv, text: None })
    }

    /// Like [`exchange_keeping_text`](Transport::exchange_keeping_text),
    /// writing and reading JSON and XML for this exchange as `naming` says
    /// instead of as the transport was told: for a call with settings of
    /// its own ([`client::Settings`](crate::client::Settings)).
    ///
    /// The default, for transports that only carry TTLV, ignores `naming`.
    fn exchange_naming(&mut self, request: &[u8], naming: &Naming) -> Result<Received, Error> {
        let _ = naming;
        self.exchange_keeping_text(request)
    }

    /// The same connection as a [`Responder`], if the server can send
    /// requests on it once the two ends exchange roles (*Set Endpoint
    /// Role*). `None`, the default, for transports that only work one way.
    fn responder(&mut self) -> Option<&mut dyn Responder> {
        None
    }

    /// The encoding the messages travel in on the connection, if the
    /// transport knows it. The client tells it with a refusal of the server
    /// ([`client::Sent`](crate::client::Sent)), for a hint that fits how
    /// the request was written. `None`, the default: not known.
    fn encoding(&self) -> Option<Encoding> {
        None
    }
}

/// A response, as [`Transport::exchange_keeping_text`] returns it. Both
/// parts hold whatever secrets the response does: erasing them is up to
/// whoever takes them.
#[derive(Debug)]
pub struct Received {
    /// The response in TTLV.
    pub ttlv: Vec<u8>,
    /// The response as it was written on the connection and its encoding,
    /// if that was not TTLV.
    pub text: Option<(Encoding, Vec<u8>)>,
}

/// A connection on which the other end sends the requests: the reverse of a
/// [`Transport`].
pub trait Responder {
    /// Waits for the next request. `None` if the other end closed the
    /// connection instead of sending one.
    fn receive(&mut self) -> Result<Option<Vec<u8>>, Error>;

    /// Sends the response to the request just received.
    fn reply(&mut self, response: &[u8]) -> Result<(), Error>;

    /// The limits the requests received are read within: those the
    /// connection was made with ([`TlsConfig::limits`](tls::TlsConfig::limits),
    /// [`ListenerConfig::limits`](listener::ListenerConfig::limits)).
    /// [`s2c::serve`](crate::s2c::serve) decodes each request within them.
    /// The default, for a responder of a program's own, is
    /// [`Limits::default`](crate::ttlv::Limits::default).
    fn limits(&self) -> crate::ttlv::Limits {
        crate::ttlv::Limits::default()
    }
}

impl<T: Transport + ?Sized> Transport for Box<T> {
    fn exchange(&mut self, request: &[u8]) -> Result<Vec<u8>, Error> {
        (**self).exchange(request)
    }

    fn exchange_keeping_text(&mut self, request: &[u8]) -> Result<Received, Error> {
        (**self).exchange_keeping_text(request)
    }

    fn exchange_naming(&mut self, request: &[u8], naming: &Naming) -> Result<Received, Error> {
        (**self).exchange_naming(request, naming)
    }

    fn responder(&mut self) -> Option<&mut dyn Responder> {
        (**self).responder()
    }

    fn encoding(&self) -> Option<Encoding> {
        (**self).encoding()
    }
}

/// A failure to exchange a message.
///
/// The enum is `#[non_exhaustive]`: a `match` on it needs a `_` arm, and a
/// variant added later is not a breaking change.
#[derive(Debug)]
#[non_exhaustive]
pub enum Error {
    /// A setting is not usable: an unreadable or invalid certificate or key
    /// file, a rejected cipher list, a host that is not a name or an address
    /// alone (one with a port)... Nothing was sent.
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
    /// A message could not be written in the JSON or XML encoding of the
    /// connection: XML cannot hold every character a text may have, and
    /// neither holds a structure nested deeper than the limit. Nothing was
    /// sent.
    Encoding(String),
    /// What the other end sent arrived whole but is not a KMIP message in
    /// the JSON or XML encoding of the connection. A
    /// [`Client`](crate::Client) reports such a response as
    /// [`Error::DecodeText`](crate::Error::DecodeText), with the other
    /// responses that cannot be read: the exchange itself worked. A request
    /// of the server ([`Client::serve`](crate::Client::serve), a listener)
    /// keeps this error.
    DecodeText {
        /// The encoding of the connection.
        encoding: Encoding,
        /// What is wrong, and where in the message.
        error: codec::Error,
        /// The start of the answer, up to [`UnreadAnswer::MAX`] bytes, when
        /// the transport read it for a client
        /// ([`Transport::exchange_keeping_text`],
        /// [`Transport::exchange_naming`]): the client keeps it in its own
        /// error only if it was told to
        /// ([`ClientBuilder::keep_unread_answer`](crate::client::ClientBuilder::keep_unread_answer)),
        /// and erases it otherwise. `None` for a request of the server.
        /// It can hold secrets, and neither `Display` nor `Debug` shows it.
        answer: Option<UnreadAnswer>,
    },
    /// The server did not answer the HTTP request with a KMIP message: a
    /// status other than 200, or not HTTP at all.
    Http(String),
    /// The [`Listener`](listener::Listener) was closed
    /// ([`Listener::close`](listener::Listener::close)): what
    /// [`accept`](listener::Listener::accept) returns from then on,
    /// including an `accept` that was waiting. Not a failure: the end of
    /// accepting.
    ListenerClosed,
}

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Error::Configuration(reason) => write!(f, "invalid transport settings: {reason}"),
            Error::Io(error) => write!(f, "connection failed: {error}"),
            Error::Handshake(reason) => write!(f, "TLS handshake failed: {reason}"),
            Error::Framing(error) => write!(f, "not a KMIP message: {error}"),
            Error::Encoding(reason) => write!(f, "cannot write the message: {reason}"),
            Error::DecodeText {
                encoding, error, ..
            } => {
                write!(f, "not a KMIP message in {}: {error}", encoding.name())
            }
            Error::Http(reason) => write!(f, "HTTP request failed: {reason}"),
            Error::ListenerClosed => f.write_str("the listener was closed"),
        }
    }
}

impl std::error::Error for Error {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Error::Io(error) => Some(error),
            Error::Framing(error) => Some(error),
            Error::DecodeText { error, .. } => Some(error),
            Error::Configuration(_)
            | Error::Handshake(_)
            | Error::Encoding(_)
            | Error::Http(_)
            | Error::ListenerClosed => None,
        }
    }
}

impl From<io::Error> for Error {
    fn from(error: io::Error) -> Error {
        // One kind for a connection the other end closed, whatever the
        // version of OpenSSL calls it.
        let closed = tls::closed_without_notice(&error);
        let error = tls::without_source_lines(error);
        if closed {
            return Error::Io(io::Error::new(io::ErrorKind::UnexpectedEof, error));
        }
        Error::Io(error)
    }
}

/// Makes room in `buffer` for `additional` more bytes without leaving a copy
/// of what it holds behind. A `Vec` that grows moves its bytes and frees the
/// old allocation as it is; here the bytes move to a larger buffer and the
/// old one is erased. The new one is at least twice as large, so that
/// growing a byte at a time costs no more than `Vec` does.
pub(crate) fn reserve_erasing(buffer: &mut zeroize::Zeroizing<Vec<u8>>, additional: usize) {
    let needed = buffer.len().saturating_add(additional);
    if needed <= buffer.capacity() {
        return;
    }
    let mut larger = Vec::with_capacity(needed.max(buffer.capacity().saturating_mul(2)));
    larger.extend_from_slice(buffer);
    // The old buffer is erased as it is dropped.
    *buffer = zeroize::Zeroizing::new(larger);
}

/// Appends `bytes` to `buffer` without leaving a copy behind
/// ([`reserve_erasing`]).
pub(crate) fn append_erasing(buffer: &mut zeroize::Zeroizing<Vec<u8>>, bytes: &[u8]) {
    reserve_erasing(buffer, bytes.len());
    buffer.extend_from_slice(bytes);
}

/// What the fuzzers in `fuzz/` call: the parts of the transports that read
/// what the other end sends, given bytes instead of a connection. Only
/// there when the crate is built for fuzzing; not part of the API.
#[cfg(fuzzing)]
#[doc(hidden)]
pub mod fuzzing {
    use std::io::BufReader;

    use super::{Encoding, https};
    use crate::codec::Naming;
    use crate::ttlv::Limits;

    /// An HTTP response, as the HTTPS transport reads it.
    pub fn http_response(bytes: &[u8]) {
        let limits = Limits::default();
        if let Ok(response) = https::Response::read(&mut &bytes[..], &limits) {
            let _ = response.message();
        }
    }

    /// An HTTP request, as the listener reads it.
    pub fn http_request(bytes: &[u8]) {
        let mut reader = BufReader::new(bytes);
        if let Ok(line) = https::read_line(&mut reader) {
            let version = line.rsplit(' ').next().unwrap_or_default();
            let _ = https::Rest::read(&mut reader, version, false, &Limits::default());
        }
    }

    /// A message in `encoding` on a stream that does not say where it ends,
    /// and its translation to TTLV.
    pub fn stream(encoding: Encoding, bytes: &[u8]) {
        let limits = Limits::default();
        if let Ok(message) = encoding.read_from(&mut &bytes[..], &limits) {
            let _ = encoding.read(message, &limits, &Naming::default());
        }
    }
}
