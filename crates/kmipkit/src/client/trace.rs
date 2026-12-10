//! What a client can tell about each exchange as it happens: see
//! [`ClientBuilder::trace`](super::ClientBuilder::trace).

use std::fmt;
use std::sync::Arc;
use std::time::Duration;

/// Something a client did, given to the function set with
/// [`ClientBuilder::trace`](super::ClientBuilder::trace).
///
/// The messages are text made by [`codec::describe`](crate::codec::describe):
/// readable, and without the values that may be secret (keys, data,
/// passwords), so an event can be written to a log as it is.
/// `to_string()` gives the whole event as text.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub enum Event {
    /// A request message is about to be sent.
    Request {
        /// The message.
        message: String,
    },
    /// A response message arrived and is valid TTLV, JSON or XML. It may
    /// still say that the server refused the request.
    Response {
        /// The message.
        message: String,
        /// The time since the request was first sent.
        elapsed: Duration,
    },
    /// The connection was lost and another is being opened.
    Reconnecting {
        /// The server's host.
        host: String,
        /// The server's port.
        port: u16,
    },
    /// An exchange failed and the request is being sent again; or the first
    /// connection could not be opened and is being tried again
    /// ([`ClientBuilder::connect_retry`](super::ClientBuilder::connect_retry)).
    Retrying {
        /// Which repetition this is, from 1.
        attempt: u32,
        /// How many the client was told it may make.
        attempts: u32,
        /// Why the exchange failed.
        error: String,
    },
    /// A call failed: this is the error it returns.
    Failed {
        /// The error.
        error: String,
        /// What may fix it ([`Error::hint`](super::Error::hint)).
        hint: Option<String>,
    },
}

impl fmt::Display for Event {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Event::Request { message } => write!(f, "kmip: request\n{message}"),
            Event::Response { message, elapsed } => {
                let elapsed = crate::logging::Time(*elapsed);
                write!(f, "kmip: response after {elapsed}\n{message}")
            }
            Event::Reconnecting { host, port } => {
                write!(
                    f,
                    "kmip: connection lost, connecting to {host}:{port} again"
                )
            }
            Event::Retrying {
                attempt,
                attempts,
                error,
            } => write!(f, "kmip: retry {attempt} of {attempts} after: {error}"),
            Event::Failed { error, hint } => {
                write!(f, "kmip: failed: {error}")?;
                if let Some(hint) = hint {
                    write!(f, "\nkmip: hint: {hint}")?;
                }
                Ok(())
            }
        }
    }
}

/// The function events are given to. Shared by the clients of a pool.
#[derive(Clone)]
pub(crate) struct Tracer(Arc<dyn Fn(&Event) + Send + Sync>);

impl Tracer {
    pub(super) fn new(function: impl Fn(&Event) + Send + Sync + 'static) -> Tracer {
        Tracer(Arc::new(function))
    }

    pub(super) fn emit(&self, event: &Event) {
        (self.0)(event);
    }
}

impl fmt::Debug for Tracer {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("Tracer")
    }
}
