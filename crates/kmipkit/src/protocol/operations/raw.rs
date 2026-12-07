//! The server's response as it arrived, kept beside the typed response.

use std::fmt;
use std::sync::Arc;

use crate::Secret;
use crate::ttlv::{self, DecodeError, Ttlv};

/// The whole response message a typed response was read from: header and
/// every batch item, in TTLV.
///
/// Every response type has one, in its `raw` field, filled by the client
/// when the response arrives. It is there for what the typed fields do not
/// give: logging or storing exactly what the server said, reading the
/// message header, or looking at an item this library has no field for.
///
/// - The bytes are TTLV whatever the connection uses: with JSON or XML, they
///   are the translation the transport made, not the text received.
/// - The responses of a batch share one message, so they have the same
///   `Raw` (it is shared, not copied).
/// - A response can carry a key, so the bytes are erased from memory when
///   the last response that holds them is dropped, like a
///   [`Secret`]; `Debug` shows only their length.
/// - It is where a response came from, not part of what it says: two
///   responses with the same fields are equal whatever their `raw`, and
///   encoding a response ignores it. A response built in code has an empty
///   one ([`Raw::default`]).
///
/// ```no_run
/// # fn example(client: &mut kmipkit::Client) -> Result<(), Box<dyn std::error::Error>> {
/// let created = client.create_aes_key(256).send()?;
/// let bytes: &[u8] = created.raw.bytes();           // the message, in TTLV
/// let message = created.raw.tree()?;                // the same, as a tree
/// println!("{}", kmipkit::codec::json::encode(&message)?);
/// # let _ = bytes;
/// # Ok(())
/// # }
/// ```
#[derive(Clone, Default)]
pub struct Raw(Arc<Secret<Vec<u8>>>);

impl Raw {
    /// Takes the bytes of a response message.
    pub fn new(message: impl Into<Secret<Vec<u8>>>) -> Raw {
        Raw(Arc::new(message.into()))
    }

    /// The message, in TTLV. Empty for a response that did not come from a
    /// server.
    pub fn bytes(&self) -> &[u8] {
        &self.0
    }

    /// Whether there is no message: the response was built in code.
    pub fn is_empty(&self) -> bool {
        self.0.is_empty()
    }

    /// The message as a tree of items, for reading it or writing it in
    /// another encoding ([`codec`](crate::codec)). The tree is erased when
    /// dropped, too.
    pub fn tree(&self) -> Result<Ttlv, DecodeError> {
        ttlv::decode(&self.0)
    }
}

impl PartialEq for Raw {
    /// Always true: see the type's documentation.
    fn eq(&self, _other: &Raw) -> bool {
        true
    }
}

impl Eq for Raw {}

impl fmt::Debug for Raw {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "Raw({} bytes)", self.0.len())
    }
}
