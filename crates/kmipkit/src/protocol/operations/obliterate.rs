//! *Obliterate*: removes an object and every trace of it from the server.
//!
//! Specification: *Obliterate* in *Client-to-Server Operations* (KMIP 3.0
//! only).

use crate::protocol::Identifier;
use crate::protocol::layout::{Required, Typed};

payload! {
    /// The request payload of *Obliterate*.
    pub struct ObliterateRequest in RequestPayload {
        /// *Unique Identifier* of the object to obliterate.
        pub unique_identifier: Identifier = Required<Typed<Identifier>>[UniqueIdentifier],
    }
}

operation!(ObliterateRequest, Obliterate, ObliterateResponse);

payload! {
    /// The response payload of *Obliterate*: empty.
    #[derive(Default)]
    pub struct ObliterateResponse in ResponsePayload {}
}
