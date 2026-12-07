//! *Get Constraints*: asks which constraints the server applies to the
//! attributes of objects.
//!
//! Specification: *Get Constraints* in *Client-to-Server Operations* (KMIP 2.1
//! and 3.0). The table requires *Constraints* in the response, but the test
//! cases omit it when there are none; it is optional here.

use super::Constraints;
use crate::protocol::layout::{Optional, Typed};

payload! {
    /// The request payload of *Get Constraints*.
    #[derive(Default)]
    pub struct GetConstraintsRequest in RequestPayload {}
}

operation!(
    GetConstraintsRequest,
    GetConstraints,
    GetConstraintsResponse
);

payload! {
    /// The response payload of *Get Constraints*.
    #[derive(Default)]
    pub struct GetConstraintsResponse in ResponsePayload {
        /// *Constraints* the server applies.
        pub constraints: Option<Constraints> = Optional<Typed<Constraints>>[Constraints],
    }
}
