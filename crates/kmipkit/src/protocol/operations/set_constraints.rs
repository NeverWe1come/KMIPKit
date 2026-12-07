//! *Set Constraints*: replaces the constraints the server applies to the
//! attributes of objects.
//!
//! Specification: *Set Constraints* in *Client-to-Server Operations* (KMIP 2.1
//! and 3.0). The table requires *Constraints*, but the test cases omit it to
//! remove every constraint; it is optional here.

use super::Constraints;
use crate::protocol::layout::{Optional, Typed};

payload! {
    /// The request payload of *Set Constraints*.
    #[derive(Default)]
    pub struct SetConstraintsRequest in RequestPayload {
        /// *Constraints* to apply from now on.
        pub constraints: Option<Constraints> = Optional<Typed<Constraints>>[Constraints],
    }
}

operation!(
    SetConstraintsRequest,
    SetConstraints,
    SetConstraintsResponse
);

payload! {
    /// The response payload of *Set Constraints*: empty.
    #[derive(Default)]
    pub struct SetConstraintsResponse in ResponsePayload {}
}
