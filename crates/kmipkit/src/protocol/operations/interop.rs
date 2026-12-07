//! *Interop*: tells the server where an interoperability test case begins and
//! ends.
//!
//! Specification: *Interop* in *Client-to-Server Operations* (KMIP 2.0, 2.1
//! and 3.0). The same payloads in the three versions.

use crate::protocol::Enumerated;
use crate::protocol::layout::{Enumerate, Required, TextString};
use crate::spec::InteropFunction;

payload! {
    /// The request payload of *Interop*.
    pub struct InteropRequest in RequestPayload {
        /// *Interop Function*: begin, end or reset.
        pub interop_function: Enumerated<InteropFunction> = Required<Enumerate<InteropFunction>>[InteropFunction],
        /// *Interop Identifier*: the name of the test case.
        pub interop_identifier: String = Required<TextString>[InteropIdentifier],
    }
}

operation!(InteropRequest, Interop, InteropResponse);

payload! {
    /// The response payload of *Interop*: empty.
    #[derive(Default)]
    pub struct InteropResponse in ResponsePayload {}
}
