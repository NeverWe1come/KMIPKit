//! *Logout*: ends the life of a ticket.
//!
//! Specification: *Logout* in *Client-to-Server Operations* (KMIP 2.0, 2.1 and
//! 3.0). The same payloads in the three versions.

use crate::protocol::credential::Ticket;
use crate::protocol::layout::{Required, Typed};

payload! {
    /// The request payload of *Logout*.
    pub struct LogoutRequest in RequestPayload {
        /// *Ticket* to invalidate.
        pub ticket: Ticket = Required<Typed<Ticket>>[Ticket],
    }
}

operation!(LogoutRequest, Logout, LogoutResponse);

payload! {
    /// The response payload of *Logout*: empty.
    #[derive(Default)]
    pub struct LogoutResponse in ResponsePayload {}
}
