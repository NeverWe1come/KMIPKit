//! *Login*: asks for a ticket: a credential to authenticate later requests
//! with, cheaper for the server to check.
//!
//! Specification: *Login* in *Client-to-Server Operations* (KMIP 2.0, 2.1 and
//! 3.0). The same payloads in the three versions.

use super::LeaseTime;
use crate::protocol::attributes::UsageLimits;
use crate::protocol::credential::Ticket;
use crate::protocol::layout::{Integer, Optional, Required, Typed};

payload! {
    /// The request payload of *Login*.
    #[derive(Default)]
    pub struct LoginRequest in RequestPayload {
        /// *Lease Time*: how long the ticket should last.
        pub lease_time: Option<LeaseTime> = Optional<Typed<LeaseTime>>[LeaseTime],
        /// *Request Count*: how many requests may be made with the ticket.
        pub request_count: Option<i32> = Optional<Integer>[RequestCount],
        /// *Usage Limits* for the operations performed with the ticket.
        pub usage_limits: Option<UsageLimits> = Optional<Typed<UsageLimits>>[UsageLimits],
    }
}

operation!(LoginRequest, Login, LoginResponse);

payload! {
    /// The response payload of *Login*.
    pub struct LoginResponse in ResponsePayload {
        /// *Ticket*: the ticket.
        pub ticket: Ticket = Required<Typed<Ticket>>[Ticket],
    }
}
